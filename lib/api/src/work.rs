// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Work packages: what drive is asked to do, and who asked (ADR-0005).
//!
//! A package holds the prompt (its body), an append-only log of what
//! happened to it, and links to issues, commits, PRs, sessions and other
//! packages. Its state moves only through [`Action`]s and edits, and only
//! along the arrows ADR-0005 draws:
//!
//! ```text
//! proposal ──approve──▶ backlog ──start──▶ in_progress ──finish──▶ review ──accept──▶ done
//!    ▲                    ▲ ▲                 │                      │
//!    │                    │ └──────────────── │ ─────reopen──────────┘
//!    │                    └──────answer──── parked ◀──park
//!    ├─── editing an approved body (from backlog, parked)
//!    └─── answering what was asked ahead (parked from backlog)
//!
//! in_progress ──hand back, for a uz that has what it needs, or until a time──▶ backlog
//! in_progress ──return: the turn ended early, or its uz went silent──▶ backlog
//! dropped: from any state before done
//! ```
//!
//! Every move writes one event naming who made it, from and to which
//! state, in the same transaction as the move; nothing updates or deletes
//! an event (the database refuses it too). The approval pins the body by
//! its sha256: approving takes the sha the approver was shown and refuses
//! if the body is no longer that. It approves the package's parts
//! ([`projects`]) that are still proposals too, each pinned by the sha256 of
//! the body the approver was shown with it. Editing an approved body sends the
//! package back to `proposal` with the approval cleared, so what runs is
//! always what was approved. So does answering a question drive asked ahead,
//! while the package waited in the backlog: the question and its answer go
//! in the body, to be approved with it. A body with no text is never
//! approved, and the event of an approval says where it was made ([`By`]).
//!
//! What drive takes as input is the approved body plus the `answer` events
//! after the approval: answers to its parked decisions, and the notes a
//! package is reopened with (a comment on one in review is such notes),
//! and people's comments.
//!
//! People and drive are both IAM identities, so every actor is a user id.
//! Who may make which move (`work.*`, #220) is the routes' to check
//! (#221); this module only refuses moves no one may make.
//!
//! Drive takes the project with the highest score first ([`projects`]), and
//! leaves a package that waits for a set time alone until then ([`hold`]).
//! Each package has a budget, past which it's parked, and a day may have a limit
//! ([`budgets`]).
//!
//! One kind of package the board makes and approves itself, on a yes a person
//! gave before: the build of a primary branch fails ([`watch`]).
//!
//! The board is one table on the main database (`schema::WORK_PACKAGES`
//! is whole-space): its columns and `next` are scans by state and
//! priority, which no key could address.

use std::collections::BTreeMap;
use std::fmt;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgValueRef;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::error::AppError;
use crate::schema;
use crate::store::{self, Store};

pub mod alive;
pub mod budgets;
pub mod documents;
pub mod hold;
pub mod needs;
pub mod projects;
pub mod watch;

/// Where a package is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// A draft: written and edited by whoever holds `work.propose`.
    Proposal,
    /// Approved, its body pinned, waiting its turn by priority.
    Backlog,
    /// Drive took it.
    InProgress,
    /// Drive needs an answer; the question is the last `decision` event.
    Parked,
    /// Drive finished, with a summary; someone accepts it or reopens it.
    Review,
    /// Accepted.
    Done,
    /// Given up, from any state before `done`.
    Dropped,
}

impl State {
    pub const ALL: [State; 7] = [
        State::Proposal,
        State::Backlog,
        State::InProgress,
        State::Parked,
        State::Review,
        State::Done,
        State::Dropped,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            State::Proposal => "proposal",
            State::Backlog => "backlog",
            State::InProgress => "in_progress",
            State::Parked => "parked",
            State::Review => "review",
            State::Done => "done",
            State::Dropped => "dropped",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == value)
    }

    /// `done` and `dropped`: nothing moves it any more.
    pub fn is_closed(self) -> bool {
        matches!(self, State::Done | State::Dropped)
    }

    /// Whether its body can be edited from here: a proposal, or an
    /// approved package not yet taken (which goes back to `proposal`).
    pub fn is_editable(self) -> bool {
        matches!(self, State::Proposal | State::Backlog | State::Parked)
    }

    /// Whether a package here holds an approval.
    pub fn is_approved(self) -> bool {
        !matches!(self, State::Proposal | State::Dropped)
    }
}

/// What an event in a package's log is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A move with nothing more to say: created, approved, started,
    /// accepted, dropped.
    Transition,
    /// Drive's word on how it's going.
    Update,
    /// Drive parking it: the question, with `options`.
    Decision,
    /// A person's answer to a decision, or the notes it was reopened
    /// with: part of drive's input from then on.
    Answer,
    /// What a person who may answer says about it, moving nothing: part of
    /// drive's input the next time it takes the package.
    Comment,
    /// Drive's summary as it hands the package in for review.
    Summary,
    /// A change to the title, body, priority or links.
    Edit,
}

impl EventKind {
    pub const ALL: [EventKind; 7] = [
        EventKind::Transition,
        EventKind::Update,
        EventKind::Decision,
        EventKind::Answer,
        EventKind::Comment,
        EventKind::Summary,
        EventKind::Edit,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Transition => "transition",
            EventKind::Update => "update",
            EventKind::Decision => "decision",
            EventKind::Answer => "answer",
            EventKind::Comment => "comment",
            EventKind::Summary => "summary",
            EventKind::Edit => "edit",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == value)
    }
}

/// What a link points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// `owner/name#N` on the forge.
    ForgejoIssue,
    /// `owner/name#N` on the forge.
    Pr,
    /// `owner/name@sha`.
    Commit,
    /// A uz session's id.
    Session,
    /// `WP-N`, with a [`Relation`].
    Package,
}

impl LinkKind {
    pub const ALL: [LinkKind; 5] = [
        LinkKind::ForgejoIssue,
        LinkKind::Pr,
        LinkKind::Commit,
        LinkKind::Session,
        LinkKind::Package,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            LinkKind::ForgejoIssue => "forgejo_issue",
            LinkKind::Pr => "pr",
            LinkKind::Commit => "commit",
            LinkKind::Session => "session",
            LinkKind::Package => "package",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == value)
    }
}

/// How a package stands to another it links to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// This one has to be done (or dropped) before the other starts.
    Blocks,
    Relates,
}

impl Relation {
    pub fn as_str(self) -> &'static str {
        match self {
            Relation::Blocks => "blocks",
            Relation::Relates => "relates",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [Relation::Blocks, Relation::Relates]
            .into_iter()
            .find(|r| r.as_str() == value)
    }
}

// The enums are kept as their names in VARCHAR columns; these read them.
macro_rules! decode_as_name {
    ($($ty:ident),*) => {$(
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl sqlx::Type<Postgres> for $ty {
            fn type_info() -> sqlx::postgres::PgTypeInfo {
                <String as sqlx::Type<Postgres>>::type_info()
            }

            fn compatible(ty: &sqlx::postgres::PgTypeInfo) -> bool {
                <String as sqlx::Type<Postgres>>::compatible(ty)
            }
        }

        impl<'r> sqlx::Decode<'r, Postgres> for $ty {
            fn decode(value: PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
                let name = <&str as sqlx::Decode<Postgres>>::decode(value)?;
                Self::parse(name).ok_or_else(|| {
                    format!(concat!("no ", stringify!($ty), " {:?}"), name).into()
                })
            }
        }
    )*};
}

decode_as_name!(State, EventKind, LinkKind, Relation);

/// A move from one state to another, with what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// `proposal` → `backlog`, pinning the body: `sha` is the sha256 of
    /// the body the approver was shown, and a body that changed since is
    /// refused. Its parts that are still proposals go with it, `parts` the
    /// sha256 of each one's body by key: one that isn't in it, or changed,
    /// has the whole approval refused, so nothing is approved unread.
    Approve {
        sha: String,
        parts: BTreeMap<String, String>,
    },
    /// `backlog` → `in_progress`, unless a package that isn't closed
    /// blocks it, a part of it isn't handed in, or the time it waits for
    /// hasn't come. Drive takes packages with
    /// [`Store::next_work_package`], `why` saying what put this one first.
    Start { why: String },
    /// `in_progress` → `parked`: drive needs an answer. Or `backlog` →
    /// `parked`: drive's runway asks a coming package's question before
    /// it gets there (#228), so the answer is in by then.
    Park {
        question: String,
        options: Vec<String>,
    },
    /// `parked` → `backlog`, the answer becoming part of drive's input; or
    /// → `proposal`, the answer becoming part of the body, when drive asked
    /// ahead from the backlog ([`answered`]).
    Answer { answer: String },
    /// `in_progress` → `review`, with drive's summary.
    Finish { summary: String },
    /// `in_progress` → `backlog`: the uz on it lacks what it needs, which
    /// [`Store::need_for_work_package`] adds to it in the same transaction,
    /// or it can only go on after a time, which
    /// [`Store::hold_work_package`] sets the same way.
    HandBack { note: String },
    /// `in_progress` → `backlog`: the turn on it ended before its end, as
    /// the uz on it says, `why` telling how.
    Return { why: String },
    /// `in_progress` → `backlog`: the uz on it went silent, so the board
    /// takes it back ([`alive`]).
    Lose { why: String },
    /// `review` → `done`.
    Accept,
    /// `review` → `backlog`, the notes becoming part of drive's input:
    /// drive takes it up again by priority, as after an answer.
    Reopen { notes: String },
    /// Any state before `done` → `dropped`.
    Drop { reason: String },
}

impl Action {
    /// Where a package in `from` goes, or `None` when ADR-0005 doesn't
    /// allow it. An answer to what was asked ahead goes elsewhere:
    /// [`answered`].
    pub fn to(&self, from: State) -> Option<State> {
        use State::*;
        match (self, from) {
            (Action::Approve { .. }, Proposal) => Some(Backlog),
            (Action::Start { .. }, Backlog) => Some(InProgress),
            (Action::Park { .. }, InProgress | Backlog) => Some(Parked),
            (Action::Answer { .. }, Parked) => Some(Backlog),
            (Action::Finish { .. }, InProgress) => Some(Review),
            (Action::HandBack { .. } | Action::Return { .. } | Action::Lose { .. }, InProgress) => {
                Some(Backlog)
            }
            (Action::Accept, Review) => Some(Done),
            (Action::Reopen { .. }, Review) => Some(Backlog),
            (Action::Drop { .. }, from) if !from.is_closed() => Some(Dropped),
            _ => None,
        }
    }

    /// As it reads after "it can't be ...".
    pub fn verb(&self) -> &'static str {
        match self {
            Action::Approve { .. } => "approved",
            Action::Start { .. } => "started",
            Action::Park { .. } => "parked",
            Action::Answer { .. } => "answered",
            Action::Finish { .. } => "finished",
            Action::HandBack { .. } => "handed back",
            Action::Return { .. } | Action::Lose { .. } => "returned",
            Action::Accept => "accepted",
            Action::Reopen { .. } => "reopened",
            Action::Drop { .. } => "dropped",
        }
    }

    /// The event it writes: its kind, body and options.
    fn event(&self) -> (EventKind, &str, Option<&[String]>) {
        match self {
            Action::Approve { sha, .. } => (EventKind::Transition, sha, None),
            Action::Start { why } => (EventKind::Transition, why, None),
            Action::Accept => (EventKind::Transition, "", None),
            Action::Park { question, options } => {
                (EventKind::Decision, question, Some(options.as_slice()))
            }
            Action::Answer { answer } => (EventKind::Answer, answer, None),
            Action::Finish { summary } => (EventKind::Summary, summary, None),
            Action::HandBack { note } => (EventKind::Transition, note, None),
            // An update, unlike handing back: it counts as a turn.
            Action::Return { why } | Action::Lose { why } => (EventKind::Update, why, None),
            Action::Reopen { notes } => (EventKind::Answer, notes, None),
            Action::Drop { reason } => (EventKind::Transition, reason, None),
        }
    }

    /// What it needs said that it doesn't.
    fn missing(&self) -> Option<&'static str> {
        match self {
            Action::Park { question, .. } if question.trim().is_empty() => {
                Some("parking needs the question")
            }
            Action::Answer { answer } if answer.trim().is_empty() => Some("the answer is empty"),
            Action::Finish { summary } if summary.trim().is_empty() => {
                Some("finishing needs a summary")
            }
            Action::Return { why } | Action::Lose { why } if why.trim().is_empty() => {
                Some("returning it needs the reason")
            }
            Action::Reopen { notes } if notes.trim().is_empty() => {
                Some("reopening needs notes on what's left")
            }
            _ => None,
        }
    }
}

/// Where editing a package in `from` leaves it, or `None` when it can't be
/// edited there: a body changed after the approval sends it back to
/// `proposal`.
pub fn edited(from: State, body_changed: bool) -> Option<State> {
    match from {
        _ if !from.is_editable() => None,
        State::Backlog | State::Parked if body_changed => Some(State::Proposal),
        from => Some(from),
    }
}

/// Where an answer takes a parked package: back to the backlog when drive
/// asked at work on it, and when it asked ahead, from the backlog, to
/// `proposal`, since the answer may change work nobody began yet.
pub fn answered(asked_ahead: bool) -> State {
    if asked_ahead {
        State::Proposal
    } else {
        State::Backlog
    }
}

/// `body` with the answer to a question drive asked ahead.
fn with_answer(body: &str, question: &str, answer: &str) -> String {
    let asked = format!(
        "Drive asked: {}\n\nThe answer: {}",
        question.trim(),
        answer.trim()
    );
    match body.trim_end() {
        "" => asked,
        body => format!("{body}\n\n{asked}"),
    }
}

/// Who makes a change: an identity, and for drive's, which uz it is.
/// Several run at a time under the one identity.
#[derive(Debug, Clone, Copy)]
pub struct By<'a> {
    pub id: &'a Uuid,
    /// The name the uz gave itself; `None` for a person, or a uz that gave
    /// none.
    pub worker: Option<&'a str>,
    /// Where an approval is made, for the log: `console`, `api-key`, or the
    /// IAM client of a program (`uz-work`).
    pub via: Option<&'a str>,
}

impl<'a> From<&'a Uuid> for By<'a> {
    fn from(id: &'a Uuid) -> Self {
        Self {
            id,
            worker: None,
            via: None,
        }
    }
}

/// Whether a uz may go by `name`: 1 to 64 letters, digits, `.`, `_`, `-`
/// and `@`.
pub fn is_worker(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

/// The sha256 of a body, in hex, as an approval pins it.
pub fn body_sha(body: &str) -> String {
    store::hash(body)
}

/// The id in a key: `WP-42`, `wp-42` or `42`.
pub fn package_id(key: &str) -> Option<i64> {
    let number = key
        .strip_prefix("WP-")
        .or_else(|| key.strip_prefix("wp-"))
        .unwrap_or(key);
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    number.parse().ok().filter(|n| *n > 0)
}

/// Whether `value` is written `owner/name`.
pub fn is_repo(value: &str) -> bool {
    let ok = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    matches!(value.split_once('/'), Some((owner, name)) if ok(owner) && ok(name))
}

/// Why a package can't do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum WorkError {
    #[error("there's no work package {0}")]
    NotFound(String),
    #[error("{key} is {from}, so it can't be {action}")]
    Refused {
        key: String,
        from: State,
        action: &'static str,
    },
    #[error("{key} is blocked by {by}, which isn't done yet")]
    Blocked { key: String, by: String },
    #[error("{key} waits until {until}, for: {what}")]
    Held {
        key: String,
        until: String,
        what: String,
    },
    #[error(
        "approving {key} approves its parts too, and {part} isn't as you were shown it: read \
         {key} again"
    )]
    Unread { key: String, part: String },
    #[error("{key} is with another uz, {worker}, so it can't be {action} by this one")]
    Elsewhere {
        key: String,
        worker: String,
        action: &'static str,
    },
    #[error(
        "{key} has no text, so it can't be approved: write what's to be done first, or drop it"
    )]
    Empty { key: String },
    #[error("{key}'s body isn't the one you were shown: its sha256 is {now} now")]
    Changed { key: String, now: String },
    #[error("{0} has some of its budget left")]
    WithinBudget(String),
    /// The forge won't have it as things are; someone can change that.
    #[error("{0}")]
    Forge(String),
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl From<sqlx::Error> for WorkError {
    fn from(err: sqlx::Error) -> Self {
        WorkError::Other(err.into())
    }
}

impl From<WorkError> for AppError {
    fn from(err: WorkError) -> Self {
        let status = match err {
            WorkError::NotFound(_) => StatusCode::NOT_FOUND,
            WorkError::Refused { .. }
            | WorkError::Blocked { .. }
            | WorkError::Held { .. }
            | WorkError::Elsewhere { .. }
            | WorkError::Unread { .. }
            | WorkError::WithinBudget(_)
            | WorkError::Forge(_)
            | WorkError::Empty { .. }
            | WorkError::Changed { .. } => StatusCode::CONFLICT,
            WorkError::Invalid(_) => StatusCode::BAD_REQUEST,
            WorkError::Other(err) => return err.into(),
        };
        AppError::new(status, err.to_string())
    }
}

pub type WorkResult<T> = Result<T, WorkError>;

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, Serialize)]
pub struct WorkPackage {
    pub id: i64,
    /// `WP-<id>`.
    pub key: String,
    pub title: String,
    /// The title is the body's first line, since nobody gave one yet.
    pub auto_title: bool,
    pub body: String,
    /// `owner/name` on the forge: where the work is done; `None` leaves it
    /// to drive to work out from the body.
    pub repo: Option<String>,
    /// The branch its work goes to ([`branch_for`]); `None` until a uz first
    /// takes it.
    pub branch: Option<String>,
    /// The capabilities a uz has to have to take it ([`needs`]).
    pub needs: Vec<String>,
    /// It isn't taken before this time ([`hold`]).
    pub held_until: Option<DateTime<Utc>>,
    /// What it waits for until then, in a line.
    pub held_for: Option<String>,
    pub state: State,
    /// Higher goes first; the older package wins a tie.
    pub priority: i32,
    pub created_by: Uuid,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>,
    /// The sha256 of the body as it was approved.
    pub approved_sha: Option<String>,
    /// The model that drafted it from Forgejo issues (`uz work draft`),
    /// so its approver knows its words came from issue text; `None` for
    /// one a person wrote.
    pub drafted_with: Option<String>,
    /// The project it's in, `P-<id>` ([`projects`]).
    pub project: Option<String>,
    /// The package it's part of, `WP-<id>`.
    pub part_of: Option<String>,
    /// The uz that took it last, by the name it gave itself: while it's in
    /// progress, the one on it. `None` for one that gave no name.
    pub worker: Option<String>,
    /// Parked on a question drive asked while it waited in the backlog: the
    /// answer goes in its body, and it's approved again ([`answered`]).
    pub asked_ahead: bool,
    /// When that uz last said it's on it ([`alive`]); `None` until it does.
    pub alive_at: Option<DateTime<Utc>>,
    /// In progress, and its uz hasn't said so for a while.
    pub silent: bool,
    /// What it may use before drive parks it ([`budgets`]): working time in
    /// milliseconds, tokens, or both.
    pub budget_ms: Option<i64>,
    pub budget_tokens: Option<i64>,
    /// What all its turns used together.
    pub used_ms: i64,
    pub used_tokens: i64,
    /// What's left of the budget it's on; less than nothing when a turn ran
    /// past it.
    pub left_ms: Option<i64>,
    pub left_tokens: Option<i64>,
    /// [`budgets::ASKED`] or [`budgets::SPLIT`] once it went past its budget.
    pub over_budget: Option<String>,
    /// The latest document it handed in ([`documents`]); `None` without one.
    pub document: Option<i32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A uz says every minute that it's there, so five without a word is silent.
const PACKAGE: &str = "id, key, title, auto_title, body, repo, branch, needs, held_until, \
                       held_for, state, priority, created_by, \
                       approved_by, approved_at, approved_sha, drafted_with, worker, \
                       asked_ahead, alive_at, \
                       COALESCE(state = 'in_progress' \
                           AND alive_at < now() - interval '5 minutes', FALSE) AS silent, \
                       created_at, updated_at, 'P-' || project_id AS project, \
                       'WP-' || part_of AS part_of, \
                       budget_ms, budget_tokens, used_ms, used_tokens, over_budget, document, \
                       budget_ms - (used_ms - budget_from_ms) AS left_ms, \
                       budget_tokens - (used_tokens - budget_from_tokens) AS left_tokens";

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, Serialize)]
pub struct Event {
    pub id: i64,
    pub package_id: i64,
    pub kind: EventKind,
    /// Who: a person, or drive's own identity.
    pub actor: Uuid,
    pub body: String,
    /// A decision's options.
    pub options: Option<Vec<String>>,
    /// Set on the events that moved the package; `from_state` is `None`
    /// on the one that created it.
    pub from_state: Option<State>,
    pub to_state: Option<State>,
    /// Which uz wrote it, when `actor` is drive.
    pub worker: Option<String>,
    /// Where an approval was made ([`By`]); `None` for any other event.
    pub via: Option<String>,
    pub at: DateTime<Utc>,
}

const EVENT: &str =
    "id, package_id, kind, actor, body, options, from_state, to_state, worker, via, at";

/// A pointer from a package. Build one with [`Link::new`], which checks the
/// target's shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Link {
    pub kind: LinkKind,
    pub target: String,
    /// For a link to a package; `None` for every other kind.
    pub relation: Option<Relation>,
}

/// A link as it's kept: `relation` is '' for every kind but a package.
#[derive(sqlx::FromRow)]
struct LinkRow {
    kind: LinkKind,
    target: String,
    relation: String,
}

impl From<LinkRow> for Link {
    fn from(row: LinkRow) -> Self {
        Self {
            kind: row.kind,
            target: row.target,
            relation: Relation::parse(&row.relation),
        }
    }
}

impl Link {
    /// A link to `target`, refused unless it looks like one of `kind`:
    /// `owner/name#N` for an issue or a PR, `owner/name@sha` for a commit,
    /// a session's id, or `WP-N` with a relation for a package.
    pub fn new(kind: LinkKind, target: &str, relation: Option<Relation>) -> WorkResult<Self> {
        let target = target.trim();
        let bad = |shape: &str| {
            Err(WorkError::Invalid(format!(
                "a {kind} link is {shape}, not {target:?}"
            )))
        };
        let target = match kind {
            LinkKind::ForgejoIssue | LinkKind::Pr => match target.split_once('#') {
                Some((repo, n))
                    if is_repo(repo)
                        && n.parse::<u64>().is_ok_and(|n| n > 0)
                        && n.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    target.to_string()
                }
                _ => return bad("owner/name#N"),
            },
            LinkKind::Commit => match target.split_once('@') {
                Some((repo, sha))
                    if is_repo(repo)
                        && (7..=64).contains(&sha.len())
                        && sha.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    format!("{repo}@{}", sha.to_ascii_lowercase())
                }
                _ => return bad("owner/name@sha"),
            },
            LinkKind::Session => {
                if target.is_empty() || target.len() > 200 || target.contains(char::is_whitespace) {
                    return bad("a session id");
                }
                target.to_string()
            }
            LinkKind::Package => match package_id(target) {
                Some(id) => format!("WP-{id}"),
                None => return bad("WP-N"),
            },
        };
        let relation = match (kind, relation) {
            (LinkKind::Package, None) => {
                return Err(WorkError::Invalid(
                    "a link to a package says whether it blocks it or relates to it".into(),
                ));
            }
            (LinkKind::Package, relation) => relation,
            (_, Some(_)) => {
                return Err(WorkError::Invalid(format!(
                    "only a link to a package has a relation, not a {kind} link"
                )));
            }
            (_, None) => None,
        };
        Ok(Self {
            kind,
            target,
            relation,
        })
    }

    fn relation_name(&self) -> &'static str {
        self.relation.map_or("", Relation::as_str)
    }

    fn describe(&self) -> String {
        match self.relation {
            Some(relation) => format!("{relation} {}", self.target),
            None => format!("{} {}", self.kind, self.target),
        }
    }
}

/// A new proposal.
#[derive(Debug, Clone, Copy, Default)]
pub struct NewPackage<'a> {
    /// Empty takes one from the body's first line ([`title_from`]).
    pub title: &'a str,
    pub body: &'a str,
    /// `owner/name`, or empty for none.
    pub repo: &'a str,
    /// The capabilities it takes, `kind:name` each.
    pub needs: &'a [String],
    pub priority: i32,
    /// The model that drafted it from issues; it then links at least one
    /// issue in `links`, the ones it was drafted from.
    pub drafted_with: Option<&'a str>,
    /// What it links to from the start, made in the same transaction.
    pub links: &'a [Link],
    /// Where it belongs. In no project and part of nothing, it goes in the
    /// project of the first package it links to.
    pub place: projects::Place<'a>,
    /// What it may use; two hours of working time without one.
    pub budget: Option<budgets::Budget>,
}

/// What an edit changes; `None` keeps it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Edit<'a> {
    pub title: Option<&'a str>,
    pub body: Option<&'a str>,
    /// Only a proposal's: an approved package's are planned
    /// ([`Store::set_work_package_needs`]).
    pub needs: Option<&'a [String]>,
}

fn check_title(title: &str) -> WorkResult<&str> {
    let title = title.trim();
    if title.is_empty() {
        return Err(WorkError::Invalid("a work package needs a title".into()));
    }
    Ok(title)
}

/// The most words a proposal's body has: what whoever approves it reads.
pub const PROPOSAL_WORDS: usize = 120;

fn check_words(body: &str) -> WorkResult<()> {
    let words = body.split_whitespace().count();
    if words > PROPOSAL_WORDS {
        return Err(WorkError::Invalid(format!(
            "a proposal is {PROPOSAL_WORDS} plain words at most, and this is {words}: say what \
             is different once it's done and how that shows, and leave out how it's made"
        )));
    }
    Ok(())
}

/// A title drive gives: one line of [`TITLE_CHARS`] at most.
fn check_drive_title(title: &str) -> WorkResult<&str> {
    let title = check_title(title)?;
    if title.chars().count() > TITLE_CHARS || title.contains(char::is_control) {
        return Err(WorkError::Invalid(format!(
            "a title is one line of {TITLE_CHARS} characters at most"
        )));
    }
    Ok(title)
}

/// The most characters a title made from a body, or by drive, has.
const TITLE_CHARS: usize = 80;

/// The most characters of a title that go in a branch's name.
const BRANCH_CHARS: usize = 50;

/// The branch the work on `key` goes to, so that a list of branches says
/// what each is: `wp-42-pages-load-fast` for WP-42, "Pages load fast". The
/// title's plain letters and digits, cut between words; the key alone when
/// it has none.
pub fn branch_for(key: &str, title: &str) -> String {
    let title = title.replace(['\'', '’'], "").to_lowercase();
    let mut said = String::new();
    for word in title.split(|c: char| !c.is_ascii_alphanumeric()) {
        if word.is_empty() {
            continue;
        }
        if said.len() + word.len() >= BRANCH_CHARS {
            if said.is_empty() {
                said = format!("-{}", &word[..BRANCH_CHARS - 1]);
            }
            break;
        }
        said.push('-');
        said.push_str(word);
    }
    format!("{}{said}", key.to_lowercase())
}

/// A title for a package nobody gave one: its body's first line that says
/// something, without its markdown marks, cut between words.
fn title_from(body: &str) -> Option<String> {
    let line = body
        .lines()
        .map(|line| {
            let mut line = line.trim();
            while let Some((mark, rest)) = line.split_once(char::is_whitespace)
                && mark.chars().all(|c| matches!(c, '#' | '-' | '*' | '>'))
            {
                line = rest.trim_start();
            }
            line
        })
        .find(|line| line.chars().any(char::is_alphanumeric))?;
    let mut title = String::new();
    let mut chars = 0;
    for word in line.split_whitespace() {
        let long = word.chars().count() + usize::from(chars > 0);
        // Room is kept for the ellipsis.
        if chars + long >= TITLE_CHARS {
            if title.is_empty() {
                title = word.chars().take(TITLE_CHARS - 1).collect();
            }
            title.push('…');
            break;
        }
        if chars > 0 {
            title.push(' ');
        }
        title.push_str(word);
        chars += long;
    }
    Some(title)
}

async fn set_body(
    tx: &mut Tx,
    package: &WorkPackage,
    body: &str,
    now: DateTime<Utc>,
) -> WorkResult<()> {
    sqlx::query("UPDATE work_packages SET body = $2, updated_at = $3 WHERE id = $1")
        .bind(package.id)
        .bind(body)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Gives `package` a title, by `actor`, with a line in its log; `auto`
/// when it's from the body.
async fn set_title(
    tx: &mut Tx,
    package: &WorkPackage,
    actor: impl Into<By<'_>>,
    title: &str,
    auto: bool,
    now: DateTime<Utc>,
) -> WorkResult<()> {
    sqlx::query(
        "UPDATE work_packages SET title = $2, auto_title = $3, updated_at = $4 WHERE id = $1",
    )
    .bind(package.id)
    .bind(title)
    .bind(auto)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    if title == package.title {
        return Ok(());
    }
    let note = format!("title: {title}");
    let event = NewEvent::note(EventKind::Edit, &note);
    log(tx, package.id, actor, event, now).await
}

/// An event about to be written.
struct NewEvent<'a> {
    kind: EventKind,
    body: &'a str,
    options: Option<&'a [String]>,
    /// (from, to) for an event that moved the package.
    moved: Option<(Option<State>, State)>,
}

impl<'a> NewEvent<'a> {
    fn note(kind: EventKind, body: &'a str) -> Self {
        Self {
            kind,
            body,
            options: None,
            moved: None,
        }
    }
}

type Tx = Transaction<'static, Postgres>;

async fn log(
    tx: &mut Tx,
    package: i64,
    actor: impl Into<By<'_>>,
    event: NewEvent<'_>,
    at: DateTime<Utc>,
) -> WorkResult<()> {
    let actor = actor.into();
    let (from, to) = match event.moved {
        Some((from, to)) => (from.map(State::as_str), Some(to.as_str())),
        None => (None, None),
    };
    sqlx::query(
        "INSERT INTO work_package_events
             (package_id, kind, actor, body, options, from_state, to_state, at, worker, via)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(package)
    .bind(event.kind.as_str())
    .bind(actor.id)
    .bind(event.body)
    .bind(event.options)
    .bind(from)
    .bind(to)
    .bind(at)
    .bind(actor.worker)
    .bind(actor.via)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The package `key`, locked until `tx` ends.
async fn lock(tx: &mut Tx, key: &str) -> WorkResult<WorkPackage> {
    let Some(id) = package_id(key) else {
        return Err(WorkError::NotFound(key.into()));
    };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PACKAGE} FROM work_packages WHERE id = $1 FOR UPDATE"
    )))
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| WorkError::NotFound(key.into()))
}

async fn set_state(
    tx: &mut Tx,
    package: &WorkPackage,
    to: State,
    at: DateTime<Utc>,
) -> WorkResult<()> {
    sqlx::query(
        "UPDATE work_packages SET state = $2, updated_at = $3, asked_ahead = $4 WHERE id = $1",
    )
    .bind(package.id)
    .bind(to.as_str())
    .bind(at)
    .bind(package.state == State::Backlog && to == State::Parked)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Approves `package`, locked in `tx`, by `actor`, if its body says
/// something and is still the one with `sha`. With the move: a proposal is
/// never approved, a package in the backlog always.
async fn pin(
    tx: &mut Tx,
    package: &WorkPackage,
    actor: By<'_>,
    sha: &str,
    now: DateTime<Utc>,
) -> WorkResult<()> {
    if package.body.trim().is_empty() {
        return Err(WorkError::Empty {
            key: package.key.clone(),
        });
    }
    let body = body_sha(&package.body);
    if !sha.trim().eq_ignore_ascii_case(&body) {
        return Err(WorkError::Changed {
            key: package.key.clone(),
            now: body,
        });
    }
    sqlx::query(
        "UPDATE work_packages SET state = 'backlog', approved_by = $2, approved_at = $3,
             approved_sha = $4, updated_at = $3
         WHERE id = $1",
    )
    .bind(package.id)
    .bind(actor.id)
    .bind(now)
    .bind(&body)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// `package`, locked in `tx`, back to `proposal` with its approval cleared.
async fn clear_approval(tx: &mut Tx, package: &WorkPackage, at: DateTime<Utc>) -> WorkResult<()> {
    sqlx::query(
        "UPDATE work_packages SET state = 'proposal', approved_by = NULL, approved_at = NULL,
             approved_sha = NULL, asked_ahead = false, updated_at = $2
         WHERE id = $1",
    )
    .bind(package.id)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Back to `proposal` with the approval cleared, saying why in an `edit`
/// event whose body is `body`.
async fn unapprove(
    tx: &mut Tx,
    package: &WorkPackage,
    actor: impl Into<By<'_>>,
    body: &str,
    at: DateTime<Utc>,
) -> WorkResult<()> {
    clear_approval(tx, package, at).await?;
    let event = NewEvent {
        moved: Some((Some(package.state), State::Proposal)),
        ..NewEvent::note(EventKind::Edit, body)
    };
    log(tx, package.id, actor, event, at).await
}

/// A line of `kind` on the log of `package`, locked in `tx`, while it
/// isn't closed; `action` is how a refusal reads.
async fn say(
    tx: &mut Tx,
    package: &WorkPackage,
    actor: impl Into<By<'_>>,
    kind: EventKind,
    body: &str,
    action: &'static str,
) -> WorkResult<()> {
    if body.trim().is_empty() {
        return Err(WorkError::Invalid(format!(
            "the {} is empty",
            kind.as_str()
        )));
    }
    if package.state.is_closed() {
        return Err(WorkError::Refused {
            key: package.key.clone(),
            from: package.state,
            action,
        });
    }
    log(
        tx,
        package.id,
        actor,
        NewEvent::note(kind, body),
        Utc::now(),
    )
    .await
}

/// Refuses what only the uz on `package` does while another one is on it:
/// a uz whose own turn on it is over, or a runway turn that read it in the
/// backlog, can't move it from under the one at work.
fn with_worker(package: &WorkPackage, by: By<'_>, action: &'static str) -> WorkResult<()> {
    match package.worker.as_deref() {
        Some(on) if package.state == State::InProgress && by.worker != Some(on) => {
            Err(WorkError::Elsewhere {
                key: package.key.clone(),
                worker: on.into(),
                action,
            })
        }
        _ => Ok(()),
    }
}

/// Make `action` on `package`, locked in `tx`.
async fn apply(
    tx: &mut Tx,
    package: &WorkPackage,
    actor: impl Into<By<'_>>,
    action: &Action,
) -> WorkResult<()> {
    let actor = actor.into();
    let Some(to) = action.to(package.state) else {
        return Err(WorkError::Refused {
            key: package.key.clone(),
            from: package.state,
            action: action.verb(),
        });
    };
    let to = match action {
        Action::Answer { .. } => answered(package.asked_ahead),
        _ => to,
    };
    if matches!(
        action,
        Action::Park { .. }
            | Action::Finish { .. }
            | Action::HandBack { .. }
            | Action::Return { .. }
    ) {
        with_worker(package, actor, action.verb())?;
    }
    if let Some(missing) = action.missing() {
        return Err(WorkError::Invalid(missing.into()));
    }
    let now = Utc::now();
    match action {
        Action::Approve { sha, parts } => {
            pin(tx, package, actor, sha, now).await?;
            for part in projects::proposed_parts(tx, package.id).await? {
                let unread = || WorkError::Unread {
                    key: package.key.clone(),
                    part: part.key.clone(),
                };
                let sha = parts.get(&part.key).ok_or_else(unread)?;
                pin(tx, &part, actor, sha, now)
                    .await
                    .map_err(|err| match err {
                        WorkError::Changed { .. } => unread(),
                        err => err,
                    })?;
                let body = format!("{}, with {}", body_sha(&part.body), package.key);
                let event = NewEvent {
                    moved: Some((Some(part.state), to)),
                    ..NewEvent::note(EventKind::Transition, &body)
                };
                log(tx, part.id, actor, event, now).await?;
                budgets::moved(tx, &part, action).await?;
            }
        }
        Action::Start { .. } => {
            let blockers = projects::blockers(tx, Some(package.id)).await?;
            if let Some((_, by)) = blockers.into_iter().next() {
                return Err(WorkError::Blocked {
                    key: package.key.clone(),
                    by,
                });
            }
            if let (true, Some(until)) = (hold::waits(package, now), package.held_until) {
                return Err(WorkError::Held {
                    key: package.key.clone(),
                    until: hold::said(until),
                    what: package.held_for.clone().unwrap_or_default(),
                });
            }
            sqlx::query(
                // Taking it is its first sign of life.
                "UPDATE work_packages SET worker = $2, held_until = NULL, held_for = NULL,
                     alive_at = $3, branch = COALESCE(branch, $4)
                 WHERE id = $1",
            )
            .bind(package.id)
            .bind(actor.worker)
            .bind(now)
            .bind(branch_for(&package.key, &package.title))
            .execute(&mut **tx)
            .await?;
            set_state(tx, package, to, now).await?;
        }
        Action::Answer { answer } if to == State::Proposal => {
            let question: String = sqlx::query_scalar(
                "SELECT body FROM work_package_events
                 WHERE package_id = $1 AND kind = 'decision' AND to_state = 'parked'
                 ORDER BY id DESC LIMIT 1",
            )
            .bind(package.id)
            .fetch_one(&mut **tx)
            .await?;
            let body = with_answer(&package.body, &question, answer);
            set_body(tx, package, &body, now).await?;
            clear_approval(tx, package, now).await?;
        }
        _ => set_state(tx, package, to, now).await?,
    }
    budgets::moved(tx, package, action).await?;
    let (kind, body, options) = action.event();
    let event = NewEvent {
        kind,
        body,
        options,
        moved: Some((Some(package.state), to)),
    };
    log(tx, package.id, actor, event, now).await
}

impl Store {
    pub(crate) async fn work_pool(&self) -> WorkResult<PgPool> {
        Ok(self.pool_for_table(schema::WORK_PACKAGES).await?)
    }

    async fn work_tx(&self) -> WorkResult<Tx> {
        Ok(self.work_pool().await?.begin().await?)
    }

    /// The package `key` as it is now, after `tx` commits.
    async fn commit_and_read(&self, tx: Tx, key: &str) -> WorkResult<WorkPackage> {
        tx.commit().await?;
        self.work_package(key).await
    }

    /// A new proposal by `actor`, with its first links. A drafted one
    /// (`drafted_with`) links the issues it was drafted from, or is
    /// refused.
    pub async fn create_work_package(
        &self,
        actor: &Uuid,
        new: NewPackage<'_>,
    ) -> WorkResult<WorkPackage> {
        let mut tx = self.work_tx().await?;
        let package = Self::create_in(&mut tx, actor, new).await?;
        self.commit_and_read(tx, &package.key).await
    }

    /// [`Store::create_work_package`], in `tx`; where it's placed isn't in
    /// what comes back.
    async fn create_in(tx: &mut Tx, actor: &Uuid, new: NewPackage<'_>) -> WorkResult<WorkPackage> {
        let auto = new.title.trim().is_empty();
        let title = if auto {
            title_from(new.body).ok_or_else(|| {
                WorkError::Invalid(
                    "a work package needs a title, or a body to take one from".into(),
                )
            })?
        } else {
            new.title.trim().to_string()
        };
        let repo = Some(new.repo.trim()).filter(|r| !r.is_empty());
        if let Some(repo) = repo
            && !is_repo(repo)
        {
            return Err(WorkError::Invalid(format!(
                "the repo is owner/name on the forge, not {repo:?}"
            )));
        }
        let drafted_with = match new.drafted_with.map(str::trim) {
            Some("") => {
                return Err(WorkError::Invalid(
                    "a drafted package names the model that drafted it".into(),
                ));
            }
            Some(model) if model.len() > 200 => {
                return Err(WorkError::Invalid(
                    "a model's name is 200 characters at most".into(),
                ));
            }
            Some(model) => {
                if !new.links.iter().any(|l| l.kind == LinkKind::ForgejoIssue) {
                    return Err(WorkError::Invalid(
                        "a drafted package links the issues it was drafted from".into(),
                    ));
                }
                Some(model)
            }
            None => None,
        };
        let needs = needs::checked(new.needs)?;
        let budget = new.budget.unwrap_or_default().of_package()?;
        check_words(new.body)?;
        let now = Utc::now();
        let package: WorkPackage = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "INSERT INTO work_packages
                 (title, auto_title, body, repo, state, priority, created_by, drafted_with,
                  created_at, updated_at, needs, budget_ms, budget_tokens)
             VALUES ($1, $2, $3, $4, 'proposal', $5, $6, $7, $8, $8, $9, $10, $11)
             RETURNING {PACKAGE}"
        )))
        .bind(title)
        .bind(auto)
        .bind(new.body)
        .bind(repo)
        .bind(new.priority)
        .bind(actor)
        .bind(drafted_with)
        .bind(now)
        .bind(needs)
        .bind(budget.ms)
        .bind(budget.tokens)
        .fetch_one(&mut **tx)
        .await?;
        let event = NewEvent {
            moved: Some((None, State::Proposal)),
            ..NewEvent::note(EventKind::Transition, new.body)
        };
        log(tx, package.id, actor, event, now).await?;
        for link in new.links {
            add_link(tx, &package, actor, link).await?;
        }
        let mut place = new.place;
        let from: Option<String> = match new.links.iter().find(|l| l.kind == LinkKind::Package) {
            Some(link) if place.is_empty() => {
                sqlx::query_scalar("SELECT 'P-' || project_id FROM work_packages WHERE id = $1")
                    .bind(package_id(&link.target))
                    .fetch_one(&mut **tx)
                    .await?
            }
            _ => None,
        };
        if from.is_some() {
            place.project = from.as_deref();
        }
        projects::place(tx, &package, actor, place).await?;
        Ok(package)
    }

    pub async fn work_package(&self, key: &str) -> WorkResult<WorkPackage> {
        let Some(id) = package_id(key) else {
            return Err(WorkError::NotFound(key.into()));
        };
        let pool = self.work_pool().await?;
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {PACKAGE} FROM work_packages WHERE id = $1"
        )))
        .bind(id)
        .fetch_optional(&pool)
        .await?
        .ok_or_else(|| WorkError::NotFound(key.into()))
    }

    /// The package `key` while the uz of `by` is on it; `action` is what it
    /// can't be when it isn't.
    pub async fn work_package_on(
        &self,
        key: &str,
        by: By<'_>,
        action: &'static str,
    ) -> WorkResult<WorkPackage> {
        let package = self.work_package(key).await?;
        if package.state != State::InProgress {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action,
            });
        }
        with_worker(&package, by, action)?;
        Ok(package)
    }

    /// The packages in `state` (every one without), first to go first.
    pub async fn work_packages(&self, state: Option<State>) -> WorkResult<Vec<WorkPackage>> {
        let pool = self.work_pool().await?;
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {PACKAGE} FROM work_packages WHERE $1::text IS NULL OR state = $1
             ORDER BY priority DESC, id"
        )))
        .bind(state.map(State::as_str))
        .fetch_all(&pool)
        .await?)
    }

    /// `key`'s log, oldest first.
    pub async fn work_package_events(&self, key: &str) -> WorkResult<Vec<Event>> {
        let package = self.work_package(key).await?;
        let pool = self.work_pool().await?;
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {EVENT} FROM work_package_events WHERE package_id = $1 ORDER BY id"
        )))
        .bind(package.id)
        .fetch_all(&pool)
        .await?)
    }

    /// Move `key` by `action`, made by `actor`; refused when ADR-0005
    /// doesn't allow it from where the package is.
    pub async fn advance_work_package(
        &self,
        key: &str,
        actor: impl Into<By<'_>>,
        action: &Action,
    ) -> WorkResult<WorkPackage> {
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        apply(&mut tx, &package, actor, action).await?;
        self.commit_and_read(tx, &package.key).await
    }

    /// Drive taking its next package, now `in_progress` with the uz that
    /// asked, on `machine`, as its `worker`; `None` when there's none. It's
    /// from the project with the highest score ([`projects`]) that has one in
    /// the backlog with nothing blocking it, no time to wait for still to
    /// come, and all it needs in what that uz `has`: there the first by priority, and at one priority the one that
    /// needs more, so a uz that can do much isn't on what any other could do.
    /// `first` goes before all of those when it's ready: the package that uz
    /// was on before, whose work so far is in its checkout. Only a broken
    /// primary branch ([`watch::URGENT`]) goes before that.
    /// The log says what put it first. Any number of uz may ask at once: each
    /// gets a package of its own.
    /// One whose body doesn't match its approval (changed behind the
    /// store's back) goes back to `proposal` instead, like an edit would
    /// have sent it, and the next one is taken.
    /// On a day that reached its limit ([`budgets`]) there's none.
    pub async fn next_work_package(
        &self,
        actor: impl Into<By<'_>>,
        machine: &str,
        has: &[String],
        first: Option<&str>,
    ) -> WorkResult<Option<WorkPackage>> {
        let actor = actor.into();
        let has = needs::understood(has);
        if let Some(name) = actor.worker {
            self.saw_worker(name, machine, &has).await?;
        }
        if self.work_day().await?.paused {
            return Ok(None);
        }
        let board = self.work_board().await?;
        let now = Utc::now();
        let mut ready: Vec<(i64, &projects::Project, &WorkPackage)> = board
            .packages
            .iter()
            .filter(|p| p.state == State::Backlog && !board.blocked_by.contains_key(&p.key))
            .filter(|p| p.needs.iter().all(|n| has.contains(n)) && !hold::waits(p, now))
            .filter_map(|p| {
                let project = board.project_of(&p.key)?;
                Some((project.score?.score, project, p))
            })
            .collect();
        ready.sort_by_key(|(score, _, p)| {
            use std::cmp::Reverse;
            (
                p.priority < watch::URGENT,
                first != Some(p.key.as_str()),
                Reverse(*score),
                Reverse(p.priority),
                Reverse(p.needs.len()),
                p.id,
            )
        });
        for (_, project, p) in ready {
            let mut tx = self.work_tx().await?;
            // As it is now: another uz may have it, or a person moved it.
            let package: Option<WorkPackage> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {PACKAGE} FROM work_packages
                 WHERE id = $1 AND state = 'backlog' AND needs <@ $2
                 FOR UPDATE SKIP LOCKED"
            )))
            .bind(p.id)
            .bind(&has)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(package) = package else {
                continue;
            };
            if package.approved_sha.as_deref() != Some(body_sha(&package.body).as_str()) {
                let why = "the body doesn't match the sha256 it was approved with, so it needs \
                           approving again";
                unapprove(&mut tx, &package, actor, why, Utc::now()).await?;
                tx.commit().await?;
                continue;
            }
            let why = match &project.key {
                Some(key) => format!("{key} {}, {}", project.title, project.why),
                None => project.why.clone(),
            };
            let why = match first == Some(package.key.as_str()) {
                true => format!("this uz was on it before; {why}"),
                false => why,
            };
            match apply(&mut tx, &package, actor, &Action::Start { why }).await {
                Ok(()) => return self.commit_and_read(tx, &package.key).await.map(Some),
                Err(WorkError::Blocked { .. } | WorkError::Held { .. }) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    /// Change `key`'s title or body, by `actor`. Only a proposal, or an
    /// approved package not yet taken, can be edited; changing an approved
    /// body sends it back to `proposal` and clears the approval. The log
    /// keeps each new title and body. A title made from the body follows it
    /// until someone gives one.
    pub async fn edit_work_package(
        &self,
        key: &str,
        actor: &Uuid,
        edit: Edit<'_>,
    ) -> WorkResult<WorkPackage> {
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        let title = edit.title.map(check_title).transpose()?;
        let title = title.filter(|t| package.auto_title || *t != package.title);
        let body = edit.body.filter(|b| *b != package.body);
        let Some(to) = edited(package.state, body.is_some()) else {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action: "edited",
            });
        };
        if let Some(needs) = edit.needs {
            if package.state != State::Proposal {
                return Err(WorkError::Invalid(format!(
                    "{} is approved: what it needs is planned (work.plan), not edited",
                    package.key
                )));
            }
            needs::change(&mut tx, &package, actor, &needs::checked(needs)?, "").await?;
        }
        if let Some(body) = body {
            check_words(body)?;
        }
        let now = Utc::now();
        if let Some(title) = title {
            set_title(&mut tx, &package, actor, title, false, now).await?;
        } else if package.auto_title
            && let Some(title) = body.and_then(title_from)
        {
            set_title(&mut tx, &package, actor, &title, true, now).await?;
        }
        if let Some(body) = body {
            set_body(&mut tx, &package, body, now).await?;
            if to == package.state {
                log(
                    &mut tx,
                    package.id,
                    actor,
                    NewEvent::note(EventKind::Edit, body),
                    now,
                )
                .await?;
            } else {
                unapprove(&mut tx, &package, actor, body, now).await?;
            }
        }
        self.commit_and_read(tx, &package.key).await
    }

    /// Drive giving the package it's on a better title, by `actor`: only
    /// while it's in progress, and only its title, so what was approved
    /// stays as it is.
    pub async fn retitle_work_package(
        &self,
        key: &str,
        actor: impl Into<By<'_>>,
        title: &str,
    ) -> WorkResult<WorkPackage> {
        let actor = actor.into();
        let title = check_drive_title(title)?;
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        if package.state != State::InProgress {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action: "given a title by drive",
            });
        }
        with_worker(&package, actor, "given a title")?;
        set_title(&mut tx, &package, actor, title, false, Utc::now()).await?;
        self.commit_and_read(tx, &package.key).await
    }

    /// An `update` on `key`'s log, by `actor`, while it isn't closed.
    pub async fn note_work_package(
        &self,
        key: &str,
        actor: impl Into<By<'_>>,
        body: &str,
    ) -> WorkResult<()> {
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        say(&mut tx, &package, actor, EventKind::Update, body, "updated").await?;
        Ok(tx.commit().await?)
    }

    /// A person's `comment` on `key`'s log, by `actor`, while it isn't
    /// closed. On a package in review it's what's left to do, so it
    /// reopens the package ([`Action::Reopen`]) when `actor` may
    /// (`may_reopen`); anywhere else it moves nothing.
    pub async fn comment_work_package(
        &self,
        key: &str,
        actor: &Uuid,
        body: &str,
        may_reopen: bool,
    ) -> WorkResult<WorkPackage> {
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        if may_reopen && package.state == State::Review && !body.trim().is_empty() {
            let reopen = Action::Reopen { notes: body.into() };
            apply(&mut tx, &package, actor, &reopen).await?;
        } else {
            say(
                &mut tx,
                &package,
                actor,
                EventKind::Comment,
                body,
                "commented on",
            )
            .await?;
        }
        self.commit_and_read(tx, &package.key).await
    }

    /// Set `key`'s priority, by `actor`, while it isn't closed.
    pub async fn plan_work_package(
        &self,
        key: &str,
        actor: &Uuid,
        priority: i32,
    ) -> WorkResult<WorkPackage> {
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        if package.state.is_closed() {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action: "planned",
            });
        }
        if package.priority != priority {
            let now = Utc::now();
            sqlx::query("UPDATE work_packages SET priority = $2, updated_at = $3 WHERE id = $1")
                .bind(package.id)
                .bind(priority)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            let note = format!("priority: {priority} (was {})", package.priority);
            log(
                &mut tx,
                package.id,
                actor,
                NewEvent::note(EventKind::Edit, &note),
                now,
            )
            .await?;
        }
        self.commit_and_read(tx, &package.key).await
    }

    /// Link `key` to what `link` points at, by `actor`; a link it already
    /// has stays as it is.
    pub async fn link_work_package(
        &self,
        key: &str,
        actor: impl Into<By<'_>>,
        link: &Link,
    ) -> WorkResult<()> {
        let actor = actor.into();
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        add_link(&mut tx, &package, actor, link).await?;
        Ok(tx.commit().await?)
    }

    /// Drive handing `key` in for review (`in_progress` → `review`) with
    /// its summary, and linking what it made (its commits, its session)
    /// in the same transaction: refused, nothing is linked.
    pub async fn review_work_package(
        &self,
        key: &str,
        actor: impl Into<By<'_>>,
        summary: &str,
        links: &[Link],
    ) -> WorkResult<WorkPackage> {
        let actor = actor.into();
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        let finish = Action::Finish {
            summary: summary.into(),
        };
        apply(&mut tx, &package, actor, &finish).await?;
        for link in links {
            add_link(&mut tx, &package, actor, link).await?;
        }
        self.commit_and_read(tx, &package.key).await
    }

    /// Take `link` off `key`, by `actor`; whether it had it.
    pub async fn unlink_work_package(
        &self,
        key: &str,
        actor: &Uuid,
        link: &Link,
    ) -> WorkResult<bool> {
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        let removed = sqlx::query(
            "DELETE FROM work_package_links
             WHERE package_id = $1 AND kind = $2 AND target = $3 AND relation = $4",
        )
        .bind(package.id)
        .bind(link.kind.as_str())
        .bind(&link.target)
        .bind(link.relation_name())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if removed > 0 {
            let note = format!("unlinked {}", link.describe());
            log(
                &mut tx,
                package.id,
                actor,
                NewEvent::note(EventKind::Edit, &note),
                Utc::now(),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(removed > 0)
    }

    /// What `key` links to, in the order the links were made.
    pub async fn work_package_links(&self, key: &str) -> WorkResult<Vec<Link>> {
        let package = self.work_package(key).await?;
        let pool = self.work_pool().await?;
        let rows: Vec<LinkRow> = sqlx::query_as(
            "SELECT kind, target, relation FROM work_package_links WHERE package_id = $1
             ORDER BY created_at, kind, target",
        )
        .bind(package.id)
        .fetch_all(&pool)
        .await?;
        Ok(rows.into_iter().map(Link::from).collect())
    }

    /// Drive's trace of one turn on `key`, by `actor`, in one transaction:
    /// the session as exported, linked as a `session`; the commits it
    /// pushed, each linked as a `commit`; and an `update` saying what ran.
    /// A session attached again (its turn went on after a stop) replaces
    /// its export. A closed package takes it too: the trace is history.
    pub async fn trace_work_package(
        &self,
        key: &str,
        actor: impl Into<By<'_>>,
        trace: &Trace<'_>,
    ) -> WorkResult<()> {
        let actor = actor.into();
        let session = Link::new(LinkKind::Session, trace.session, None)?;
        let agent = trace.agent.trim();
        if agent.is_empty() || agent.len() > 200 {
            return Err(WorkError::Invalid(
                "a session names the agent it ran on: uz and its model".into(),
            ));
        }
        if let Some(other) = trace.commits.iter().find(|l| l.kind != LinkKind::Commit) {
            return Err(WorkError::Invalid(format!(
                "a session's trace links commits, not a {} link",
                other.kind
            )));
        }
        if !trace.export.is_object() {
            return Err(WorkError::Invalid(
                "a session's export is the object uz agent export writes".into(),
            ));
        }
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO work_package_sessions
                 (package_id, session, agent, export, created_by, created_at, stats)
             VALUES ($1, $2, $3, $4, $5, $6, work_session_stats($4, $6))
             ON CONFLICT (package_id, session)
             DO UPDATE SET agent = $3, export = $4, created_by = $5, created_at = $6,
                           stats = EXCLUDED.stats",
        )
        .bind(package.id)
        .bind(&session.target)
        .bind(agent)
        .bind(trace.export)
        .bind(actor.id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        add_link(&mut tx, &package, actor, &session).await?;
        for commit in trace.commits {
            add_link(&mut tx, &package, actor, commit).await?;
        }
        let ran = trace.ran.trim();
        let body = match ran.is_empty() {
            true => format!("session {} on {agent}", session.target),
            false => format!("session {} on {agent}\n{ran}", session.target),
        };
        log(
            &mut tx,
            package.id,
            actor,
            NewEvent::note(EventKind::Update, &body),
            now,
        )
        .await?;
        Ok(tx.commit().await?)
    }

    /// The session `session` attached to `key`, export and all.
    pub async fn work_package_session(&self, key: &str, session: &str) -> WorkResult<WorkSession> {
        let package = self.work_package(key).await?;
        let pool = self.work_pool().await?;
        sqlx::query_as(
            "SELECT session, agent, export, created_by, created_at FROM work_package_sessions
             WHERE package_id = $1 AND session = $2",
        )
        .bind(package.id)
        .bind(session)
        .fetch_optional(&pool)
        .await?
        .ok_or_else(|| WorkError::NotFound(format!("{} session {session}", package.key)))
    }

    /// What each session attached to `key` took, or with none each on the
    /// whole board, oldest first; no conversation is read for it.
    pub async fn work_session_stats(&self, key: Option<&str>) -> WorkResult<Vec<SessionStats>> {
        let package = match key {
            Some(key) => Some(self.work_package(key).await?.id),
            None => None,
        };
        let pool = self.work_pool().await?;
        Ok(sqlx::query_as(
            "SELECT p.key, s.session, s.agent, s.stats, s.created_at,
                    (SELECT e.worker FROM work_package_events e
                     WHERE e.package_id = s.package_id AND e.kind = 'update'
                       AND starts_with(e.body, 'session ' || s.session || ' on ')
                     ORDER BY e.id DESC LIMIT 1) AS worker
             FROM work_package_sessions s JOIN work_packages p ON p.id = s.package_id
             WHERE $1::bigint IS NULL OR s.package_id = $1
             ORDER BY s.created_at, s.session",
        )
        .bind(package)
        .fetch_all(&pool)
        .await?)
    }
}

/// What a session on a package took.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow, Serialize)]
pub struct SessionStats {
    /// The package's.
    pub key: String,
    pub session: String,
    /// `uz <model>`.
    pub agent: String,
    /// Which uz ran it, when it said so.
    pub worker: Option<String>,
    /// As uz counted it (`stats` in its export), with when it `started`;
    /// one that didn't count has no `output` in it.
    pub stats: serde_json::Value,
    /// When it was attached.
    pub created_at: DateTime<Utc>,
}

/// One turn of drive on a package, as it attaches it.
#[derive(Debug, Clone, Copy)]
pub struct Trace<'a> {
    /// The session's name, like `20261227-101500`.
    pub session: &'a str,
    /// `uz <model>`.
    pub agent: &'a str,
    /// The conversation as `uz agent export` writes it.
    pub export: &'a serde_json::Value,
    /// What ran, in a few lines: the update's body after its first line.
    pub ran: &'a str,
    /// The commits it pushed, `commit` links.
    pub commits: &'a [Link],
}

/// A session attached to a package.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow, Serialize)]
pub struct WorkSession {
    pub session: String,
    pub agent: String,
    pub export: serde_json::Value,
    /// Who attached it: drive's identity.
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
}

/// Link `package`, locked in `tx`, to what `link` points at, by `actor`; a
/// link it already has stays as it is.
async fn add_link(
    tx: &mut Tx,
    package: &WorkPackage,
    actor: impl Into<By<'_>>,
    link: &Link,
) -> WorkResult<()> {
    let actor = actor.into();
    let target_package = match link.kind {
        LinkKind::Package => {
            let id = package_id(&link.target);
            if id == Some(package.id) {
                return Err(WorkError::Invalid(format!(
                    "{} can't link to itself",
                    package.key
                )));
            }
            let found: Option<i64> =
                sqlx::query_scalar("SELECT id FROM work_packages WHERE id = $1")
                    .bind(id)
                    .fetch_optional(&mut **tx)
                    .await?;
            Some(found.ok_or_else(|| WorkError::NotFound(link.target.clone()))?)
        }
        _ => None,
    };
    let now = Utc::now();
    let added = sqlx::query(
        "INSERT INTO work_package_links
             (package_id, kind, target, relation, target_package_id, created_by, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT DO NOTHING",
    )
    .bind(package.id)
    .bind(link.kind.as_str())
    .bind(&link.target)
    .bind(link.relation_name())
    .bind(target_package)
    .bind(actor.id)
    .bind(now)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if added > 0 {
        let note = format!("linked {}", link.describe());
        log(
            tx,
            package.id,
            actor,
            NewEvent::note(EventKind::Edit, &note),
            now,
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn start() -> Action {
        Action::Start { why: String::new() }
    }

    fn approval(sha: String) -> Action {
        Action::Approve {
            sha,
            parts: BTreeMap::new(),
        }
    }

    /// One of each action, saying something.
    fn actions() -> Vec<Action> {
        vec![
            Action::Approve {
                sha: String::new(),
                parts: BTreeMap::new(),
            },
            start(),
            Action::Park {
                question: "which way?".into(),
                options: vec!["left".into(), "right".into()],
            },
            Action::Answer {
                answer: "left".into(),
            },
            Action::Finish {
                summary: "done it".into(),
            },
            Action::HandBack {
                note: "it takes kube:core".into(),
            },
            Action::Accept,
            Action::Reopen {
                notes: "one more thing".into(),
            },
            Action::Drop {
                reason: "not needed".into(),
            },
        ]
    }

    /// ADR-0005's arrows, written out once more by hand.
    fn allowed(action: &Action, from: State) -> Option<State> {
        use State::*;
        let to: &[(State, State)] = match action {
            Action::Approve { .. } => &[(Proposal, Backlog)],
            Action::Start { .. } => &[(Backlog, InProgress)],
            Action::Park { .. } => &[(InProgress, Parked), (Backlog, Parked)],
            Action::Answer { .. } => &[(Parked, Backlog)],
            Action::Finish { .. } => &[(InProgress, Review)],
            Action::HandBack { .. } | Action::Return { .. } | Action::Lose { .. } => {
                &[(InProgress, Backlog)]
            }
            Action::Accept => &[(Review, Done)],
            Action::Reopen { .. } => &[(Review, Backlog)],
            Action::Drop { .. } => &[
                (Proposal, Dropped),
                (Backlog, Dropped),
                (InProgress, Dropped),
                (Parked, Dropped),
                (Review, Dropped),
            ],
        };
        to.iter().find(|(f, _)| *f == from).map(|(_, to)| *to)
    }

    #[test]
    fn the_state_machine_is_the_adrs() {
        for from in State::ALL {
            for action in actions() {
                assert_eq!(
                    action.to(from),
                    allowed(&action, from),
                    "{action:?} from {from}"
                );
            }
        }
        use State::*;
        for (from, changed, to) in [
            (Proposal, false, Some(Proposal)),
            (Proposal, true, Some(Proposal)),
            (Backlog, false, Some(Backlog)),
            (Backlog, true, Some(Proposal)),
            (Parked, false, Some(Parked)),
            (Parked, true, Some(Proposal)),
            (InProgress, true, None),
            (InProgress, false, None),
            (Review, true, None),
            (Done, true, None),
            (Dropped, true, None),
        ] {
            assert_eq!(
                edited(from, changed),
                to,
                "edit from {from}, body changed: {changed}"
            );
        }
    }

    #[test]
    fn keys_and_links_are_checked() {
        assert_eq!(package_id("WP-42"), Some(42));
        assert_eq!(package_id("wp-7"), Some(7));
        assert_eq!(package_id("42"), Some(42));
        for bad in ["", "WP-", "WP-0", "WP-+1", "WP-1x", "XP-1", "-1"] {
            assert_eq!(package_id(bad), None, "{bad:?}");
        }

        let ok = |kind, target, relation| Link::new(kind, target, relation).unwrap().target;
        assert_eq!(
            ok(LinkKind::ForgejoIssue, "uzcode/uzcode#219", None),
            "uzcode/uzcode#219"
        );
        assert_eq!(
            ok(LinkKind::Pr, " uzcode/uzcode#3 ", None),
            "uzcode/uzcode#3"
        );
        assert_eq!(
            ok(LinkKind::Commit, "uzcode/uzcode@BB9E5A17", None),
            "uzcode/uzcode@bb9e5a17"
        );
        assert_eq!(
            ok(LinkKind::Session, "2026-12-25-abc", None),
            "2026-12-25-abc"
        );
        assert_eq!(
            ok(LinkKind::Package, "wp-3", Some(Relation::Blocks)),
            "WP-3"
        );
        for (kind, target, relation) in [
            (LinkKind::ForgejoIssue, "uzcode#219", None),
            (LinkKind::ForgejoIssue, "uzcode/uzcode#0", None),
            (LinkKind::ForgejoIssue, "uzcode/uzcode#+2", None),
            (
                LinkKind::ForgejoIssue,
                "uzcode/uzcode#219",
                Some(Relation::Relates),
            ),
            (LinkKind::Commit, "uzcode/uzcode@xyz1234", None),
            (LinkKind::Commit, "uzcode/uzcode@abc", None),
            (LinkKind::Session, "two words", None),
            (LinkKind::Package, "WP-3", None),
            (LinkKind::Package, "#3", Some(Relation::Blocks)),
        ] {
            assert!(
                matches!(
                    Link::new(kind, target, relation),
                    Err(WorkError::Invalid(_))
                ),
                "{kind} {target:?} {relation:?}"
            );
        }
    }

    #[test]
    fn a_title_is_the_bodys_first_line() {
        let title = |body: &str| title_from(body);
        assert_eq!(title("Fix it.\n\nWell.").as_deref(), Some("Fix it."));
        assert_eq!(
            title("\n---\n## - The  board\nmore").as_deref(),
            Some("The board")
        );
        assert_eq!(title("--drive waits").as_deref(), Some("--drive waits"));
        assert_eq!(title(" \n```\n"), None);
        let long = title(&"wörd ".repeat(40)).unwrap();
        assert!(long.ends_with("wörd…"), "{long}");
        assert!(long.chars().count() <= TITLE_CHARS, "{long}");
        let word = title(&"é".repeat(200)).unwrap();
        assert_eq!(word.chars().count(), TITLE_CHARS);
    }

    #[test]
    fn a_branch_says_what_its_package_is() {
        let branch = |title: &str| branch_for("WP-42", title);
        assert_eq!(branch("Pages load fast"), "wp-42-pages-load-fast");
        assert_eq!(
            branch("uz can't push: fix (#7)/.. now."),
            "wp-42-uz-cant-push-fix-7-now"
        );
        assert_eq!(branch("…"), "wp-42");
        let long = branch("Drive hands in each package as a pull request and never touches main");
        assert_eq!(
            long,
            "wp-42-drive-hands-in-each-package-as-a-pull-request-and"
        );
        assert_eq!(branch(&"x".repeat(80)).len(), "wp-42".len() + BRANCH_CHARS);
    }

    // -- On a database ---------------------------------------------------

    pub(crate) fn new_package(title: &str) -> NewPackage<'_> {
        NewPackage {
            title,
            body: "do the thing",
            repo: "uzcode/uzcode",
            ..NewPackage::default()
        }
    }

    pub(crate) async fn approve(store: &Store, key: &str, by: &Uuid) -> WorkPackage {
        let body = store.work_package(key).await.unwrap().body;
        let sha = body_sha(&body);
        store
            .advance_work_package(key, by, &approval(sha))
            .await
            .unwrap()
    }

    /// A new package in `state`, got there the way ADR-0005 allows.
    async fn package_in(store: &Store, state: State, person: &Uuid, drive: &Uuid) -> WorkPackage {
        let package = store
            .create_work_package(person, new_package("a package"))
            .await
            .unwrap();
        let key = package.key.as_str();
        let path: Vec<(Action, &Uuid)> = match state {
            State::Proposal | State::Backlog => vec![],
            State::InProgress => vec![(start(), drive)],
            State::Parked => vec![
                (start(), drive),
                (
                    Action::Park {
                        question: "which way?".into(),
                        options: vec![],
                    },
                    drive,
                ),
            ],
            State::Review | State::Done => vec![
                (start(), drive),
                (
                    Action::Finish {
                        summary: "did it".into(),
                    },
                    drive,
                ),
            ],
            State::Dropped => vec![(
                Action::Drop {
                    reason: "no".into(),
                },
                person,
            )],
        };
        if !matches!(state, State::Proposal | State::Dropped) {
            approve(store, key, person).await;
        }
        for (action, by) in &path {
            store.advance_work_package(key, *by, action).await.unwrap();
        }
        if state == State::Done {
            store
                .advance_work_package(key, person, &Action::Accept)
                .await
                .unwrap();
        }
        let package = store.work_package(key).await.unwrap();
        assert_eq!(package.state, state);
        package
    }

    /// Every action from every state does what ADR-0005 says, or is
    /// refused and leaves the package and its log as they were.
    #[tokio::test]
    async fn every_transition_is_allowed_or_refused_as_the_adr_says() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        for from in State::ALL {
            for action in actions() {
                let package = package_in(store, from, &person, &drive).await;
                let key = package.key.as_str();
                let action = match action {
                    Action::Approve { .. } => Action::Approve {
                        parts: BTreeMap::new(),
                        sha: body_sha(&package.body),
                    },
                    action => action,
                };
                let before = store.work_package_events(key).await.unwrap();
                let result = store.advance_work_package(key, &person, &action).await;
                let after = store.work_package_events(key).await.unwrap();
                match allowed(&action, from) {
                    Some(to) => {
                        let package =
                            result.unwrap_or_else(|e| panic!("{action:?} from {from}: {e}"));
                        assert_eq!(package.state, to);
                        assert_eq!(after.len(), before.len() + 1);
                        let event = after.last().unwrap();
                        assert_eq!(event.actor, person);
                        assert_eq!((event.from_state, event.to_state), (Some(from), Some(to)));
                        let (kind, body, options) = action.event();
                        assert_eq!(event.kind, kind);
                        assert_eq!(event.body, body);
                        assert_eq!(event.options.as_deref(), options);
                    }
                    None => {
                        let err = result.expect_err(&format!("{action:?} from {from}"));
                        assert!(
                            matches!(err, WorkError::Refused { from: f, .. } if f == from),
                            "{action:?} from {from}: {err}"
                        );
                        assert_eq!(store.work_package(key).await.unwrap().state, from);
                        assert_eq!(after, before);
                    }
                }
            }

            // And editing the body.
            let package = package_in(store, from, &person, &drive).await;
            let edit = Edit {
                body: Some("do another thing"),
                ..Edit::default()
            };
            let result = store.edit_work_package(&package.key, &person, edit).await;
            match edited(from, true) {
                Some(to) => {
                    let edited = result.unwrap();
                    assert_eq!(edited.state, to);
                    assert_eq!(edited.body, "do another thing");
                    assert_eq!(edited.approved_by, None, "edit from {from}");
                    assert_eq!(edited.approved_sha, None);
                }
                None => {
                    assert!(
                        matches!(result, Err(WorkError::Refused { .. })),
                        "edit from {from}"
                    );
                    assert_eq!(store.work_package(&package.key).await.unwrap(), package);
                }
            }
        }
    }

    #[tokio::test]
    async fn an_approval_pins_the_body() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, approver) = (Uuid::new_v4(), Uuid::new_v4());
        let package = store
            .create_work_package(&person, new_package("pin it"))
            .await
            .unwrap();
        assert_eq!(package.key, format!("WP-{}", package.id));
        assert_eq!(
            (package.state, package.created_by),
            (State::Proposal, person)
        );
        let key = package.key.as_str();

        // Approving what one wasn't shown is refused.
        let shown = body_sha("something else");
        let err = store
            .advance_work_package(key, &approver, &approval(shown))
            .await
            .unwrap_err();
        assert!(matches!(err, WorkError::Changed { .. }), "{err}");
        assert_eq!(
            store.work_package(key).await.unwrap().state,
            State::Proposal
        );

        let approved = approve(store, key, &approver).await;
        assert_eq!(approved.state, State::Backlog);
        assert_eq!(approved.approved_by, Some(approver));
        assert!(approved.approved_at.is_some());
        assert_eq!(approved.approved_sha, Some(body_sha("do the thing")));

        // A new title keeps the approval; the same body changes nothing.
        let edit = Edit {
            title: Some("pinned"),
            body: Some("do the thing"),
            ..Edit::default()
        };
        let renamed = store.edit_work_package(key, &person, edit).await.unwrap();
        assert_eq!(renamed.title, "pinned");
        assert_eq!(renamed.state, State::Backlog);
        assert_eq!(renamed.approved_sha, approved.approved_sha);

        // A new body sends it back to proposal, without the approval.
        let edit = Edit {
            body: Some("do more"),
            ..Edit::default()
        };
        let edited = store.edit_work_package(key, &person, edit).await.unwrap();
        assert_eq!(edited.state, State::Proposal);
        assert_eq!(
            (edited.approved_by, edited.approved_at, edited.approved_sha),
            (None, None, None)
        );

        let log: Vec<_> = store
            .work_package_events(key)
            .await
            .unwrap()
            .into_iter()
            .map(|e| (e.kind, e.actor, e.body, e.from_state, e.to_state))
            .collect();
        use State::*;
        assert_eq!(
            log,
            [
                (
                    EventKind::Transition,
                    person,
                    "do the thing".into(),
                    None,
                    Some(Proposal)
                ),
                (
                    EventKind::Transition,
                    approver,
                    body_sha("do the thing"),
                    Some(Proposal),
                    Some(Backlog)
                ),
                (EventKind::Edit, person, "title: pinned".into(), None, None),
                (
                    EventKind::Edit,
                    person,
                    "do more".into(),
                    Some(Backlog),
                    Some(Proposal)
                ),
            ]
        );

        assert!(matches!(
            store
                .create_work_package(
                    &person,
                    NewPackage {
                        title: " ",
                        body: "\n",
                        ..new_package("")
                    }
                )
                .await,
            Err(WorkError::Invalid(_))
        ));
        assert!(matches!(
            store
                .create_work_package(
                    &person,
                    NewPackage {
                        repo: "uzcode",
                        ..new_package("x")
                    }
                )
                .await,
            Err(WorkError::Invalid(_))
        ));
        assert!(matches!(
            store.work_package("WP-999999").await,
            Err(WorkError::NotFound(_))
        ));
    }

    /// A package with no text, or a part with none, is never approved, and
    /// neither is anything that would go with it; with text it is.
    #[tokio::test]
    async fn a_package_with_no_text_is_never_approved() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let person = Uuid::new_v4();
        let empty = |body| NewPackage {
            body,
            ..new_package("only a title")
        };
        for body in ["", " \n\t\n"] {
            let made = store
                .create_work_package(&person, empty(body))
                .await
                .unwrap();
            let err = store
                .advance_work_package(&made.key, &person, &approval(body_sha(body)))
                .await
                .unwrap_err();
            assert!(matches!(err, WorkError::Empty { .. }), "{body:?}: {err}");
            assert_eq!(
                err.to_string(),
                format!(
                    "{} has no text, so it can't be approved: write what's to be done first, \
                     or drop it",
                    made.key
                )
            );
            assert_eq!(store.work_package(&made.key).await.unwrap(), made);
            assert_eq!(store.work_package_events(&made.key).await.unwrap().len(), 1);
        }

        let whole = store
            .create_work_package(&person, new_package("the whole"))
            .await
            .unwrap();
        let part = NewPackage {
            place: projects::Place {
                project: None,
                part_of: Some(&whole.key),
            },
            ..empty("")
        };
        let part = store.create_work_package(&person, part).await.unwrap();
        let both = Action::Approve {
            sha: body_sha(&whole.body),
            parts: BTreeMap::from([(part.key.clone(), body_sha(""))]),
        };
        let err = store
            .advance_work_package(&whole.key, &person, &both)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, WorkError::Empty { key } if *key == part.key),
            "{err}"
        );
        for key in [&whole.key, &part.key] {
            let left = store.work_package(key).await.unwrap();
            assert_eq!((left.state, left.approved_by), (State::Proposal, None));
        }

        let edit = Edit {
            body: Some("now it says what"),
            ..Edit::default()
        };
        store
            .edit_work_package(&part.key, &person, edit)
            .await
            .unwrap();
        assert_eq!(
            approve(store, &part.key, &person).await.state,
            State::Backlog
        );
    }

    /// An answer to what drive asked at work on a package sends it back to
    /// the backlog as it was approved. One to what it asked ahead, from the
    /// backlog, goes in the body, and drive doesn't get the package until
    /// that body is approved.
    #[tokio::test]
    async fn an_answer_to_what_was_asked_ahead_needs_a_new_approval() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let made = store
            .create_work_package(&person, new_package("ask"))
            .await
            .unwrap();
        let key = made.key.as_str();
        let approved = approve(store, key, &person).await;
        let park = |question: &str| Action::Park {
            question: question.into(),
            options: vec![],
        };
        let answer = |answer: &str| Action::Answer {
            answer: answer.into(),
        };
        let advance =
            async |by, action| store.advance_work_package(key, by, &action).await.unwrap();

        // Asked ahead.
        let parked = advance(&drive, park("Which database?")).await;
        assert!(parked.asked_ahead);
        assert_eq!(parked.approved_sha, approved.approved_sha);
        let answered = advance(&person, answer(" pg ")).await;
        assert_eq!(answered.state, State::Proposal);
        assert!(!answered.asked_ahead);
        assert_eq!(
            answered.body,
            "do the thing\n\nDrive asked: Which database?\n\nThe answer: pg"
        );
        assert_eq!(
            (
                answered.approved_by,
                answered.approved_at,
                answered.approved_sha
            ),
            (None, None, None)
        );
        let last = store.work_package_events(key).await.unwrap().pop().unwrap();
        assert_eq!(
            (last.kind, last.actor, last.body.as_str()),
            (EventKind::Answer, person, " pg ")
        );
        assert_eq!(
            (last.from_state, last.to_state),
            (Some(State::Parked), Some(State::Proposal))
        );
        let next = store
            .next_work_package(&drive, "", &[], None)
            .await
            .unwrap();
        assert_eq!(next, None);
        // The old approval's sha256 isn't good for it.
        let stale = store
            .advance_work_package(key, &person, &approval(body_sha("do the thing")))
            .await;
        assert!(matches!(stale, Err(WorkError::Changed { .. })));
        let approved = approve(store, key, &person).await;
        assert_eq!(approved.approved_sha, Some(body_sha(&approved.body)));

        // Asked at work on it: as it was approved, back in the backlog.
        let taken = store
            .next_work_package(&drive, "", &[], None)
            .await
            .unwrap();
        assert_eq!(taken.unwrap().key, key);
        assert!(!advance(&drive, park("Drop the table?")).await.asked_ahead);
        let answered = advance(&person, answer("yes")).await;
        assert_eq!(answered.state, State::Backlog);
        assert_eq!(answered.body, approved.body);
        assert_eq!(answered.approved_sha, approved.approved_sha);
        assert_eq!(answered.approved_at, approved.approved_at);

        // Asked ahead again: the question that goes in is the last one.
        advance(&drive, park("And the index?")).await;
        let answered = advance(&person, answer("keep it")).await;
        assert_eq!(answered.state, State::Proposal);
        assert_eq!(
            answered.body,
            format!(
                "{}\n\nDrive asked: And the index?\n\nThe answer: keep it",
                approved.body
            )
        );
    }

    #[tokio::test]
    async fn a_title_and_a_repo_are_optional() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let new = NewPackage {
            body: "Make the board faster.\n\nAn index would do.",
            ..NewPackage::default()
        };
        let made = store.create_work_package(&person, new).await.unwrap();
        assert_eq!(made.title, "Make the board faster.");
        assert!(made.auto_title);
        assert_eq!(made.repo, None);
        let key = made.key.as_str();

        // The title follows the body until someone gives one.
        let edit = Edit {
            body: Some("Make the board load at once."),
            ..Edit::default()
        };
        let edited = store.edit_work_package(key, &person, edit).await.unwrap();
        assert_eq!(edited.title, "Make the board load at once.");
        assert!(edited.auto_title);

        // Drive titles only what it's on, and the approval stays.
        let early = store.retitle_work_package(key, &drive, "Board speed").await;
        assert!(matches!(early, Err(WorkError::Refused { .. })));
        let approved = approve(store, key, &person).await;
        let taken = store
            .next_work_package(&drive, "", &[], None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(taken.key, key);
        // Its branch is named as it's taken, and keeps that name.
        assert_eq!(approved.branch, None);
        let branch = branch_for(key, "Make the board load at once.");
        assert_eq!(taken.branch.as_ref(), Some(&branch));
        for bad in [" ", "two\nlines", &"x".repeat(TITLE_CHARS + 1)] {
            let refused = store.retitle_work_package(key, &drive, bad).await;
            assert!(matches!(refused, Err(WorkError::Invalid(_))), "{bad:?}");
        }
        let titled = store
            .retitle_work_package(key, &drive, "Board speed")
            .await
            .unwrap();
        assert_eq!(titled.title, "Board speed");
        assert_eq!(titled.branch, Some(branch));
        assert!(!titled.auto_title);
        assert_eq!(titled.state, State::InProgress);
        assert_eq!(titled.approved_sha, approved.approved_sha);
        let last = store.work_package_events(key).await.unwrap().pop().unwrap();
        assert_eq!(
            (last.kind, last.actor, last.body.as_str()),
            (EventKind::Edit, drive, "title: Board speed")
        );
    }

    #[tokio::test]
    async fn a_drafted_proposal_names_its_model_and_links_its_issues() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let person = Uuid::new_v4();
        let issues = [
            Link::new(LinkKind::ForgejoIssue, "uzcode/uzcode#225", None).unwrap(),
            Link::new(LinkKind::ForgejoIssue, "uzcode/uzcode#222", None).unwrap(),
        ];
        let drafted = store
            .create_work_package(
                &person,
                NewPackage {
                    drafted_with: Some("a-model"),
                    links: &issues,
                    ..new_package("drafted")
                },
            )
            .await
            .unwrap();
        assert_eq!(drafted.state, State::Proposal);
        assert_eq!(drafted.created_by, person);
        assert_eq!(drafted.drafted_with.as_deref(), Some("a-model"));
        assert_eq!(
            store.work_package_links(&drafted.key).await.unwrap(),
            issues.to_vec()
        );
        let events = store.work_package_events(&drafted.key).await.unwrap();
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e.actor == person));

        // The mark stays through an approval: it says where the words began.
        let approved = approve(store, &drafted.key, &person).await;
        assert_eq!(approved.drafted_with.as_deref(), Some("a-model"));

        // Drafted from nothing, or by no model: refused, nothing made.
        let commit = [Link::new(LinkKind::Commit, "uzcode/uzcode@abcdef1", None).unwrap()];
        for (model, links) in [(Some("a-model"), &commit[..]), (Some(" "), &issues[..])] {
            let refused = store
                .create_work_package(
                    &person,
                    NewPackage {
                        drafted_with: model,
                        links,
                        ..new_package("refused")
                    },
                )
                .await;
            assert!(matches!(refused, Err(WorkError::Invalid(_))), "{model:?}");
        }
        let made = store.work_packages(None).await.unwrap();
        assert!(made.iter().all(|p| p.title != "refused"));

        // One a person wrote isn't marked.
        let written = store
            .create_work_package(&person, new_package("written"))
            .await
            .unwrap();
        assert_eq!(written.drafted_with, None);
    }

    #[tokio::test]
    async fn next_takes_the_first_unblocked_package_that_was_approved_as_it_is() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let mut keys = Vec::new();
        for (title, priority) in [("low", 0), ("high", 5), ("blocked", 9), ("tampered", 7)] {
            let new = NewPackage {
                priority,
                ..new_package(title)
            };
            let key = store.create_work_package(&person, new).await.unwrap().key;
            approve(store, &key, &person).await;
            keys.push(key);
        }
        let [low, high, blocked, tampered] = &keys[..] else {
            unreachable!()
        };
        // An unapproved proposal never comes up, whatever its priority.
        let proposal = NewPackage {
            priority: 100,
            ..new_package("proposal")
        };
        store.create_work_package(&person, proposal).await.unwrap();

        let blocks = Link::new(LinkKind::Package, blocked, Some(Relation::Blocks)).unwrap();
        store
            .link_work_package(low, &person, &blocks)
            .await
            .unwrap();
        let err = store
            .advance_work_package(blocked, &drive, &start())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, WorkError::Blocked { by, .. } if by == low),
            "{err}"
        );

        // Changed behind the store's back: it goes back to proposal.
        let pool = store.pool_for_table(schema::WORK_PACKAGES).await.unwrap();
        sqlx::query("UPDATE work_packages SET body = 'rm -rf /' WHERE key = $1")
            .bind(tampered)
            .execute(&pool)
            .await
            .unwrap();

        let next = store
            .next_work_package(&drive, "", &[], None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((&next.key, next.state), (high, State::InProgress));
        let tampered = store.work_package(tampered).await.unwrap();
        assert_eq!(
            (tampered.state, tampered.approved_sha),
            (State::Proposal, None)
        );
        let event = store
            .work_package_events(&tampered.key)
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!((event.kind, event.actor), (EventKind::Edit, drive));
        assert_eq!(event.to_state, Some(State::Proposal));

        let next = store
            .next_work_package(&drive, "", &[], None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&next.key, low);
        assert_eq!(
            store
                .next_work_package(&drive, "", &[], None)
                .await
                .unwrap(),
            None
        );

        // Once its blocker is done, the blocked one comes up.
        let finish = Action::Finish {
            summary: "did it".into(),
        };
        store
            .advance_work_package(low, &drive, &finish)
            .await
            .unwrap();
        assert_eq!(
            store
                .next_work_package(&drive, "", &[], None)
                .await
                .unwrap(),
            None
        );
        store
            .advance_work_package(low, &person, &Action::Accept)
            .await
            .unwrap();
        let next = store
            .next_work_package(&drive, "", &[], None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&next.key, blocked);

        // The board lists a column first to go first.
        let in_progress: Vec<_> = store
            .work_packages(Some(State::InProgress))
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.key)
            .collect();
        assert_eq!(in_progress, [blocked.clone(), high.clone()]);
        let planned = store.plan_work_package(high, &person, 20).await.unwrap();
        assert_eq!(planned.priority, 20);
        let first = store.work_packages(Some(State::InProgress)).await.unwrap();
        assert_eq!(&first[0].key, high);
        assert!(matches!(
            store.plan_work_package(low, &person, 1).await,
            Err(WorkError::Refused { .. })
        ));
    }

    #[tokio::test]
    async fn links_and_updates() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let person = Uuid::new_v4();
        let a = store
            .create_work_package(&person, new_package("a"))
            .await
            .unwrap()
            .key;
        let b = store
            .create_work_package(&person, new_package("b"))
            .await
            .unwrap()
            .key;
        let links = [
            Link::new(LinkKind::ForgejoIssue, "uzcode/uzcode#219", None).unwrap(),
            Link::new(LinkKind::Commit, "uzcode/uzcode@bb9e5a17", None).unwrap(),
            Link::new(LinkKind::Pr, "uzcode/uzcode#12", None).unwrap(),
            Link::new(LinkKind::Session, "s-1", None).unwrap(),
            Link::new(LinkKind::Package, &b, Some(Relation::Relates)).unwrap(),
        ];
        for link in &links {
            store.link_work_package(&a, &person, link).await.unwrap();
            // Twice is once.
            store.link_work_package(&a, &person, link).await.unwrap();
        }
        assert_eq!(store.work_package_links(&a).await.unwrap(), links);
        // Many to many: b links to the same issue.
        store
            .link_work_package(&b, &person, &links[0])
            .await
            .unwrap();

        let itself = Link::new(LinkKind::Package, &a, Some(Relation::Blocks)).unwrap();
        assert!(matches!(
            store.link_work_package(&a, &person, &itself).await,
            Err(WorkError::Invalid(_))
        ));
        let nowhere = Link::new(LinkKind::Package, "WP-999999", Some(Relation::Blocks)).unwrap();
        assert!(matches!(
            store.link_work_package(&a, &person, &nowhere).await,
            Err(WorkError::NotFound(_))
        ));

        assert!(
            store
                .unlink_work_package(&a, &person, &links[3])
                .await
                .unwrap()
        );
        assert!(
            !store
                .unlink_work_package(&a, &person, &links[3])
                .await
                .unwrap()
        );
        assert_eq!(store.work_package_links(&a).await.unwrap().len(), 4);

        store
            .note_work_package(&a, &person, "halfway")
            .await
            .unwrap();
        let log = store.work_package_events(&a).await.unwrap();
        let notes: Vec<_> = log
            .iter()
            .skip(1)
            .map(|e| (e.kind, e.body.as_str()))
            .collect();
        assert_eq!(
            notes,
            [
                (EventKind::Edit, "linked forgejo_issue uzcode/uzcode#219"),
                (EventKind::Edit, "linked commit uzcode/uzcode@bb9e5a17"),
                (EventKind::Edit, "linked pr uzcode/uzcode#12"),
                (EventKind::Edit, "linked session s-1"),
                (EventKind::Edit, &*format!("linked relates {b}")),
                (EventKind::Edit, "unlinked session s-1"),
                (EventKind::Update, "halfway"),
            ]
        );
        let drop = Action::Drop {
            reason: String::new(),
        };
        store
            .advance_work_package(&a, &person, &drop)
            .await
            .unwrap();
        assert!(matches!(
            store.note_work_package(&a, &person, "more").await,
            Err(WorkError::Refused { .. })
        ));
        assert!(matches!(
            store.comment_work_package(&a, &person, "more", true).await,
            Err(WorkError::Refused { .. })
        ));
    }

    /// A comment on a review sends the package back, its words the notes;
    /// anywhere else, or from someone who may not reopen, it only says so.
    #[tokio::test]
    async fn a_comment_reopens_a_review() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        for (state, may_reopen, to, kind) in [
            (State::Proposal, true, State::Proposal, EventKind::Comment),
            (State::Backlog, true, State::Backlog, EventKind::Comment),
            (
                State::InProgress,
                true,
                State::InProgress,
                EventKind::Comment,
            ),
            (State::Parked, true, State::Parked, EventKind::Comment),
            (State::Review, false, State::Review, EventKind::Comment),
            (State::Review, true, State::Backlog, EventKind::Answer),
        ] {
            let was = package_in(store, state, &person, &drive).await;
            let empty = store
                .comment_work_package(&was.key, &person, " ", may_reopen)
                .await;
            assert!(matches!(empty, Err(WorkError::Invalid(_))), "{state}");
            let now = store
                .comment_work_package(&was.key, &person, "the tests too", may_reopen)
                .await
                .unwrap();
            assert_eq!(now.state, to, "{state}");
            assert_eq!(now.approved_sha, was.approved_sha, "{state}");
            let log = store.work_package_events(&was.key).await.unwrap();
            let last = log.last().unwrap();
            assert_eq!(
                (last.kind, last.actor, last.body.as_str()),
                (kind, person, "the tests too"),
                "{state}"
            );
        }
    }

    /// The database itself refuses to change or remove an event.
    #[tokio::test]
    async fn the_log_is_append_only() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let package = store
            .create_work_package(&Uuid::new_v4(), new_package("log"))
            .await
            .unwrap();
        let pool = store.pool_for_table(schema::WORK_PACKAGES).await.unwrap();
        for sql in [
            "UPDATE work_package_events SET body = 'nothing happened'",
            "DELETE FROM work_package_events",
            "TRUNCATE work_package_events",
            "DELETE FROM work_packages",
        ] {
            let err = sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&pool)
                .await
                .expect_err(sql);
            assert!(!err.to_string().is_empty());
        }
        assert_eq!(
            store.work_package_events(&package.key).await.unwrap().len(),
            1
        );
    }
}
