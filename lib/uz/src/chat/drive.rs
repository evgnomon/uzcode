// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz --drive` (or `UZ_DRIVE=1`, or `drive: true` under `uz:` in
//! `config.yaml`): uz drives instead of waiting to be driven.
//!
//! - It suggests. When the session starts, and after each task the user
//!   gives it, uz sends the model a "what next" turn of its own. That turn
//!   carries the open milestones of the forge repo and what uz has learned
//!   about the user. The model asks one question, its best pick first, or a
//!   few short ones when it can't tell what the user wants.
//! - It learns. The answers to those questions go in
//!   `~/.local/state/uzcode/drive.md`, and so do the notes the model makes
//!   with `drive remember`. The next suggestion reads them.
//! - It takes approved work first (uzcode/uzcode#226). Before every turn
//!   uz asks the board for the next work package someone approved
//!   (`POST /work/next`, see [`packages`]). When there is one, it clears
//!   the context and builds the turn only from the package's body (checked
//!   against the sha256 it was approved with) and the answers given on it.
//!   Linked issues are named, never quoted. It refuses a package whose body
//!   isn't the approved one, and parks it. `drive decide` and `drive park`
//!   then write in the package's log. Only when the board has nothing for
//!   it does uz follow a Forgejo milestone as below. That is the overlap
//!   while the board fills, and `--no-drive-forgejo`
//!   (`UZ_NO_DRIVE_FORGEJO`, `no_drive_forgejo:`) turns it off.
//! - It follows a milestone. When the user picks one, the model calls
//!   `drive follow`, and uz loops over the milestone's issues. For each one
//!   it takes the oldest open issue nothing open blocks, clears the context,
//!   and hands the model the milestone's goal with the issue and its
//!   comments. After the turn it checks the issue on the forge. An issue
//!   still open after two tries is skipped. If the open count hasn't gone
//!   down in three issues, a triage turn trims the milestone. Once nothing
//!   is open, a review turn closes the milestone or adds what's missing.
//!   Esc stops the loop.
//! - It doesn't wait on the user while it follows. The user and uz drive
//!   together through the tickets: uz asks there, the user answers there
//!   when they come by (twice a day, every other day), and has the last
//!   word. A turn on a milestone runs alone: `ask_user` doesn't wait. What
//!   can be undone, the model decides itself and writes on the issue
//!   (`drive decide`); the user vetoes by replying. What can't (deleting
//!   data, an outside party, money, something only the user has) parks the
//!   issue: `drive park` puts the question on it and the `parked` label, and
//!   the loop goes on with the others. A reply to the question unparks it.
//!   Following starts with a runway turn: the questions the coming issues
//!   will need go on their tickets before uz gets to them, so the answers
//!   are in by then. When nothing is left that uz can do alone (only
//!   parked, skipped or blocked issues, or none), it doesn't wait there: a
//!   turn of its own picks the next milestone and follows it, and uz comes
//!   back to the one it left once an answer is on one of its parked issues.
//!   Only when no milestone can move without the user does uz wait, looking
//!   for answers every few minutes. A digest says what was closed, decided
//!   and parked when uz leaves a milestone, and the next turn starts with it.
//!   Nothing a command runs waits on a terminal either: no editor, no
//!   password prompt, gpg never asks for a PIN (see [`quiet_env`]). The
//!   secrets the commands need come from the desktop keyring; the ones it
//!   lacks (`uz secret keyring check`) go in the "what next" question while
//!   the user is there, and on the issues in the runway turn.
//! - It doesn't leave what can't be undone to the model. While it runs
//!   alone, the bash tool refuses, in code, force pushes, pushes to `main`,
//!   `rm` outside the work tree, `kubectl delete`/`helm uninstall` and
//!   dropping data (see [`guard`](super::guard)), and parks the issue with
//!   the command as the question. The user's yes there lets the next try on
//!   the issue take that kind of step.
//!
//! Where milestones come from is `--drive-repo` (`UZ_DRIVE_REPO`,
//! `drive_repo:`): a whole forge (`git.clusterlean.com`, every repo the
//! token sees), an owner on it (`git.clusterlean.com/uzcode`) or one repo
//! (`git.clusterlean.com/uzcode/uzcode`); else the `origin` of the repo uz
//! starts in. The token is `UZ_DRIVE_TOKEN`, else forgejo-cli's (`fj`).

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use super::guard::{self, Kind, Refusal};
use super::out;

mod packages;

/// `--drive` is on; set once at start.
pub static DRIVE: AtomicBool = AtomicBool::new(false);

/// A "what next" turn is running, so its questions and answers are kept.
static SUGGESTING: AtomicBool = AtomicBool::new(false);

/// A turn on a milestone is running: nobody is at the terminal.
static ALONE: AtomicBool = AtomicBool::new(false);

/// The issue the loop is on, for `decide` and `park` without one.
static CURRENT: Mutex<Option<u64>> = Mutex::new(None);

/// The work package the turn is on, for `decide` and `park` without an
/// issue, and for parking what's refused.
static PACKAGE: Mutex<Option<String>> = Mutex::new(None);

/// What the model decided and parked since following began, for the digest.
static LOG: Mutex<Vec<Logged>> = Mutex::new(Vec::new());

/// The last digest, for the next suggestion to start with.
static DIGEST: Mutex<Option<String>> = Mutex::new(None);

/// The label of an issue that waits for the user's answer.
const PARKED: &str = "parked";
/// What marks uz's own comments, so a reply after them can be told apart.
const MARK: &str = "<!-- uz:";
const MARK_PARK: &str = "<!-- uz:park -->";
const MARK_DECIDED: &str = "<!-- uz:decided -->";
/// Before a kind's tag, what marks a question about a command uz refused.
const MARK_REFUSED: &str = "<!-- uz:refused ";

/// The kinds of refused steps the user said yes to on the issue the loop
/// is on, for its turn.
static GRANTED: Mutex<BTreeSet<Kind>> = Mutex::new(BTreeSet::new());

/// The kinds refused this turn: one question goes up for each.
static REFUSED: Mutex<BTreeSet<Kind>> = Mutex::new(BTreeSet::new());
/// How long uz waits between looks for answers, when only parked issues
/// are left.
const POLL: Duration = Duration::from_secs(600);

/// A decision or a question the model left on an issue.
struct Logged {
    repo: String,
    issue: u64,
    parked: bool,
    text: String,
    url: String,
}

/// The milestone `drive follow` picked, its repo and number, for the loop
/// to start on once the turn is over.
static WANT: Mutex<Option<(String, u64)>> = Mutex::new(None);

/// The repo of the milestone the loop follows, for the `drive` tool's
/// actions that name no repo.
static FOLLOWING: Mutex<Option<String>> = Mutex::new(None);

/// How many issues in a row may leave the open count where it was before
/// a triage turn.
const STUCK_AFTER: usize = 3;
/// How many tries an issue gets before it is skipped.
const TRIES: u32 = 2;
/// The most lines of `drive.md` a suggestion reads, the newest.
const KNOWN_LINES: usize = 40;

pub(super) fn on() -> bool {
    DRIVE.load(Ordering::Relaxed)
}

fn note(text: &str) {
    out::note(&format!("drive: {text}"));
}

/// The next line uz sends on its own, and how.
pub(super) struct Step {
    pub line: String,
    /// The context is cleared before the line goes.
    pub fresh: bool,
    /// It is a "what next" turn.
    pub suggesting: bool,
    /// Nobody is at the terminal for it: a turn on a milestone.
    pub alone: bool,
    /// Nothing to send: wait this long (Esc stops it), then ask again.
    pub wait: Option<Duration>,
}

impl Step {
    fn turn(line: String) -> Self {
        Step {
            line,
            fresh: true,
            suggesting: false,
            alone: true,
            wait: None,
        }
    }
}

/// What the loop knows about the milestone it follows.
struct Follow {
    /// `owner/name`.
    repo: String,
    id: u64,
    title: String,
    goal: String,
    started: chrono::DateTime<chrono::Local>,
    last: Last,
    tries: BTreeMap<u64, u32>,
    skipped: BTreeSet<u64>,
    /// The issues it saw closed.
    closed: BTreeSet<u64>,
    /// The workable count (open, not parked) when following began and
    /// after each issue.
    counts: Vec<usize>,
    /// `counts.len()` at the last triage.
    triaged: usize,
    reviewed: bool,
    /// The runway turn went out.
    planned: bool,
    /// When nothing is left to work on: the parked issues waiting for the
    /// user's answer, and why uz leaves the milestone.
    waits: Vec<u64>,
    why: String,
}

/// A milestone uz left because every open issue in it waits for the
/// user: it comes back once one of `parked` has an answer, loses its
/// label or closes.
struct Waiting {
    repo: String,
    id: u64,
    title: String,
    parked: Vec<u64>,
}

/// What the loop sent last.
#[derive(Clone, Copy, PartialEq)]
enum Last {
    Nothing,
    Issue(u64),
    Other,
}

/// The driver: what it sends next, and the milestone it follows.
#[derive(Default)]
pub(super) struct Drive {
    suggest: bool,
    /// At least one suggestion went out in this session.
    suggested: bool,
    follow: Option<Follow>,
    /// uz left a milestone on its own: a turn picks the next one, with
    /// why it left and that milestone's digest.
    pick: Option<String>,
    /// Milestones left waiting for the user's answers.
    waiting: Vec<Waiting>,
    /// Milestones set aside for one that waited and got an answer: uz
    /// goes back to them first.
    interrupted: Vec<(String, u64)>,
    /// Milestones left done, or with nothing uz can do alone, in this
    /// session: not followed again until the user picks them.
    passed: BTreeSet<(String, u64)>,
    /// uz said it waits for answers, and does.
    polling: bool,
    /// The pick turn is the one that went out last.
    picking: bool,
    /// The issues skipped in a milestone uz left, kept for when it comes
    /// back, so they don't take their tries again.
    skipped: BTreeMap<(String, u64), BTreeSet<u64>>,
    /// The work package the last turn was on.
    package: Option<String>,
    /// The user stopped uz: it takes no package until their next task is
    /// done or they pick a milestone.
    hold: bool,
    /// Why the board can't be read was said; not again until it can.
    board_said: bool,
    /// uz said it waits for approved work on the board.
    board_waiting: bool,
}

impl Drive {
    /// A driver that comes with a suggestion first.
    pub(super) fn new() -> Self {
        Self {
            suggest: true,
            ..Self::default()
        }
    }

    /// The user's own task is done: a suggestion comes next.
    pub(super) fn after_task(&mut self) {
        self.hold = false;
        if self.follow.is_none() {
            self.suggest = true;
        }
    }

    /// The user stopped what uz sent, or it failed: the prompt is theirs.
    pub(super) async fn stopped(&mut self) {
        take_want();
        self.hold = true;
        self.board_waiting = false;
        if let Some(key) = self.package.take() {
            note(&format!(
                "stopped working on {key}; it stays in progress on the board"
            ));
            set_package(None);
        }
        self.suggest = false;
        self.pick = None;
        self.picking = false;
        self.waiting.clear();
        self.interrupted.clear();
        self.polling = false;
        set_following(None);
        if let Some(follow) = self.follow.take() {
            note(&format!("stopped following \"{}\"", follow.title));
            digest(&follow).await;
        }
    }

    /// The line to send next, if uz has one; else the user's turn.
    ///
    /// When a milestone it follows has nothing left uz can do alone, uz
    /// doesn't wait there: a turn of its own picks the next milestone, and
    /// it comes back to the one it left once an answer is on one of its
    /// parked issues. It only waits when no milestone can move without
    /// the user.
    pub(super) async fn next(&mut self) -> Option<Step> {
        if let Some(key) = self.package.take() {
            after_package(&key).await;
        }
        set_package(None);
        let want = take_want();
        if want.is_some() {
            self.hold = false;
        }
        // Approved work goes first, wherever uz is on a milestone.
        if !self.hold
            && let Some(step) = self.package_step().await
        {
            if let Some((repo, id)) = want {
                // Picked by the user or a pick turn: followed after the package.
                *WANT.lock().unwrap_or_else(|e| e.into_inner()) = Some((repo, id));
            }
            return Some(step);
        }
        if !forgejo() {
            return self.board_wait();
        }
        let picked = std::mem::take(&mut self.picking);
        if let Some((repo, id)) = want {
            self.pick = None;
            let key = (repo.clone(), id);
            // The user may pick any milestone again; the pick turn may not.
            if picked
                && (self.passed.contains(&key)
                    || self.waiting.iter().any(|w| (&w.repo, w.id) == (&repo, id)))
            {
                note(&format!(
                    "milestone {id} of {repo} was just left with nothing uz can do alone; \
                     not following it again"
                ));
            } else {
                self.waiting.retain(|w| (&w.repo, w.id) != (&repo, id));
                self.start(&repo, id, true).await;
            }
        }
        // Each pass leaves a milestone or starts one; a few are enough.
        for _ in 0..8 {
            if let Some((repo, id)) = self.answered().await {
                if let Some(f) = self.follow.take() {
                    set_following(None);
                    note(&format!("setting \"{}\" aside for now", f.title));
                    digest(&f).await;
                    self.interrupted.push((f.repo.clone(), f.id));
                }
                self.start(&repo, id, false).await;
            }
            if self.follow.is_none()
                && let Some((repo, id)) = self.interrupted.pop()
            {
                note(&format!("back to milestone {id} of {repo}"));
                self.pick = None;
                self.start(&repo, id, false).await;
            }
            if self.follow.is_none() {
                break;
            }
            let step = self.follow_step().await;
            if let Ok(Some(step)) = step {
                return Some(step);
            }
            let f = self.follow.take()?;
            set_following(None);
            digest(&f).await;
            if let Err(err) = step {
                note(&format!("{err:#}"));
                return None;
            }
            self.leave(f);
        }
        if let Some(why) = self.pick.take() {
            note("on to another milestone");
            self.picking = true;
            return Some(Step::turn(self.pick_prompt(&why).await));
        }
        if !self.waiting.is_empty() {
            if !std::mem::replace(&mut self.polling, true) {
                let titles: Vec<String> = self
                    .waiting
                    .iter()
                    .map(|w| format!("\"{}\"", w.title))
                    .collect();
                note(&format!(
                    "no milestone can move without you: {} wait for your answers on their \
                     issues; uz looks again every {} minutes (Esc stops)",
                    titles.join(", "),
                    POLL.as_secs() / 60
                ));
            }
            return Some(Step {
                line: String::new(),
                fresh: false,
                suggesting: false,
                alone: true,
                wait: Some(POLL),
            });
        }
        if !std::mem::take(&mut self.suggest) {
            return None;
        }
        note("what next");
        let first = !std::mem::replace(&mut self.suggested, true);
        Some(Step {
            line: suggest_prompt(first).await,
            fresh: false,
            suggesting: true,
            alone: false,
            wait: None,
        })
    }

    /// The turn on the next approved work package, if the board has one.
    /// A package whose body isn't the one approved is parked, not run.
    async fn package_step(&mut self) -> Option<Step> {
        let runner = match packages::runner() {
            Ok(runner) => runner,
            Err(err) => {
                if !std::mem::replace(&mut self.board_said, true) {
                    note(&format!("not taking work packages: {err:#}"));
                }
                return None;
            }
        };
        // Each refused package is parked; a few in a row are enough.
        for _ in 0..8 {
            let taken = match runner.next().await {
                Ok(Some(taken)) => taken,
                Ok(None) => return None,
                Err(err) => {
                    if !std::mem::replace(&mut self.board_said, true) {
                        note(&format!("the board can't be read: {err:#}"));
                    }
                    return None;
                }
            };
            self.board_said = false;
            self.board_waiting = false;
            let key = taken["key"].as_str().unwrap_or_default().to_string();
            // Its log for the answers, and its links; what's checked is what
            // the turn gets.
            let package = match runner.show(&key).await {
                Ok(package) => package,
                Err(err) => {
                    note(&format!(
                        "{key}: its log can't be read ({err:#}); without it"
                    ));
                    taken
                }
            };
            if let Some(why) = packages::unapproved(&package) {
                note(&format!("{key} refused: {why}"));
                let (question, options) = packages::refusal(&key, &why);
                if let Err(err) = runner.park(&key, &question, &options).await {
                    note(&format!("parking {key} failed: {err:#}"));
                }
                keep(&format!("refused {key}: {why}"));
                continue;
            }
            note(&format!(
                "{key} {} (approved by {}, in {})",
                package["title"].as_str().unwrap_or_default(),
                packages::who(&package, &package["approved_by"]),
                package["repo"].as_str().unwrap_or_default()
            ));
            self.package = Some(key.clone());
            set_package(Some(key));
            let yes = granted(&packages::exchanges(&package));
            if !yes.is_empty() {
                let what: Vec<&str> = yes.iter().map(|k| k.what()).collect();
                note(&format!("you said yes to {}", what.join(", ")));
            }
            *GRANTED.lock().unwrap_or_else(|e| e.into_inner()) = yes;
            return Some(Step::turn(packages::prompt(&package)));
        }
        None
    }

    /// With Forgejo off: wait for approved work on the board, when there is
    /// a board to wait on and the user didn't stop uz.
    fn board_wait(&mut self) -> Option<Step> {
        if self.hold || packages::runner().is_err() {
            return None;
        }
        if !std::mem::replace(&mut self.board_waiting, true) {
            note(&format!(
                "nothing approved on the board; uz looks again every {} minutes (Esc stops)",
                POLL.as_secs() / 60
            ));
        }
        Some(Step {
            line: String::new(),
            fresh: false,
            suggesting: false,
            alone: true,
            wait: Some(POLL),
        })
    }

    /// Starts following milestone `id` of `repo`, with a runway turn first
    /// unless uz has been on it before in this session.
    async fn start(&mut self, repo: &str, id: u64, runway: bool) {
        self.polling = false;
        self.passed.remove(&(repo.to_string(), id));
        let skipped = self.skipped.remove(&(repo.to_string(), id));
        match self.begin(repo, id).await {
            Ok(()) => {
                if let Some(f) = self.follow.as_mut() {
                    f.planned = !runway;
                    f.skipped = skipped.unwrap_or_default();
                }
            }
            Err(err) => note(&format!("can't follow milestone {id} of {repo}: {err:#}")),
        }
    }

    /// uz leaves `f` on its own: it waits for answers or is passed, and a
    /// turn picks the next milestone.
    fn leave(&mut self, f: Follow) {
        let why = format!("uz left \"{}\" of {}: {}", f.title, f.repo, f.why);
        if !f.skipped.is_empty() {
            self.skipped
                .insert((f.repo.clone(), f.id), f.skipped.clone());
        }
        if f.waits.is_empty() {
            self.passed.insert((f.repo.clone(), f.id));
        } else {
            self.waiting.push(Waiting {
                repo: f.repo,
                id: f.id,
                title: f.title,
                parked: f.waits,
            });
        }
        self.pick = Some(why);
        // When the pick turn finds nothing either, and nothing waits, the
        // user gets a suggestion.
        self.suggest = true;
    }

    /// A milestone that waited and now has an answer, taken off the list.
    async fn answered(&mut self) -> Option<(String, u64)> {
        if self.waiting.is_empty() {
            return None;
        }
        let forge = forge().ok()?;
        for i in 0..self.waiting.len() {
            if waiting_over(forge, &self.waiting[i]).await {
                let w = self.waiting.remove(i);
                note(&format!("\"{}\" has your answer; back to it", w.title));
                return Some((w.repo, w.id));
            }
        }
        None
    }

    /// The turn that picks the next milestone, nobody at the terminal.
    async fn pick_prompt(&self, why: &str) -> String {
        let mut skip: BTreeMap<(String, u64), &str> = BTreeMap::new();
        for w in &self.waiting {
            skip.insert((w.repo.clone(), w.id), "waits for the user's answers");
        }
        for key in &self.passed {
            skip.insert(key.clone(), "left with nothing uz can do alone");
        }
        let milestones = match forge() {
            Ok(forge) => match forge.milestones().await {
                Ok(list) => format!(
                    "Open milestones on {}, the last updated first:\n{}",
                    forge.scope(),
                    pick_lines(list, &skip)
                ),
                Err(err) => format!("The milestones on {} can't be read: {err:#}", forge.scope()),
            },
            Err(err) => format!("There is no forge to read milestones from: {err:#}"),
        };
        let digest = DIGEST
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .map(|d| {
                format!(
                    "\n\nIts digest, which the user will read:\n\n{}",
                    cut(&d, 6000)
                )
            })
            .unwrap_or_default();
        let known = match known() {
            k if k.is_empty() => "Nothing yet.".to_string(),
            k => k,
        };
        format!(
            "[uz --drive] {why}.{digest}\n\nNobody is at the terminal, so don't wait for the \
             user: pick the milestone uz follows next yourself, the one they would most likely \
             pick. Go by what uz has learned about them (below), what they picked before, the \
             order a design gives, and which milestone's issues can be done without them. uz \
             comes back to a milestone that waits once the user answers on its issues, so \
             don't pick those, nor the ones left with nothing to do alone.\n\n{milestones}\n\n\
             What uz has learned about the user, the newest last:\n{known}\n\n\
             Look around briefly if it helps (the issues, git log), but work on no issue in \
             this turn. Call drive follow with the repo and the milestone, then end your turn: \
             uz takes it from there. If no milestone can move without the user, end your turn \
             with a line saying so, and uz waits for their answers."
        )
    }

    async fn begin(&mut self, repo: &str, id: u64) -> Result<()> {
        let forge = forge()?;
        let milestone = forge.get(&format!("/repos/{repo}/milestones/{id}")).await?;
        let open = forge.open_issues(repo, id).await?;
        let workable = open.iter().filter(|i| !parked(i)).count();
        let title = milestone["title"].as_str().unwrap_or_default().to_string();
        note(&format!(
            "following \"{title}\" of {repo}, {} open, {} parked",
            open.len(),
            open.len() - workable
        ));
        set_following(Some(repo.to_string()));
        LOG.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.follow = Some(Follow {
            repo: repo.to_string(),
            id,
            title,
            goal: milestone["description"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            started: chrono::Local::now(),
            last: Last::Nothing,
            tries: BTreeMap::new(),
            skipped: BTreeSet::new(),
            closed: BTreeSet::new(),
            counts: vec![workable],
            triaged: 1,
            reviewed: false,
            planned: false,
            waits: Vec::new(),
            why: String::new(),
        });
        Ok(())
    }

    /// The next turn on the milestone; None once it is done or nothing left
    /// can be done without the user.
    async fn follow_step(&mut self) -> Result<Option<Step>> {
        let forge = forge()?;
        let Some(f) = self.follow.as_mut() else {
            return Ok(None);
        };
        set_current(None);
        if let Last::Issue(n) = f.last {
            let issue = forge.issue(&f.repo, n).await?;
            if issue["state"] == "closed" {
                f.closed.insert(n);
                note(&format!("#{n} closed"));
            } else if parked(&issue) {
                note(&format!(
                    "#{n} parked: it waits for your answer on the issue"
                ));
            } else {
                let tries = f.tries.entry(n).or_default();
                *tries += 1;
                if *tries >= TRIES {
                    f.skipped.insert(n);
                    note(&format!(
                        "#{n} is still open after {TRIES} tries; skipping it"
                    ));
                }
            }
        }
        let mut open = forge.open_issues(&f.repo, f.id).await?;
        open.sort_by_key(|i| i["number"].as_u64().unwrap_or(u64::MAX));
        // A parked issue the user answered goes back in the loop.
        let mut waits = Vec::new();
        for issue in open.iter_mut().filter(|i| parked(i)) {
            let n = issue["number"].as_u64().unwrap_or_default();
            let comments = forge.comments(&f.repo, n).await.unwrap_or_default();
            if answered(&comments) {
                forge.unpark(&f.repo, n).await?;
                issue["labels"] = json!([]);
                f.skipped.remove(&n);
                f.tries.remove(&n);
                note(&format!("#{n} has your answer; back in the loop"));
            } else {
                waits.push(n);
            }
        }
        let workable: Vec<&Value> = open.iter().filter(|i| !parked(i)).collect();
        if matches!(f.last, Last::Issue(_)) {
            f.counts.push(workable.len());
        }
        if !f.planned {
            f.planned = true;
            f.last = Last::Other;
            note(&format!(
                "runway: the questions \"{}\" needs go on its issues",
                f.title
            ));
            let secrets = missing_secrets().await;
            return Ok(Some(Step::turn(runway_prompt(
                forge.host(),
                f,
                &open,
                secrets.as_deref(),
            ))));
        }
        if stuck(&f.counts, f.triaged) {
            f.triaged = f.counts.len();
            f.last = Last::Other;
            note(&format!("\"{}\" isn't getting smaller; triage", f.title));
            return Ok(Some(Step::turn(triage_prompt(forge.host(), f))));
        }
        if open.is_empty() {
            if f.reviewed {
                note(&format!("\"{}\" is done", f.title));
                f.why = "it is done: nothing is open".into();
                return Ok(None);
            }
            f.reviewed = true;
            f.last = Last::Other;
            note(&format!("nothing open in \"{}\"; review", f.title));
            return Ok(Some(Step::turn(review_prompt(forge.host(), f))));
        }
        let mut pick = None;
        for issue in workable.iter() {
            let n = issue["number"].as_u64().unwrap_or_default();
            if f.skipped.contains(&n) {
                continue;
            }
            if !forge.blocked(&f.repo, n).await {
                pick = Some((*issue).clone());
                break;
            }
        }
        let Some(issue) = pick else {
            let left = |list: Vec<u64>| {
                list.iter()
                    .map(|n| format!("#{n}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let rest: Vec<u64> = workable
                .iter()
                .filter_map(|i| i["number"].as_u64())
                .collect();
            let mut why = Vec::new();
            if !waits.is_empty() {
                why.push(format!("{} wait for your answer", left(waits.clone())));
            }
            if !rest.is_empty() {
                why.push(format!("{} are blocked or were skipped", left(rest)));
            }
            f.why = format!("nothing in it can go on without you: {}", why.join("; "));
            f.waits = waits;
            note(&format!("leaving \"{}\": {}", f.title, f.why));
            return Ok(None);
        };
        let n = issue["number"].as_u64().unwrap_or_default();
        let comments = forge.comments(&f.repo, n).await.unwrap_or_default();
        f.last = Last::Issue(n);
        set_current(Some(n));
        let yes = granted(&comments);
        if !yes.is_empty() {
            let what: Vec<&str> = yes.iter().map(|k| k.what()).collect();
            note(&format!("#{n}: you said yes to {}", what.join(", ")));
        }
        *GRANTED.lock().unwrap_or_else(|e| e.into_inner()) = yes;
        note(&format!(
            "#{n} {} ({} open, {} parked, in \"{}\")",
            issue["title"].as_str().unwrap_or_default(),
            open.len(),
            waits.len(),
            f.title
        ));
        Ok(Some(Step::turn(issue_prompt(
            forge.host(),
            f,
            &issue,
            &comments,
        ))))
    }
}

/// Whether the open count hasn't gone down over the last [`STUCK_AFTER`]
/// issues since the last triage, `counts` starting with the count before them.
fn stuck(counts: &[usize], triaged: usize) -> bool {
    let n = counts.len();
    n >= triaged + STUCK_AFTER && n > STUCK_AFTER && counts[n - 1] >= counts[n - 1 - STUCK_AFTER]
}

/// Whether an issue has the `parked` label: it waits for the user.
fn parked(issue: &Value) -> bool {
    issue["labels"]
        .as_array()
        .is_some_and(|l| l.iter().any(|l| l["name"] == PARKED))
}

/// Whether someone replied after uz's last question on the issue. With no
/// question of uz's on it, the user parked it themselves: it waits until
/// they take the label off.
fn answered(comments: &[Value]) -> bool {
    let body = |c: &Value| c["body"].as_str().unwrap_or_default().to_string();
    match comments.iter().rposition(|c| body(c).contains(MARK_PARK)) {
        Some(asked) => comments[asked + 1..]
            .iter()
            .any(|c| !body(c).contains(MARK)),
        None => false,
    }
}

/// Whether a milestone uz left waiting can go on: one of the issues it
/// waited on has an answer, lost its label, or isn't open in it anymore.
async fn waiting_over(forge: &Forge, w: &Waiting) -> bool {
    let Ok(open) = forge.open_issues(&w.repo, w.id).await else {
        return false;
    };
    for &n in &w.parked {
        match open.iter().find(|i| i["number"].as_u64() == Some(n)) {
            None => return true,
            Some(issue) if !parked(issue) => return true,
            Some(_) => {
                if answered(&forge.comments(&w.repo, n).await.unwrap_or_default()) {
                    return true;
                }
            }
        }
    }
    false
}

/// The open milestones for the pick turn, each one uz won't follow now
/// marked with why.
fn pick_lines(list: Vec<(String, Value)>, skip: &BTreeMap<(String, u64), &str>) -> String {
    if list.is_empty() {
        return "(none)".into();
    }
    let mut list = list;
    list.sort_by(|(_, a), (_, b)| b["updated_at"].as_str().cmp(&a["updated_at"].as_str()));
    list.iter()
        .map(|(repo, m)| {
            let line = milestone_line(repo, m);
            let key = (repo.clone(), m["id"].as_u64().unwrap_or_default());
            match skip.get(&key) {
                Some(why) => format!("{line} [not now: {why}]"),
                None => line,
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn set_current(n: Option<u64>) {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = n;
    *PACKAGE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    GRANTED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    REFUSED.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// The turn is on work package `key` now (or on none).
fn set_package(key: Option<String>) {
    set_current(None);
    *PACKAGE.lock().unwrap_or_else(|e| e.into_inner()) = key;
}

fn current_package() -> Option<String> {
    PACKAGE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// uz follows Forgejo milestones when the board has nothing for it: the
/// overlap while work moves onto packages. `--no-drive-forgejo` ends it.
fn forgejo() -> bool {
    let args: Vec<String> = std::env::args().collect();
    !crate::flag::on(&args, "--no-drive-forgejo")
}

/// After a turn on a package: where it stands now.
async fn after_package(key: &str) {
    let Ok(runner) = packages::runner() else {
        return;
    };
    match runner.show(key).await {
        Ok(p) => match p["state"].as_str().unwrap_or_default() {
            "parked" => note(&format!(
                "{key} parked: it waits for an answer on the board"
            )),
            "in_progress" => note(&format!(
                "{key}'s turn is over; it stays in progress until it's handed in for review"
            )),
            state => note(&format!("{key} is {state} now")),
        },
        Err(err) => note(&format!("{key}: {err:#}")),
    }
}

/// Why `command` may not run, for the model; None when it may. While uz
/// drives alone, what can't be undone is refused here, in code, not left
/// to the model, and the refusal parks the issue with the command as the
/// question. A kind the user said yes to on the issue runs.
pub(super) async fn refuses(command: &str) -> Option<String> {
    if !alone() {
        return None;
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let granted = GRANTED.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let refusal = guard::check(command, &cwd, &guard::Disk)
        .into_iter()
        .find(|r| !granted.contains(&r.kind))?;
    note(&format!("refused {}: {}", refusal.kind.what(), refusal.why));
    let head = format!(
        "refused in code: {} ({}). uz drives on its own and this can't be undone without the \
         user.",
        refusal.why,
        refusal.kind.what()
    );
    if current().is_none()
        && let Some(key) = current_package()
    {
        let first = REFUSED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(refusal.kind);
        if !first {
            return Some(format!(
                "{head} {key} is parked with that question already. Finish what can be done \
                 without it, then end your turn."
            ));
        }
        return Some(match park_refused_package(&key, command, &refusal).await {
            Ok(()) => format!(
                "{head} uz parked {key} with the question on the board: a yes there lets the \
                 next turn on it do {}. Don't route around the refusal. Finish what can be done \
                 without it, then end your turn.",
                refusal.kind.what()
            ),
            Err(err) => format!(
                "{head} Parking {key} failed ({err:#}): drive park it with the question, then \
                 end your turn."
            ),
        });
    }
    let Some(issue) = current() else {
        return Some(format!(
            "{head} If the work needs it, drive park the issue it is for with the question; \
             else take a way that doesn't need it."
        ));
    };
    let first = REFUSED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(refusal.kind);
    if !first {
        return Some(format!(
            "{head} #{issue} is parked with that question already. Finish what can be done \
             without it, then end your turn."
        ));
    }
    Some(match park_refused(issue, command, &refusal).await {
        Ok((repo, url)) => format!(
            "{head} uz parked {repo}#{issue} with the question ({url}): the user's yes there \
             lets the next try on it do {}. Don't route around the refusal. Finish what can be \
             done without it, then end your turn.",
            refusal.kind.what()
        ),
        Err(err) => format!(
            "{head} Parking #{issue} failed ({err:#}): drive park it with the question, then \
             end your turn."
        ),
    })
}

/// Parks the issue with a refused command as the question; its repo and
/// the comment's URL.
async fn park_refused(issue: u64, command: &str, r: &Refusal) -> Result<(String, String)> {
    let forge = forge()?;
    let repo = forge.repo_for(None).await?;
    let question = format!(
        "May uz run this? It is {}: {}.\n\n```bash\n{}\n```",
        r.kind.what(),
        r.why,
        cut(&redact(command.trim()), 1500)
    );
    let options = [
        format!(
            "Yes: uz may do {} on its next try on this issue",
            r.kind.what()
        ),
        "No: take another way".to_string(),
    ];
    let body = format!(
        "{}\n{}",
        refused_mark(r.kind),
        park_comment(
            &question,
            &options,
            "uz refuses this in code while it drives alone (uzcode/uzcode#231).",
        )
    );
    let made = forge.comment(&repo, issue, &body).await?;
    let url = made["html_url"].as_str().unwrap_or_default().to_string();
    forge.park(&repo, issue).await?;
    let what = format!("may uz run `{}`?", one_line(&redact(command)));
    record(&repo, issue, true, &what, &url);
    Ok((repo, url))
}

/// Parks the package with a refused command as the question, its kind's
/// mark last, so a yes on the board lets the next turn on it run it.
async fn park_refused_package(key: &str, command: &str, r: &Refusal) -> Result<()> {
    let question = format!(
        "May uz run this? It is {}: {}.\n\n```bash\n{}\n```\n\nuz refuses this in code while \
         it drives alone (uzcode/uzcode#231).\n{}",
        r.kind.what(),
        r.why,
        cut(&redact(command.trim()), 1500),
        refused_mark(r.kind)
    );
    let options = [
        format!(
            "Yes: uz may do {} on its next turn on this package",
            r.kind.what()
        ),
        "No: take another way".to_string(),
    ];
    packages::runner()?.park(key, &question, &options).await?;
    note(&format!(
        "{key} parked: may uz run `{}`?",
        cut(&one_line(&redact(command)), 100)
    ));
    keep(&format!(
        "parked {key}: may uz run `{}`?",
        one_line(&redact(command))
    ));
    Ok(())
}

fn refused_mark(kind: Kind) -> String {
    format!("{MARK_REFUSED}{} -->", kind.tag())
}

/// The kinds of refused steps the user said yes to: the first reply after
/// uz's last question about each starts with a yes (or 1, its first option).
fn granted(comments: &[Value]) -> BTreeSet<Kind> {
    let body = |c: &Value| c["body"].as_str().unwrap_or_default().to_string();
    Kind::ALL
        .into_iter()
        .filter(|&kind| {
            let mark = refused_mark(kind);
            let Some(asked) = comments.iter().rposition(|c| body(c).contains(&mark)) else {
                return false;
            };
            comments[asked + 1..]
                .iter()
                .find(|c| !body(c).contains(MARK))
                .is_some_and(|c| yes(&body(c)))
        })
        .collect()
}

/// Whether a reply says yes.
fn yes(reply: &str) -> bool {
    let first = reply
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_end_matches(|c: char| ".,!:)".contains(c))
        .to_lowercase();
    matches!(
        first.as_str(),
        "1" | "yes" | "y" | "ok" | "okay" | "sure" | "go" | "approve" | "approved" | "lgtm"
    )
}

/// A command with the passwords and tokens in it taken out, for the issue.
fn redact(command: &str) -> String {
    static URL: OnceLock<regex::Regex> = OnceLock::new();
    static NAMED: OnceLock<regex::Regex> = OnceLock::new();
    let url = URL
        .get_or_init(|| regex::Regex::new(r"(://[^/\s:@]+:)[^@\s]+@").expect("the regex is valid"));
    let named = NAMED.get_or_init(|| {
        regex::Regex::new(
            r"(?i)((?:password|passwd|pass|token|secret|api[_-]?key|auth)[\w-]*(?:=|:\s*|\s+))[^\s'\x22]+",
        )
        .expect("the regex is valid")
    });
    let command = url.replace_all(command, "${1}***@");
    named.replace_all(&command, "${1}***").into_owned()
}

fn current() -> Option<u64> {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner())
}

/// A turn on a milestone is starting (true) or over: nobody is at the
/// terminal while it runs.
pub(super) fn set_alone(on: bool) {
    ALONE.store(on, Ordering::Relaxed);
}

/// Nobody is at the terminal: nothing may wait on the user.
pub(super) fn alone() -> bool {
    ALONE.load(Ordering::Relaxed)
}

/// What `ask_user` gives back when nobody is at the terminal, straight away.
pub(super) fn unattended(question: &str, options: &[String]) -> String {
    let pick = match options.first() {
        Some(first) => format!(
            "Your own pick stands: \"{first}\", unless you said another \
                                option is best."
        ),
        None => "Answer it yourself.".to_string(),
    };
    format!(
        "Nobody is at the terminal to answer \"{}\": uz drives this milestone on its own, \
         and the user works with you through the issues, when they come by, with the last \
         word on anything you decide. {pick} If the choice can be undone later, go ahead \
         with it and write it on the issue with drive decide (what you chose, why, and how \
         to change it), then carry on: forgiveness, not permission. If it can't be undone \
         (deleting data, an outside party, money, something only the user has, like a \
         credential or a hardware key), don't do it: call drive park with the question and \
         its options, finish what can be done without it, and end your turn; uz goes on \
         with the next issue and comes back once they answer.",
        one_line(question)
    )
}

/// What a command gets while nobody is at the terminal, so nothing waits on
/// one: git asks no password and opens no editor, ssh no askpass, gpg's
/// pinentry and sudo's askpass aren't pointed at the user's terminal. The
/// commands already run in a session of their own, with no terminal to read
/// a passphrase from (see `start` in chat.rs).
const QUIET: &[(&str, Option<&str>)] = &[
    ("GIT_TERMINAL_PROMPT", Some("0")),
    ("GIT_ASKPASS", Some("false")),
    ("SSH_ASKPASS_REQUIRE", Some("never")),
    ("GIT_EDITOR", Some("true")),
    ("GIT_SEQUENCE_EDITOR", Some("true")),
    ("EDITOR", Some("true")),
    ("VISUAL", Some("true")),
    ("GPG_TTY", None),
    ("SUDO_ASKPASS", None),
];

/// Where the gpg that never asks lives, first on a lone command's PATH.
fn shim_dir() -> Option<PathBuf> {
    super::state_dir().map(|d| d.join("drive-bin"))
}

/// Writes `gpg` and `gpg2` into `dir`, each the real one found on `path`
/// with `--pinentry-mode error`: a key that needs a passphrase or a card's
/// PIN fails straight away instead of a pinentry waiting for the night.
/// Whether at least one is there.
fn write_shims(dir: &Path, path: &[PathBuf]) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let mut any = false;
    for name in ["gpg", "gpg2"] {
        let Some(real) = path
            .iter()
            .map(|d| d.join(name))
            .find(|p| p.is_file() && !p.starts_with(dir))
        else {
            continue;
        };
        let real = real.to_string_lossy();
        if real.contains('\'') {
            continue;
        }
        let script = format!(
            "#!/bin/sh\n# uz --drive: nobody is at the terminal, so gpg asks no passphrase \
             or PIN.\nexec '{real}' --pinentry-mode error \"$@\"\n"
        );
        let file = dir.join(name);
        if std::fs::read_to_string(&file).ok().as_deref() != Some(script.as_str())
            && (std::fs::create_dir_all(dir).is_err()
                || std::fs::write(&file, &script).is_err()
                || std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).is_err())
        {
            continue;
        }
        any = true;
    }
    any
}

/// Sets a command's environment for whether anyone is at the terminal:
/// alone, [`QUIET`] and the gpg shim go in; else what they changed goes back
/// to uz's own, as the commands' environment carries over from one to the
/// next.
pub(super) fn quiet_env(env: &mut Vec<(OsString, OsString)>) {
    quiet_env_in(env, alone(), shim_dir().as_deref(), |k| std::env::var_os(k));
}

fn quiet_env_in(
    env: &mut Vec<(OsString, OsString)>,
    alone: bool,
    shims: Option<&Path>,
    own: impl Fn(&str) -> Option<OsString>,
) {
    let set = |env: &mut Vec<(OsString, OsString)>, key: &str, value: Option<OsString>| {
        env.retain(|(k, _)| k != key);
        if let Some(value) = value {
            env.push((key.into(), value));
        }
    };
    let get = |env: &[(OsString, OsString)], key: &str| {
        env.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };
    for (key, ours) in QUIET {
        let ours = ours.map(OsString::from);
        if alone {
            set(env, key, ours);
        } else if get(env, key) == ours && own(key) != ours {
            set(env, key, own(key));
        }
    }
    let path: Vec<PathBuf> = get(env, "PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    let mut rest: Vec<PathBuf> = path
        .iter()
        .filter(|d| shims.is_none_or(|s| d.as_path() != s))
        .cloned()
        .collect();
    if let Some(shims) = shims
        && alone
        && write_shims(shims, &rest)
    {
        rest.insert(0, shims.to_path_buf());
    }
    if rest != path
        && let Ok(joined) = std::env::join_paths(&rest)
    {
        set(env, "PATH", Some(joined));
    }
}

/// Says what was closed, decided and parked since following began: printed,
/// kept in the state directory, and handed to the next suggestion.
async fn digest(f: &Follow) {
    let forge = match forge() {
        Ok(forge) => forge,
        Err(_) => return,
    };
    let url = |n: u64| format!("{}/{}/issues/{n}", forge.base, f.repo);
    let mut closed: BTreeMap<u64, String> = f.closed.iter().map(|&n| (n, String::new())).collect();
    let since = f
        .started
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, false);
    let path = format!(
        "/repos/{}/issues?state=closed&type=issues&milestones={}&since={}&limit=50",
        f.repo,
        f.id,
        since.replace('+', "%2B")
    );
    for issue in forge.list(&path).await.unwrap_or_default() {
        let at = issue["closed_at"].as_str().unwrap_or_default();
        let after = chrono::DateTime::parse_from_rfc3339(at).is_ok_and(|at| at >= f.started);
        if let (true, Some(n)) = (after, issue["number"].as_u64()) {
            closed.insert(n, issue["title"].as_str().unwrap_or_default().to_string());
        }
    }
    let mine = |parked: bool| {
        LOG.lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|l| l.repo == f.repo && l.parked == parked)
            .map(|l| format!("- #{}: {} {}", l.issue, l.text, l.url))
            .collect::<Vec<_>>()
    };
    let (decided, asked) = (mine(false), mine(true));
    let waiting: Vec<String> = forge
        .open_issues(&f.repo, f.id)
        .await
        .unwrap_or_default()
        .iter()
        .filter(|i| parked(i))
        .filter_map(|i| {
            let n = i["number"].as_u64()?;
            Some(format!(
                "- #{n} {} {}",
                i["title"].as_str().unwrap_or_default(),
                url(n)
            ))
        })
        .collect();
    let section = |title: &str, lines: Vec<String>| {
        if lines.is_empty() {
            format!("{title}: none\n")
        } else {
            format!("{title}:\n{}\n", lines.join("\n"))
        }
    };
    let mut text = format!(
        "Drive digest of \"{}\" ({}), {} to {}\n\n",
        f.title,
        f.repo,
        f.started.format("%Y-%m-%d %H:%M"),
        chrono::Local::now().format("%Y-%m-%d %H:%M")
    );
    text.push_str(&section(
        "Closed",
        closed
            .iter()
            .map(|(n, title)| format!("- #{n} {title} {}", url(*n)))
            .collect(),
    ));
    let counts = format!(
        "{} closed, {} decided, {} parked",
        closed.len(),
        decided.len(),
        asked.len()
    );
    text.push_str(&section(
        "Decided on its own (reply on the issue to veto)",
        decided,
    ));
    text.push_str(&section("Parked with a question for you", asked));
    text.push_str(&section("Waiting for your answer", waiting));
    text.push_str(&section(
        "Skipped, still open after two tries",
        f.skipped
            .iter()
            .map(|&n| format!("- #{n} {}", url(n)))
            .collect(),
    ));
    eprintln!("\n{text}");
    if let Some(dir) = super::state_dir().map(|d| d.join("drive-digest")) {
        let file = dir.join(format!(
            "{}.md",
            chrono::Local::now().format("%Y-%m-%d-%H%M")
        ));
        if std::fs::create_dir_all(&dir).is_ok() && std::fs::write(&file, &text).is_ok() {
            note(&format!("digest kept in {}", file.display()));
        }
    }
    keep(&format!("digest of \"{}\": {counts}", f.title));
    *DIGEST.lock().unwrap_or_else(|e| e.into_inner()) = Some(text);
}

fn take_want() -> Option<(String, u64)> {
    WANT.lock().unwrap_or_else(|e| e.into_inner()).take()
}

fn set_following(repo: Option<String>) {
    *FOLLOWING.lock().unwrap_or_else(|e| e.into_inner()) = repo;
}

fn following() -> Option<String> {
    FOLLOWING.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// A "what next" turn is starting (true) or over.
pub(super) fn suggesting(on: bool) {
    SUGGESTING.store(on, Ordering::Relaxed);
}

/// The user answered a question: kept when a suggestion asked it.
pub(super) fn asked(question: &str, options: &[String], answer: &str) {
    if !on() || !SUGGESTING.load(Ordering::Relaxed) {
        return;
    }
    let options = if options.is_empty() {
        String::new()
    } else {
        format!(" (offered: {})", options.join(" | "))
    };
    keep(&format!(
        "asked \"{}\"{options}; the user said \"{}\"",
        one_line(question),
        one_line(answer)
    ));
}

/// Where what uz learns about the user is kept.
fn known_path() -> Option<PathBuf> {
    super::state_dir().map(|d| d.join("drive.md"))
}

/// A dated line at the end of `drive.md`.
fn keep(line: &str) {
    let Some(path) = known_path() else { return };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let line = format!(
        "- {} {}\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M"),
        one_line(line)
    );
    use std::io::Write;
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut f| f.write_all(line.as_bytes()));
}

/// The newest lines of `drive.md`.
fn known() -> String {
    let text = known_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(KNOWN_LINES)..].join("\n")
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// At most `max` bytes of `text`, cut on a char boundary.
fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// The `drive` tool: `follow`, `remember`, `new_milestone`, `move_issue` and
/// `close_milestone`.
pub(super) async fn tool(args: &Value) -> Result<String> {
    let arg = |k: &str| args[k].as_str().unwrap_or_default().trim().to_string();
    let repo = Some(arg("repo")).filter(|r| !r.is_empty());
    match arg("action").as_str() {
        "follow" => {
            let want = arg("milestone");
            if want.is_empty() {
                bail!("follow needs a milestone");
            }
            let (repo, milestone) = forge()?.milestone(repo.as_deref(), &want).await?;
            let title = milestone["title"].as_str().unwrap_or_default().to_string();
            keep(&format!("followed milestone \"{title}\" of {repo}"));
            let id = milestone["id"].as_u64().unwrap_or_default();
            *WANT.lock().unwrap_or_else(|e| e.into_inner()) = Some((repo.clone(), id));
            Ok(format!(
                "uz follows \"{title}\" of {repo} once this turn is over: it clears the \
                 context and starts on its first open issue. End your turn now."
            ))
        }
        "remember" => {
            let what = arg("note");
            if what.is_empty() {
                bail!("remember needs a note");
            }
            keep(&format!("note: {what}"));
            Ok("kept for the next suggestions".into())
        }
        "new_milestone" => {
            let title = arg("title");
            if title.is_empty() {
                bail!("new_milestone needs a title");
            }
            let forge = forge()?;
            let repo = forge.repo_for(repo).await?;
            let made = forge
                .new_milestone(&repo, &title, &arg("description"))
                .await?;
            note(&format!("new milestone \"{title}\" in {repo}"));
            Ok(format!(
                "milestone {} \"{title}\" made in {repo}",
                made["id"].as_u64().unwrap_or_default()
            ))
        }
        "move_issue" => {
            let issue = args["issue"]
                .as_u64()
                .or_else(|| arg("issue").trim_start_matches('#').parse().ok())
                .context("move_issue needs an issue number")?;
            let forge = forge()?;
            let repo = forge.repo_for(repo).await?;
            let (_, milestone) = forge.milestone(Some(&repo), &arg("milestone")).await?;
            let id = milestone["id"].as_u64().unwrap_or_default();
            forge.move_issue(&repo, issue, id).await?;
            Ok(format!(
                "{repo}#{issue} moved to \"{}\"",
                milestone["title"].as_str().unwrap_or_default()
            ))
        }
        "close_milestone" => {
            let forge = forge()?;
            let repo = repo.or_else(following);
            let (repo, milestone) = forge.milestone(repo.as_deref(), &arg("milestone")).await?;
            let id = milestone["id"].as_u64().unwrap_or_default();
            forge.close_milestone(&repo, id).await?;
            let title = milestone["title"].as_str().unwrap_or_default();
            note(&format!("closed milestone \"{title}\" of {repo}"));
            Ok(format!("\"{title}\" of {repo} closed"))
        }
        "decide" | "park" => {
            let parking = arg("action") == "park";
            let named = args["issue"]
                .as_u64()
                .or_else(|| arg("issue").trim_start_matches('#').parse().ok());
            if named.is_none()
                && let Some(key) = current_package()
            {
                return package_tool(&key, parking, args).await;
            }
            let issue = named.or_else(current).context("which issue? give issue")?;
            let forge = forge()?;
            let repo = forge.repo_for(repo).await?;
            let options: Vec<String> = args["options"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|o| o.as_str().map(|o| o.trim().to_string()))
                .filter(|o| !o.is_empty())
                .collect();
            let (what, body) = if parking {
                let question = arg("question");
                if question.is_empty() {
                    bail!("park needs the question");
                }
                (
                    question.clone(),
                    park_comment(&question, &options, &arg("note")),
                )
            } else {
                let choice = arg("choice");
                if choice.is_empty() {
                    bail!("decide needs the choice");
                }
                (choice.clone(), decided_comment(&choice, &arg("note")))
            };
            let made = forge.comment(&repo, issue, &body).await?;
            let url = made["html_url"].as_str().unwrap_or_default().to_string();
            if parking {
                forge.park(&repo, issue).await?;
            }
            record(&repo, issue, parking, &what, &url);
            Ok(if parking {
                format!(
                    "{repo}#{issue} is parked with the question ({url}); uz skips it until the \
                     user replies. Finish what can be done without the answer, then end your \
                     turn."
                )
            } else {
                format!("written on {repo}#{issue} ({url}); carry on")
            })
        }
        other => Err(anyhow!(
            "there is no drive action '{other}'; one of follow, remember, new_milestone, \
             move_issue, close_milestone, decide, park"
        )),
    }
}

/// `drive decide` and `drive park` on the work package the turn is on: a
/// decision goes in its log, a question parks it on the board.
async fn package_tool(key: &str, parking: bool, args: &Value) -> Result<String> {
    let arg = |k: &str| args[k].as_str().unwrap_or_default().trim().to_string();
    let runner = packages::runner()?;
    let why = match arg("note") {
        n if n.is_empty() => String::new(),
        n => format!("\n\n{n}"),
    };
    if parking {
        let question = arg("question");
        if question.is_empty() {
            bail!("park needs the question");
        }
        let options: Vec<String> = args["options"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o.as_str().map(|o| o.trim().to_string()))
            .filter(|o| !o.is_empty())
            .collect();
        runner
            .park(key, &format!("{question}{why}"), &options)
            .await?;
        note(&format!("{key} parked: {}", cut(&one_line(&question), 100)));
        keep(&format!("parked {key}: {question}"));
        return Ok(format!(
            "{key} is parked with the question; it waits for an answer on the board. Finish \
             what can be done without the answer, then end your turn."
        ));
    }
    let choice = arg("choice");
    if choice.is_empty() {
        bail!("decide needs the choice");
    }
    runner.note(key, &format!("Decided: {choice}{why}")).await?;
    note(&format!("{key} decided: {}", cut(&one_line(&choice), 100)));
    keep(&format!("decided on {key}: {choice}"));
    Ok(format!("written in {key}'s log; carry on"))
}

/// Keeps a decision or a question uz left on an issue, for the digest and
/// the next suggestions.
fn record(repo: &str, issue: u64, parked: bool, what: &str, url: &str) {
    let verb = if parked { "parked" } else { "decided" };
    note(&format!("#{issue} {verb}: {}", cut(&one_line(what), 100)));
    keep(&format!("{verb} on {repo}#{issue}: {what}"));
    LOG.lock().unwrap_or_else(|e| e.into_inner()).push(Logged {
        repo: repo.to_string(),
        issue,
        parked,
        text: one_line(what),
        url: url.to_string(),
    });
}

/// What `drive decide` writes on the issue.
fn decided_comment(choice: &str, why: &str) -> String {
    let why = match why.trim() {
        "" => String::new(),
        why => format!("\n\n{why}"),
    };
    format!(
        "{MARK_DECIDED}\n**Decided** (uz, driving on its own): {}{why}\n\nThis can be changed \
         later. To veto it, reply here (reopen the issue if it's closed) and uz takes it up \
         again.",
        choice.trim()
    )
}

/// What `drive park` writes on the issue.
fn park_comment(question: &str, options: &[String], why: &str) -> String {
    let mut text = format!(
        "{MARK_PARK}\n**A question for you** (uz parked this issue until you answer): {}\n",
        question.trim()
    );
    if !options.is_empty() {
        text.push('\n');
        for (i, option) in options.iter().enumerate() {
            text.push_str(&format!("{}. {option}\n", i + 1));
        }
    }
    if !why.trim().is_empty() {
        text.push_str(&format!("\n{}\n", why.trim()));
    }
    text.push_str(
        "\nReply here (a number is enough) and uz picks the issue up again on its next \
         pass. Until then it goes on with the other issues.",
    );
    text
}

/// The `drive` tool, for the model when `--drive` is on.
pub(super) fn tool_spec() -> Value {
    let string = |description: &str| json!({"type": "string", "description": description});
    json!({"type": "function", "function": {
        "name": "drive",
        "description": "uz drives this session (`uz --drive`): it suggests what to do next \
                        and follows a milestone of the forge issue by issue, clearing the \
                        context between issues. Milestones live in repos (owner/name) on \
                        the forge. follow starts the loop on a milestone once this turn is \
                        over (call it when the user picked one, then end your turn). \
                        remember keeps a short note on what the user likes, wants or turned \
                        down, for later suggestions. new_milestone makes a milestone (title, \
                        description with its goal), for work the current goal doesn't need; \
                        move_issue moves an issue to a milestone of its repo; \
                        close_milestone closes one whose goal is met. While uz follows, \
                        nobody is at the terminal and the user works with you through the \
                        issues: decide writes a choice you made yourself on the issue \
                        (choice, note with why and how to change it), for anything that can \
                        be undone; park puts a question on the issue (question, options, \
                        note) and holds it until the user replies, for a step that can't be \
                        undone or needs something only they have. Both act on the current \
                        issue without issue; on a work package's turn they act on the \
                        package: decide writes in its log, park parks it on the board. \
                        Without repo, they act on the repo of the milestone being followed.",
        "parameters": {"type": "object", "properties": {
            "action": {
                "type": "string",
                "enum": ["follow", "remember", "new_milestone", "move_issue", "close_milestone",
                         "decide", "park"],
                "description": "what to do",
            },
            "choice": string("for decide, what you chose, in a line"),
            "question": string("for park, the question for the user, in a line"),
            "options": {
                "type": "array",
                "items": {"type": "string"},
                "description": "for park, the answers to pick from, the best first",
            },
            "repo": string("owner/name of the repo the milestone or issue is in; needed when \
                            a title is in more than one repo, or nothing is followed"),
            "milestone": string("the milestone's title or number, for follow, move_issue \
                                 and close_milestone"),
            "note": string("for remember, what to keep, in one line; for decide, why and how \
                            to change it later; for park, why it can't go on without them"),
            "title": string("for new_milestone, its title"),
            "description": string("for new_milestone, its goal and what done means"),
            "issue": {"type": "integer", "description": "for move_issue, decide and park, the \
                                                         issue's number"},
        }, "required": ["action"]},
    }})
}

/// The "what next" turn.
async fn suggest_prompt(first: bool) -> String {
    let milestones = match forge() {
        Ok(forge) => match forge.milestones().await {
            Ok(list) => format!(
                "Open milestones on {}, the last updated first:\n{}",
                forge.scope(),
                milestone_lines(list)
            ),
            Err(err) => format!("The milestones on {} can't be read: {err:#}", forge.scope()),
        },
        Err(err) => format!("There is no forge to read milestones from: {err:#}"),
    };
    let known = match known() {
        k if k.is_empty() => "Nothing yet: this is the first time.".to_string(),
        k => k,
    };
    let secrets = match missing_secrets().await {
        Some(missing) => format!(
            "\n\nThese secrets uz's commands read can't be had with nobody there: the keyring \
             lacks them (`uz secret keyring check`):\n{missing}\nA milestone run would stall \
             on them. The user is here now, so make them part of your one question: offer to \
             copy them into the keyring now. On a yes, run `uz secret keyring sync` yourself \
             before calling drive follow: a desktop dialog asks for the YubiKey's PIN, once. \
             For one that isn't in any store yet, ask for it in the same question."
        ),
        None => String::new(),
    };
    let mut when = if first {
        "The session just started; the user hasn't said anything yet.".to_string()
    } else {
        "The user's last task (above) is done.".to_string()
    };
    if let Some(digest) = DIGEST.lock().unwrap_or_else(|e| e.into_inner()).take() {
        when = format!(
            "uz just stopped following a milestone on its own. Its digest, which the user \
             has seen:\n\n{}\n\nWhen issues wait for the user's answer, offer to go through \
             them first.",
            cut(&digest, 6000)
        );
    }
    format!(
        "[uz --drive] What next? You drive this session: read the user and suggest what they \
         most likely want to do now, so all they have to do is say yes.\n\n{when}\n\n\
         {milestones}{secrets}\n\nWhat uz has learned about the user, the newest last:\n{known}\n\n\
         First work out what makes sense, quietly: the milestone the last task touched, the \
         one closest to its goal, what the user picked and turned down before, what has been \
         left too long. Look around if it helps (git log, the issues), but briefly. Then call \
         ask_user once: the options are your picks, the best first, each a short line with \
         why; the last option is \"not now\". When you can't tell what they want, ask one or \
         two short questions instead, to find out. When they pick a milestone, call drive \
         with action follow, its repo and the milestone, and end your turn: uz takes it from \
         there. When they give you a task instead, do it. When they say \"not now\", end the \
         turn with a word, nothing more. When you learn something that will hold (what they \
         care about, what they never want), call drive remember."
    )
}

fn milestone_lines(mut list: Vec<(String, Value)>) -> String {
    if list.is_empty() {
        return "(none)".into();
    }
    list.sort_by(|(_, a), (_, b)| b["updated_at"].as_str().cmp(&a["updated_at"].as_str()));
    list.iter()
        .map(|(repo, m)| milestone_line(repo, m))
        .collect::<Vec<_>>()
        .join("\n")
}

fn milestone_line(repo: &str, m: &Value) -> String {
    format!(
        "- {repo}: \"{}\" (number {}): {} open, {} closed, updated {}. {}",
        m["title"].as_str().unwrap_or_default(),
        m["id"].as_u64().unwrap_or_default(),
        m["open_issues"].as_u64().unwrap_or_default(),
        m["closed_issues"].as_u64().unwrap_or_default(),
        m["updated_at"]
            .as_str()
            .unwrap_or_default()
            .get(..10)
            .unwrap_or_default(),
        cut(
            &one_line(m["description"].as_str().unwrap_or_default()),
            300
        )
    )
}

/// What every turn on a milestone starts with.
fn milestone_head(host: &str, f: &Follow) -> String {
    let goal = match f.goal.trim() {
        "" => "(the milestone has no description; its title is the goal)".to_string(),
        goal => cut(goal, 4000),
    };
    format!(
        "[uz --drive] You are following the milestone \"{}\" (number {}) of {host}/{}. Its \
         issues are in that repo (fj -H {host} ... -r {}). Its goal:\n\n{goal}\n\n",
        f.title, f.id, f.repo, f.repo
    )
}

fn issue_prompt(host: &str, f: &Follow, issue: &Value, comments: &[Value]) -> String {
    let n = issue["number"].as_u64().unwrap_or_default();
    let mut text = milestone_head(host, f);
    // The overlap: the board had nothing approved for uz, so this turn
    // still comes from Forgejo (`--no-drive-forgejo` ends that).
    text.push_str(&format!(
        "Work on issue {}#{n}: {}\n\n{}\n",
        f.repo,
        issue["title"].as_str().unwrap_or_default(),
        cut(issue["body"].as_str().unwrap_or_default().trim(), 8000)
    ));
    let recent = &comments[comments.len().saturating_sub(5)..];
    if !recent.is_empty() {
        text.push_str(&format!(
            "\nThe last {} of its {} comments:\n",
            recent.len(),
            comments.len()
        ));
        for c in recent {
            text.push_str(&format!(
                "\n{} wrote:\n{}\n",
                c["user"]["login"].as_str().unwrap_or("someone"),
                cut(c["body"].as_str().unwrap_or_default().trim(), 2000)
            ));
        }
    }
    if f.tries.get(&n).copied().unwrap_or(0) > 0 {
        text.push_str(
            "\nThis is its second try: the last one left it open. If it's too big, split it \
             into issues in this milestone and do the first; if it can't go on without the \
             user, park it.\n",
        );
    }
    text.push_str(&format!(
        "\nNobody is at the terminal: the user works with you through the issues, when they \
         come by, and has the last word. ask_user doesn't wait for them, and nothing you run \
         may wait on a terminal (an editor, a passphrase, a PIN): take another way. Decide \
         what can be undone yourself and write it on the issue with drive decide, then carry \
         on. A step that can't be undone (deleting data, an outside party, money) or needs \
         something only the user has: drive park with the question, finish what you can \
         without it, and end your turn. When the user answered or vetoed something in the \
         comments above, that stands.\n\n\
         Finish it the way a task ends here: build, commit, push, and close the issue \
         (Fixes {}#{n} from another repo, Fixes #{n} from its own), or comment on it what's \
         done and what's left. Open a new issue in this milestone only when its goal needs \
         it, and say which part of the goal; work the goal doesn't need goes in a follow-up \
         milestone (drive new_milestone, then fj issue create -r {} --milestone, or drive \
         move_issue). When this issue is done, end your turn: uz clears the context and \
         picks the next one.\n",
        f.repo, f.repo
    ));
    text
}

/// The first turn on a milestone: the questions its issues will need go on
/// them now, so the answers are in by the time uz gets there.
fn runway_prompt(host: &str, f: &Follow, open: &[Value], secrets: Option<&str>) -> String {
    let mut list = String::new();
    for issue in open {
        let labels: Vec<&str> = issue["labels"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|l| l["name"].as_str())
            .collect();
        let entry = format!(
            "\n### #{} {}{}\n{}\n",
            issue["number"].as_u64().unwrap_or_default(),
            issue["title"].as_str().unwrap_or_default(),
            if labels.is_empty() {
                String::new()
            } else {
                format!(" [{}]", labels.join(", "))
            },
            cut(issue["body"].as_str().unwrap_or_default().trim(), 1500)
        );
        if list.len() + entry.len() > 30_000 {
            list.push_str("\n(more issues; list them with fj)\n");
            break;
        }
        list.push_str(&entry);
    }
    if list.is_empty() {
        list = "\n(none)\n".into();
    }
    let secrets = match secrets {
        Some(missing) => format!(
            "\n\nThese secrets uz's commands read can't be had with nobody there (`uz secret \
             keyring check`):\n{missing}\nA command that needs one fails at once, naming it. \
             For each issue that will need one, park it now with that question: the user, \
             back at the desktop with the YubiKey, has them copied into the keyring once \
             (`uz secret keyring sync`), or gives the one that isn't anywhere yet."
        ),
        None => String::new(),
    };
    format!(
        "{}uz now works through this milestone on its own, for as long as it takes, a night \
         or a few days. Nobody is at the terminal: the user drives with you through the \
         issues. They read and answer them when they come by, twice a day or every other \
         day, and have the last word: they can veto anything you decide by replying. So \
         what goes ahead is yours to decide, and only what can't be undone waits for them.\n\n\
         This turn is the runway: make sure no issue stalls on a question when uz gets to it. \
         Read the open issues (below) and look around briefly where it helps. For each one \
         that will need the user, because a step can't be undone (deleting data, an outside \
         party, money) or needs something only they have (a credential, a hardware key, a \
         physical thing), call drive park on it now: the question, its options (the best \
         first) and why, so the user gets the right question early. Don't ask about \
         anything that can be undone: that you decide when you get there. For the issues \
         parked already (label parked), read their question in the comments (fj -H {host} \
         issue view {}#N comments): if it's no longer the right one or unclear, park it \
         again with a better one. Work on no issue in this turn; end it with a line on what \
         you parked.{secrets}\n\nThe open issues:\n{list}",
        milestone_head(host, f),
        f.repo
    )
}

/// The `missing` lines of `uz secret keyring check`: the secrets uz's
/// commands need that can't be had with nobody there. `None` when none is
/// missing, or the check can't run. It never prompts: no terminal, and it
/// never runs gpg.
async fn missing_secrets() -> Option<String> {
    let run = tokio::process::Command::new("uz")
        .args(["secret", "keyring", "check"])
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(60), run)
        .await
        .ok()?
        .ok()?;
    let missing: Vec<&str> = std::str::from_utf8(&out.stdout)
        .ok()?
        .lines()
        .filter(|l| l.starts_with("missing"))
        .collect();
    (!out.status.success() && !missing.is_empty()).then(|| missing.join("\n"))
}

fn triage_prompt(host: &str, f: &Follow) -> String {
    let counts: Vec<String> = f.counts.iter().map(|c| c.to_string()).collect();
    format!(
        "{}The open count of this milestone hasn't gone down over the last {STUCK_AFTER} \
         issues ({}). Triage it, without working on any issue: list its open issues \
         (fj -H {host} issue search -r {} -m \"{}\"), merge the ones that overlap, close the \
         ones the goal doesn't need, and move what can wait to a follow-up milestone (drive \
         new_milestone, drive move_issue). Leave only what the goal needs, each small enough \
         to close in one session. Then end your turn with what you changed, in a few lines.",
        milestone_head(host, f),
        counts.join(" → "),
        f.repo,
        f.title
    )
}

fn review_prompt(host: &str, f: &Follow) -> String {
    format!(
        "{}Nothing is open in this milestone now. Review it: check its goal against the code \
         and the closed issues (fj -H {host} issue search -r {} -s closed -m \"{}\"). If the \
         goal is met, close the milestone with drive close_milestone. If it isn't, open only \
         the issues still missing, in this milestone (fj -H {host} issue create -r {} \
         --milestone \"{}\"), each small enough to close in one session. Then end your turn.",
        milestone_head(host, f),
        f.repo,
        f.title,
        f.repo,
        f.title
    )
}

/// A Forgejo, with a token for its API, and the part of it `--drive` reads:
/// all of it, one owner's repos or one repo.
struct Forge {
    /// `https://git.example.com`.
    base: String,
    owner: Option<String>,
    name: Option<String>,
    token: String,
}

/// The forge `--drive` reads and changes, found once.
fn forge() -> Result<&'static Forge> {
    static FORGE: OnceLock<std::result::Result<Forge, String>> = OnceLock::new();
    FORGE
        .get_or_init(|| find_forge().map_err(|e| format!("{e:#}")))
        .as_ref()
        .map_err(|e| anyhow!("{e}"))
}

fn find_forge() -> Result<Forge> {
    let scope = match crate::flag::value(None, "--drive-repo") {
        Some(scope) => scope,
        None => origin().context(
            "nowhere to take milestones from: set --drive-repo (UZ_DRIVE_REPO, drive_repo: \
             under uz:) to a forge, an owner on it or a repo, or start uz in a repo whose \
             origin is on a Forgejo",
        )?,
    };
    let (base, owner, name) =
        parse_scope(&scope).with_context(|| format!("'{scope}' is not on a forge"))?;
    let host = base.split("://").nth(1).unwrap_or(&base).to_string();
    let token = match std::env::var("UZ_DRIVE_TOKEN") {
        Ok(token) if !token.trim().is_empty() => token,
        _ => fj_token(&host).with_context(|| {
            format!("no token for {host}: set UZ_DRIVE_TOKEN or log in with fj")
        })?,
    };
    Ok(Forge {
        base,
        owner,
        name,
        token: token.trim().to_string(),
    })
}

/// The `origin` URL of the repo uz runs in.
fn origin() -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["config", "--get", "remote.origin.url"])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !url.is_empty()).then_some(url)
}

/// forgejo-cli's token for `host`, from its `keys.json`.
fn fj_token(host: &str) -> Option<String> {
    let data = std::env::var_os("XDG_DATA_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))?;
    let text = std::fs::read_to_string(data.join("forgejo-cli/keys.json")).ok()?;
    let keys: Value = serde_json::from_str(&text).ok()?;
    keys["hosts"][host]["token"].as_str().map(String::from)
}

/// Issue `n` of `repo` and all its comments, as the forge has them: on
/// `host` when given (with forgejo-cli's token for it, or `UZ_DRIVE_TOKEN`
/// when it's drive's own forge), else on the forge drive reads. For
/// `uz work draft`, which hands them only to a model with no tools.
pub async fn read_issue(host: Option<&str>, repo: &str, n: u64) -> Result<(Value, Vec<Value>)> {
    let own = forge();
    let other;
    let forge = match (host, &own) {
        (None, Ok(forge)) => *forge,
        (Some(host), Ok(forge)) if forge.host().eq_ignore_ascii_case(host) => *forge,
        (Some(host), _) => {
            let token = fj_token(host).with_context(|| {
                format!("no token for {host}: log in there with fj (fj -H {host} auth login)")
            })?;
            other = Forge {
                base: format!("https://{host}"),
                owner: None,
                name: None,
                token: token.trim().to_string(),
            };
            &other
        }
        (None, Err(err)) => {
            bail!("{err:#}; or give the issue as its URL, https://<forge>/{repo}/issues/{n}")
        }
    };
    let issue = forge.issue(repo, n).await?;
    if !issue["pull_request"].is_null() {
        bail!("{repo}#{n} is a pull request, not an issue");
    }
    let comments = forge.comments(repo, n).await?;
    Ok((issue, comments))
}

/// The base URL, and the owner and name when given, of a forge written as
/// `host`, `host/owner` or `host/owner/name`, as an https URL, as
/// `git@host:owner/name.git` or as `ssh://git@host:port/owner/name`.
type Scope = (String, Option<String>, Option<String>);

fn parse_scope(scope: &str) -> Option<Scope> {
    let scope = scope.trim().trim_end_matches('/');
    let scope = scope.strip_suffix(".git").unwrap_or(scope);
    let (scheme, rest) = if let Some(rest) = scope.strip_prefix("https://") {
        ("https", rest.to_string())
    } else if let Some(rest) = scope.strip_prefix("http://") {
        ("http", rest.to_string())
    } else if let Some(rest) = scope.strip_prefix("ssh://") {
        let rest = rest.split_once('@').map_or(rest, |(_, r)| r);
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = host.split(':').next()?;
        ("https", format!("{host}/{path}"))
    } else if let Some((user_host, path)) = scope.split_once(':')
        && !path.starts_with('/')
        && user_host.contains('@')
    {
        let host = user_host.split_once('@')?.1;
        ("https", format!("{host}/{path}"))
    } else {
        ("https", scope.to_string())
    };
    let mut parts = rest.split('/').filter(|p| !p.is_empty());
    let host = parts.next()?;
    // A host has a dot or a port, or is localhost: `uzcode/uzcode` is not one.
    if !(host.contains('.') || host.contains(':') || host == "localhost") {
        return None;
    }
    let owner = parts.next().map(String::from);
    let name = parts.next().map(String::from);
    if parts.next().is_some() {
        return None;
    }
    Some((format!("{scheme}://{host}"), owner, name))
}

impl Forge {
    fn host(&self) -> &str {
        self.base.split("://").nth(1).unwrap_or(&self.base)
    }

    /// What it reads: `host`, `host/owner` or `host/owner/name`.
    fn scope(&self) -> String {
        [
            Some(self.host()),
            self.owner.as_deref(),
            self.name.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("/")
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value> {
        let url = format!("{}/api/v1{path}", self.base);
        let what = format!("{method} {path}");
        let mut req = super::client()
            .request(method, url)
            .header("Authorization", format!("token {}", self.token))
            .header("Accept", "application/json")
            .timeout(std::time::Duration::from_secs(30));
        if let Some(body) = body {
            req = req.json(&body);
        }
        let resp = req.send().await.with_context(|| what.clone())?;
        let status = resp.status();
        let text = resp.text().await.with_context(|| what.clone())?;
        if !status.is_success() {
            bail!("{what}: {} {}", status.as_u16(), cut(text.trim(), 300));
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).with_context(|| format!("{what}: not JSON"))
    }

    async fn get(&self, path: &str) -> Result<Value> {
        self.call(reqwest::Method::GET, path, None).await
    }

    async fn list(&self, path: &str) -> Result<Vec<Value>> {
        match self.get(path).await? {
            Value::Array(list) => Ok(list),
            _ => Ok(Vec::new()),
        }
    }

    /// The repos it reads, `owner/name`: the one, or every one the token
    /// sees (of the owner, if one is given) that has issues and isn't archived.
    async fn repos(&self) -> Result<Vec<String>> {
        if let (Some(owner), Some(name)) = (&self.owner, &self.name) {
            return Ok(vec![format!("{owner}/{name}")]);
        }
        let mut repos = Vec::new();
        for page in 1..=20 {
            let found = self
                .get(&format!("/repos/search?limit=50&page={page}"))
                .await?;
            let list = found["data"].as_array().cloned().unwrap_or_default();
            for r in &list {
                let owner = r["owner"]["login"].as_str().unwrap_or_default();
                if r["archived"] == true
                    || r["has_issues"] == false
                    || self
                        .owner
                        .as_deref()
                        .is_some_and(|o| !o.eq_ignore_ascii_case(owner))
                {
                    continue;
                }
                if let Some(full) = r["full_name"].as_str() {
                    repos.push(full.to_string());
                }
            }
            if list.len() < 50 {
                break;
            }
        }
        Ok(repos)
    }

    /// The repo an action names, else the one followed, else the only one.
    async fn repo_for(&self, repo: Option<String>) -> Result<String> {
        if let Some(repo) = repo.or_else(following) {
            return Ok(repo);
        }
        match self.repos().await?.as_slice() {
            [one] => Ok(one.clone()),
            _ => bail!("which repo? give repo (owner/name)"),
        }
    }

    /// The milestones of every repo it reads, with their repo; `state` is
    /// open or all. A repo whose milestones can't be read is left out.
    async fn milestones_in(&self, state: &str) -> Result<Vec<(String, Value)>> {
        let repos = self.repos().await?;
        let lists = futures_util::future::join_all(repos.iter().map(|repo| async move {
            self.list(&format!("/repos/{repo}/milestones?state={state}&limit=50"))
                .await
        }))
        .await;
        Ok(repos
            .into_iter()
            .zip(lists)
            .flat_map(|(repo, list)| {
                list.unwrap_or_default()
                    .into_iter()
                    .map(move |m| (repo.clone(), m))
            })
            .collect())
    }

    async fn milestones(&self) -> Result<Vec<(String, Value)>> {
        self.milestones_in("open").await
    }

    /// The milestone with this number, or this title (any case), or the one
    /// title that holds it; in `repo` if given, else in any repo it reads.
    async fn milestone(&self, repo: Option<&str>, key: &str) -> Result<(String, Value)> {
        let key = key.trim().trim_start_matches('#');
        if key.is_empty() {
            bail!("which milestone?");
        }
        if let (Some(repo), Ok(id)) = (repo, key.parse::<u64>()) {
            let m = self.get(&format!("/repos/{repo}/milestones/{id}")).await?;
            return Ok((repo.to_string(), m));
        }
        let all: Vec<(String, Value)> = match repo {
            Some(repo) => self
                .list(&format!("/repos/{repo}/milestones?state=all&limit=50"))
                .await?
                .into_iter()
                .map(|m| (repo.to_string(), m))
                .collect(),
            None => self.milestones_in("all").await?,
        };
        let title = |m: &Value| m["title"].as_str().unwrap_or_default().to_lowercase();
        let key = key.to_lowercase();
        let id = key.parse::<u64>().ok();
        let pick = |found: Vec<&(String, Value)>, what: &str| match found.as_slice() {
            [one] => Ok((*one).clone()),
            [] => Err(None),
            _ => Err(Some(anyhow!(
                "more than one milestone {what} '{key}': give its repo, or its number"
            ))),
        };
        let exact: Vec<_> = all
            .iter()
            .filter(|(_, m)| id.is_some_and(|id| m["id"] == id) || title(m) == key)
            .collect();
        match pick(exact, "is") {
            Ok(m) => return Ok(m),
            Err(Some(err)) => return Err(err),
            Err(None) => {}
        }
        let near: Vec<_> = all
            .iter()
            .filter(|(_, m)| title(m).contains(&key))
            .collect();
        match pick(near, "holds") {
            Ok(m) => Ok(m),
            Err(Some(err)) => Err(err),
            Err(None) => bail!("no milestone '{key}' on {}", self.scope()),
        }
    }

    async fn open_issues(&self, repo: &str, milestone: u64) -> Result<Vec<Value>> {
        self.list(&format!(
            "/repos/{repo}/issues?state=open&type=issues&milestones={milestone}&limit=50"
        ))
        .await
    }

    async fn issue(&self, repo: &str, n: u64) -> Result<Value> {
        self.get(&format!("/repos/{repo}/issues/{n}")).await
    }

    async fn comments(&self, repo: &str, n: u64) -> Result<Vec<Value>> {
        self.list(&format!("/repos/{repo}/issues/{n}/comments"))
            .await
    }

    /// Whether an open issue blocks issue `n`; not when that can't be told.
    async fn blocked(&self, repo: &str, n: u64) -> bool {
        self.list(&format!("/repos/{repo}/issues/{n}/dependencies"))
            .await
            .map(|deps| deps.iter().any(|d| d["state"] == "open"))
            .unwrap_or(false)
    }

    async fn new_milestone(&self, repo: &str, title: &str, description: &str) -> Result<Value> {
        let body = json!({"title": title, "description": description});
        self.call(
            reqwest::Method::POST,
            &format!("/repos/{repo}/milestones"),
            Some(body),
        )
        .await
    }

    async fn move_issue(&self, repo: &str, n: u64, milestone: u64) -> Result<()> {
        let body = json!({"milestone": milestone});
        self.call(
            reqwest::Method::PATCH,
            &format!("/repos/{repo}/issues/{n}"),
            Some(body),
        )
        .await
        .map(drop)
    }

    async fn comment(&self, repo: &str, n: u64, body: &str) -> Result<Value> {
        self.call(
            reqwest::Method::POST,
            &format!("/repos/{repo}/issues/{n}/comments"),
            Some(json!({"body": body})),
        )
        .await
    }

    /// The `parked` label's id in `repo`, made when it isn't there yet.
    async fn parked_label(&self, repo: &str) -> Result<u64> {
        for page in 1..=10 {
            let list = self
                .list(&format!("/repos/{repo}/labels?limit=50&page={page}"))
                .await?;
            if let Some(id) = list
                .iter()
                .find(|l| l["name"] == PARKED)
                .and_then(|l| l["id"].as_u64())
            {
                return Ok(id);
            }
            if list.len() < 50 {
                break;
            }
        }
        let made = self
            .call(
                reqwest::Method::POST,
                &format!("/repos/{repo}/labels"),
                Some(json!({
                    "name": PARKED,
                    "color": "#d97706",
                    "description": "uz waits for your answer here: reply on the issue",
                })),
            )
            .await?;
        made["id"].as_u64().context("the new label has no id")
    }

    async fn park(&self, repo: &str, n: u64) -> Result<()> {
        let id = self.parked_label(repo).await?;
        self.call(
            reqwest::Method::POST,
            &format!("/repos/{repo}/issues/{n}/labels"),
            Some(json!({"labels": [id]})),
        )
        .await
        .map(drop)
    }

    async fn unpark(&self, repo: &str, n: u64) -> Result<()> {
        let id = self.parked_label(repo).await?;
        self.call(
            reqwest::Method::DELETE,
            &format!("/repos/{repo}/issues/{n}/labels/{id}"),
            None,
        )
        .await
        .map(drop)
    }

    async fn close_milestone(&self, repo: &str, id: u64) -> Result<()> {
        let body = json!({"state": "closed"});
        self.call(
            reqwest::Method::PATCH,
            &format!("/repos/{repo}/milestones/{id}"),
            Some(body),
        )
        .await
        .map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comment(login: &str, body: &str) -> Value {
        json!({"user": {"login": login}, "body": body})
    }

    #[test]
    fn a_yes_after_a_refusal_lets_its_kind_run() {
        let asked = format!(
            "{}\n{MARK_PARK}\nMay uz run this?",
            refused_mark(Kind::Main)
        );
        let other = format!(
            "{}\n{MARK_PARK}\nMay uz run this?",
            refused_mark(Kind::Drop)
        );
        let yes = [comment("uz", &asked), comment("evgnomon", "1")];
        assert_eq!(granted(&yes), BTreeSet::from([Kind::Main]));
        let yes = [comment("uz", &asked), comment("evgnomon", "Yes, push it.")];
        assert_eq!(granted(&yes), BTreeSet::from([Kind::Main]));
        let no = [
            comment("uz", &asked),
            comment("evgnomon", "2: open a PR instead"),
        ];
        assert!(granted(&no).is_empty());
        let none = [comment("uz", &asked)];
        assert!(granted(&none).is_empty());
        // A yes to an older question doesn't stand for a newer one.
        let again = [
            comment("uz", &asked),
            comment("evgnomon", "yes"),
            comment("uz", &asked),
        ];
        assert!(granted(&again).is_empty());
        // Each kind is its own question.
        let both = [
            comment("uz", &asked),
            comment("evgnomon", "ok"),
            comment("uz", &other),
            comment("evgnomon", "no"),
        ];
        assert_eq!(granted(&both), BTreeSet::from([Kind::Main]));
    }

    #[test]
    fn a_refused_command_goes_on_the_issue_without_its_secrets() {
        assert_eq!(
            redact("psql postgres://uz:hunter2@db/uz -c 'drop table x'"),
            "psql postgres://uz:***@db/uz -c 'drop table x'"
        );
        assert_eq!(
            redact("PGPASSWORD=hunter2 psql --token abc -c x"),
            "PGPASSWORD=*** psql --token *** -c x"
        );
        assert_eq!(redact("git push origin main"), "git push origin main");
    }

    #[tokio::test]
    async fn nothing_is_refused_with_someone_at_the_terminal() {
        assert!(!alone());
        assert_eq!(refuses("git push --force origin main").await, None);
    }

    fn scope(base: &str, owner: Option<&str>, name: Option<&str>) -> Option<Scope> {
        Some((base.into(), owner.map(String::from), name.map(String::from)))
    }

    #[test]
    fn reads_every_way_a_forge_or_repo_is_written() {
        let repo = scope("https://git.example.com", Some("uzcode"), Some("uzcode"));
        assert_eq!(parse_scope("git.example.com/uzcode/uzcode"), repo);
        assert_eq!(
            parse_scope("https://git.example.com/uzcode/uzcode.git"),
            repo
        );
        assert_eq!(parse_scope("https://git.example.com/uzcode/uzcode/"), repo);
        assert_eq!(parse_scope("git@git.example.com:uzcode/uzcode.git"), repo);
        assert_eq!(
            parse_scope("ssh://git@git.example.com:2222/uzcode/uzcode.git"),
            repo
        );
        assert_eq!(
            parse_scope("http://localhost:3000/a/b"),
            scope("http://localhost:3000", Some("a"), Some("b"))
        );
        // The whole forge, and one owner's repos on it.
        assert_eq!(
            parse_scope("git.example.com"),
            scope("https://git.example.com", None, None)
        );
        assert_eq!(
            parse_scope("https://git.example.com/rasanak"),
            scope("https://git.example.com", Some("rasanak"), None)
        );
        assert_eq!(parse_scope("uzcode/uzcode"), None);
        assert_eq!(parse_scope("git.example.com/a/b/c"), None);
    }

    #[test]
    fn stuck_when_three_issues_leave_the_count_where_it_was() {
        // Following began at 5; nothing to say before three issues.
        assert!(!stuck(&[5, 5, 6], 1));
        assert!(stuck(&[5, 5, 6, 5], 1));
        assert!(stuck(&[5, 6, 7, 8], 1));
        // Down by one over three issues is progress.
        assert!(!stuck(&[5, 6, 5, 4], 1));
        // After a triage at 4 counts, three more are needed.
        assert!(!stuck(&[5, 6, 7, 8, 8, 8], 4));
        assert!(stuck(&[5, 6, 7, 8, 8, 8, 8], 4));
    }

    /// Against a real forge: `UZ_DRIVE_REPO=git.example.com cargo test --lib
    /// drive::tests::live -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn live_reads_the_milestones_and_their_issues() {
        let forge = forge().expect("a forge");
        let repos = forge.repos().await.expect("repos");
        println!("repos: {}", repos.join(" "));
        let list = forge.milestones().await.expect("milestones");
        assert!(!list.is_empty(), "no open milestones on {}", forge.scope());
        let (repo, first) = &list[0];
        let id = first["id"].as_u64().unwrap();
        let (_, by_number) = forge
            .milestone(Some(repo), &id.to_string())
            .await
            .expect("by number");
        let title = by_number["title"].as_str().unwrap().to_string();
        let (found_in, by_title) = forge
            .milestone(None, &title.to_uppercase())
            .await
            .expect("by title, in any repo");
        assert_eq!((&found_in, &by_title["id"]), (repo, &json!(id)));
        let open = forge.open_issues(repo, id).await.expect("issues");
        for issue in &open {
            assert_eq!(
                issue["milestone"]["id"], id,
                "an issue of another milestone"
            );
        }
        if let Some(n) = open.first().and_then(|i| i["number"].as_u64()) {
            forge.blocked(repo, n).await;
            forge.comments(repo, n).await.expect("comments");
        }
        let prompt = suggest_prompt(true).await;
        assert!(prompt.contains(&title), "{prompt}");
        println!("{}", milestone_lines(list));
    }

    #[test]
    fn a_parked_issue_waits_for_a_reply_after_the_question() {
        let c = |body: &str| json!({"body": body});
        let asked = park_comment("Delete the old bucket?", &["yes".into(), "no".into()], "");
        assert!(asked.contains("1. yes\n2. no"));
        // Nothing after the question, or only uz's own comments: it waits.
        assert!(!answered(&[c("work so far"), c(&asked)]));
        assert!(!answered(&[c(&asked), c(&decided_comment("x", ""))]));
        assert!(answered(&[c(&asked), c("1")]));
        // A new question needs a new answer.
        assert!(!answered(&[c(&asked), c("1"), c(&asked)]));
        // Parked by the user, with no question of uz's: until the label goes.
        assert!(!answered(&[c("hold this"), c("still")]));
        assert!(parked(
            &json!({"labels": [{"name": "bug"}, {"name": PARKED}]})
        ));
        assert!(!parked(&json!({"labels": []})));
    }

    fn follow(repo: &str, id: u64, waits: Vec<u64>, why: &str) -> Follow {
        Follow {
            repo: repo.into(),
            id,
            title: format!("m{id}"),
            goal: String::new(),
            started: chrono::Local::now(),
            last: Last::Nothing,
            tries: BTreeMap::new(),
            skipped: BTreeSet::new(),
            closed: BTreeSet::new(),
            counts: vec![],
            triaged: 1,
            reviewed: false,
            planned: true,
            waits,
            why: why.into(),
        }
    }

    #[test]
    fn a_milestone_with_nothing_to_do_alone_is_left_for_the_next() {
        let mut d = Drive::default();
        // Only parked issues: it waits for answers, and a turn picks the next.
        d.leave(follow("o/r", 13, vec![121], "#121 waits for your answer"));
        assert_eq!(d.waiting.len(), 1);
        assert_eq!(d.waiting[0].parked, [121]);
        let why = d.pick.take().unwrap();
        assert!(why.contains("\"m13\" of o/r: #121 waits"), "{why}");
        assert!(d.passed.is_empty());
        // Done or only skipped: passed, not waited on. What was skipped
        // stays skipped when uz comes back.
        let mut f = follow("o/r", 14, vec![], "#98 was skipped");
        f.skipped.insert(98);
        d.leave(f);
        assert!(d.passed.contains(&("o/r".to_string(), 14)));
        assert_eq!(d.skipped[&("o/r".to_string(), 14)], [98].into());
        assert_eq!(d.waiting.len(), 1);
        assert!(d.pick.is_some() && d.suggest);

        let m = |id: u64, updated: &str| {
            (
                "o/r".to_string(),
                json!({"id": id, "title": format!("m{id}"), "updated_at": updated}),
            )
        };
        let skip: BTreeMap<(String, u64), &str> =
            [(("o/r".to_string(), 13), "waits for the user's answers")].into();
        let lines = pick_lines(vec![m(13, "2026-12-20"), m(14, "2026-12-21")], &skip);
        let lines: Vec<&str> = lines.lines().collect();
        assert!(lines[0].contains("\"m14\"") && !lines[0].contains("not now"));
        assert!(lines[1].ends_with("[not now: waits for the user's answers]"));
        assert_eq!(pick_lines(vec![], &skip), "(none)");
    }

    #[test]
    fn alone_nothing_a_command_runs_waits_on_a_terminal() {
        let dir = std::env::temp_dir().join(format!("uz-drive-test-{}", std::process::id()));
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("gpg"), "").unwrap();
        let shims = dir.join("shims");
        let s = |v: &str| OsString::from(v);
        let path = s(&bin.display().to_string());
        let start = vec![
            (s("PATH"), path.clone()),
            (s("EDITOR"), s("vim")),
            (s("GPG_TTY"), s("/dev/pts/1")),
        ];
        let own = |k: &str| match k {
            "EDITOR" => Some(s("vim")),
            "GPG_TTY" => Some(s("/dev/pts/1")),
            _ => None,
        };
        let get = |env: &[(OsString, OsString)], k: &str| {
            env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone())
        };
        let mut env = start.clone();
        quiet_env_in(&mut env, true, Some(&shims), own);
        assert_eq!(get(&env, "EDITOR"), Some(s("true")));
        assert_eq!(get(&env, "GIT_TERMINAL_PROMPT"), Some(s("0")));
        assert_eq!(get(&env, "GPG_TTY"), None);
        let first = std::env::split_paths(&get(&env, "PATH").unwrap()).next();
        assert_eq!(first.as_deref(), Some(shims.as_path()));
        let shim = std::fs::read_to_string(shims.join("gpg")).unwrap();
        assert!(shim.contains("--pinentry-mode error"), "{shim}");
        // Back with the user: what changed goes back to uz's own.
        quiet_env_in(&mut env, false, Some(&shims), own);
        assert_eq!(get(&env, "EDITOR"), Some(s("vim")));
        assert_eq!(get(&env, "GPG_TTY"), Some(s("/dev/pts/1")));
        assert_eq!(get(&env, "GIT_TERMINAL_PROMPT"), None);
        assert_eq!(get(&env, "PATH"), Some(path));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keeps_what_a_suggestion_asked_in_one_line() {
        assert_eq!(one_line("a\n  b\tc "), "a b c");
        assert_eq!(cut("héllo", 2), "h…");
    }
}
