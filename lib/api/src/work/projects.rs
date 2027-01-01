// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Projects and parts: which packages belong together, and which go first
//! (ADR-0005).
//!
//! The packages for one result form a project (`P-3`): a name, nothing to
//! approve. A package can be part of another one: it's in the same
//! project, it's approved with it, and the whole goes once its parts are
//! handed in.
//!
//! Drive takes the project with the highest [`Score`] first: its priority
//! (the highest of its approved packages'), a point for each day its oldest
//! approved package has waited, and [`STARTED`] when uz began it, so what's
//! begun gets finished. A package in no project, with its parts, counts as
//! one of its own. [`Store::work_board`] works it out in one place, for
//! [`Store::next_work_package`] and for the page that says why.

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgConnection;
use uuid::Uuid;

use super::{
    By, EventKind, NewEvent, PACKAGE, State, TITLE_CHARS, Tx, WorkError, WorkPackage, WorkResult,
    lock, log, package_id,
};
use crate::store::Store;

/// What having been started adds to a project's score.
pub const STARTED: i64 = 2;

/// Why a project goes when it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Score {
    pub score: i64,
    /// The highest priority of its approved packages that aren't done.
    pub priority: i32,
    /// Whole days since the first of those was approved.
    pub waited_days: i64,
    /// uz took one of its packages before.
    pub started: bool,
}

impl Score {
    fn new(priority: i32, waited_days: i64, started: bool) -> Self {
        Self {
            score: i64::from(priority) + waited_days + if started { STARTED } else { 0 },
            priority,
            waited_days,
            started,
        }
    }

    /// In words: `score 9: priority 4, 3 days waited, +2 as it's started`.
    pub fn why(&self) -> String {
        let mut why = format!(
            "score {}: priority {}, {} day{} waited",
            self.score,
            self.priority,
            self.waited_days,
            if self.waited_days == 1 { "" } else { "s" },
        );
        if self.started {
            why.push_str(&format!(", +{STARTED} as it's started"));
        }
        why
    }
}

/// The packages for one result: a project, or a package in none with its
/// parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Project {
    /// `P-<id>`; `None` for a package in no project.
    pub key: Option<String>,
    /// The result; a lone package's own title.
    pub title: String,
    /// `None` while nothing in it is approved and open.
    #[serde(flatten)]
    pub score: Option<Score>,
    /// The score in words, or what it waits for.
    pub why: String,
    /// Its packages' keys, first to go first.
    pub packages: Vec<String>,
    /// Every one of them is done or dropped.
    pub closed: bool,
}

/// The board as drive goes through it.
#[derive(Debug, Clone)]
pub struct Board {
    /// First to go first: by project, then by priority.
    pub packages: Vec<WorkPackage>,
    /// First to go first; those with nothing approved next, the closed last.
    pub projects: Vec<Project>,
    /// The open packages each package waits for, by key.
    pub blocked_by: BTreeMap<String, Vec<String>>,
}

impl Board {
    /// The project `key` is in.
    pub fn project_of(&self, key: &str) -> Option<&Project> {
        self.projects
            .iter()
            .find(|p| p.packages.iter().any(|k| k == key))
    }
}

/// What a project's packages come to; `None` while none is approved and
/// open.
fn score(packages: &[&WorkPackage], started: &HashSet<i64>, now: DateTime<Utc>) -> Option<Score> {
    let open = || {
        packages
            .iter()
            .filter(|p| p.state.is_approved() && !p.state.is_closed())
    };
    let priority = open().map(|p| p.priority).max()?;
    let since = open().filter_map(|p| p.approved_at).min().unwrap_or(now);
    Some(Score::new(
        priority,
        (now - since).num_days().max(0),
        packages.iter().any(|p| started.contains(&p.id)),
    ))
}

/// The package `id` is part of in the end: itself when it's part of none.
fn whole(id: i64, parents: &HashMap<i64, i64>) -> i64 {
    let mut at = id;
    // No more steps than there are packages, whatever the rows say.
    for _ in 0..=parents.len() {
        match parents.get(&at) {
            Some(parent) => at = *parent,
            None => break,
        }
    }
    at
}

/// `packages` by project, first to go first; `titles` names the projects by
/// key.
fn grouped(
    packages: &[WorkPackage],
    titles: &HashMap<String, String>,
    started: &HashSet<i64>,
    now: DateTime<Utc>,
) -> Vec<Project> {
    let parents: HashMap<i64, i64> = packages
        .iter()
        .filter_map(|p| Some((p.id, package_id(p.part_of.as_deref()?)?)))
        .collect();
    let mut groups: BTreeMap<(Option<&str>, i64), Vec<&WorkPackage>> = BTreeMap::new();
    for p in packages {
        let group = match p.project.as_deref() {
            Some(project) => (Some(project), 0),
            None => (None, whole(p.id, &parents)),
        };
        groups.entry(group).or_default().push(p);
    }
    let mut projects: Vec<(i32, i64, Project)> = groups
        .into_iter()
        .map(|((key, root), mut group)| {
            group.sort_by_key(|p| (std::cmp::Reverse(p.priority), p.id));
            let score = score(&group, started, now);
            let closed = group.iter().all(|p| p.state.is_closed());
            let title = match key {
                Some(key) => titles.get(key).cloned().unwrap_or_else(|| key.into()),
                None => {
                    let whole = group.iter().find(|p| p.id == root).unwrap_or(&group[0]);
                    whole.title.clone()
                }
            };
            let open = group.iter().filter(|p| !p.state.is_closed());
            let priority = open.map(|p| p.priority).max().unwrap_or(0);
            let first = group.iter().map(|p| p.id).min().unwrap_or(0);
            let project = Project {
                key: key.map(String::from),
                title,
                why: match (&score, closed) {
                    (Some(score), _) => score.why(),
                    (None, true) => "finished".into(),
                    (None, false) => "nothing in it is approved yet".into(),
                },
                score,
                packages: group.iter().map(|p| p.key.clone()).collect(),
                closed,
            };
            (priority, first, project)
        })
        .collect();
    projects.sort_by_key(|(priority, first, p)| {
        (
            p.closed,
            std::cmp::Reverse(p.score.map(|s| s.score)),
            std::cmp::Reverse(*priority),
            *first,
        )
    });
    projects.into_iter().map(|(_, _, p)| p).collect()
}

/// The open packages that hold up others, as (the one held up, the key of
/// what it waits for): what `blocks` it until it's done, and its parts until
/// they're handed in. For the package `of` alone, when given.
pub(super) async fn blockers(
    conn: &mut PgConnection,
    of: Option<i64>,
) -> WorkResult<Vec<(i64, String)>> {
    Ok(sqlx::query_as(
        "SELECT held, key FROM (
             SELECT l.target_package_id AS held, b.id, b.key
             FROM work_package_links l JOIN work_packages b ON b.id = l.package_id
             WHERE l.kind = 'package' AND l.relation = 'blocks'
               AND b.state NOT IN ('done', 'dropped')
             UNION
             SELECT p.part_of, p.id, p.key FROM work_packages p
             WHERE p.part_of IS NOT NULL AND p.state NOT IN ('review', 'done', 'dropped')
         ) held WHERE $1::bigint IS NULL OR held = $1
         ORDER BY held, id",
    )
    .bind(of)
    .fetch_all(conn)
    .await?)
}

/// Selects the ids of `$1`'s parts, theirs, and so on; those of a dropped
/// one aren't work any more.
const PARTS: &str = "WITH RECURSIVE parts AS (
         SELECT id, state FROM work_packages WHERE part_of = $1
         UNION
         SELECT p.id, p.state FROM work_packages p JOIN parts ON p.part_of = parts.id
         WHERE parts.state <> 'dropped'
     ) SELECT id FROM parts";

/// `package`'s parts and theirs that are still proposals, locked until `tx`
/// ends: what approving it approves too.
pub(super) async fn proposed_parts(tx: &mut Tx, package: i64) -> WorkResult<Vec<WorkPackage>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PACKAGE} FROM work_packages WHERE id IN ({PARTS}) AND state = 'proposal'
         ORDER BY id FOR UPDATE"
    )))
    .bind(package)
    .fetch_all(&mut **tx)
    .await?)
}

/// The project someone names: one there is by its key (`P-3`), else the one
/// for the result `named`, made by `actor` when it's new.
async fn project_named(tx: &mut Tx, actor: By<'_>, named: &str) -> WorkResult<(i64, String)> {
    let title = named.split_whitespace().collect::<Vec<_>>().join(" ");
    let id = title.strip_prefix("P-").or(title.strip_prefix("p-"));
    if let Some(id) = id.filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())) {
        let found: Option<(i64, String)> =
            sqlx::query_as("SELECT id, title FROM work_projects WHERE id = $1")
                .bind(id.parse::<i64>().unwrap_or(0))
                .fetch_optional(&mut **tx)
                .await?;
        return found.ok_or_else(|| WorkError::Invalid(format!("there's no project P-{id}")));
    }
    if title.chars().count() > TITLE_CHARS {
        return Err(WorkError::Invalid(format!(
            "a project is named by its result, in {TITLE_CHARS} characters at most"
        )));
    }
    Ok(sqlx::query_as(
        "INSERT INTO work_projects (title, created_by, created_at) VALUES ($1, $2, $3)
         ON CONFLICT (lower(title)) DO UPDATE SET title = work_projects.title
         RETURNING id, title",
    )
    .bind(&title)
    .bind(actor.id)
    .bind(Utc::now())
    .fetch_one(&mut **tx)
    .await?)
}

/// Where a package belongs; `None` leaves it, an empty name takes it out.
#[derive(Debug, Clone, Copy, Default)]
pub struct Place<'a> {
    /// A project's key, or its result, which makes one when it's new.
    pub project: Option<&'a str>,
    /// The package it's part of; it's then in that one's project.
    pub part_of: Option<&'a str>,
}

impl Place<'_> {
    pub fn is_empty(&self) -> bool {
        self.project.is_none() && self.part_of.is_none()
    }
}

/// Puts `package`, locked in `tx`, where `to` says, by `actor`, its parts
/// with it.
pub(super) async fn place(
    tx: &mut Tx,
    package: &WorkPackage,
    actor: impl Into<By<'_>>,
    to: Place<'_>,
) -> WorkResult<()> {
    let actor = actor.into();
    let now = Utc::now();
    let mut notes = Vec::new();
    let mut parent = package.part_of.clone();
    if let Some(part_of) = to.part_of.map(str::trim) {
        parent = match part_of {
            "" => None,
            key => {
                let whole = lock(tx, key).await?;
                let parts: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(PARTS.to_string()))
                    .bind(package.id)
                    .fetch_all(&mut **tx)
                    .await?;
                if whole.id == package.id || parts.contains(&whole.id) {
                    return Err(WorkError::Invalid(format!(
                        "{} can't be part of {}: that's itself, or a part of it",
                        package.key, whole.key
                    )));
                }
                if whole.state.is_closed() {
                    return Err(WorkError::Refused {
                        key: whole.key,
                        from: whole.state,
                        action: "given parts",
                    });
                }
                Some(whole.key)
            }
        };
        if parent != package.part_of {
            sqlx::query("UPDATE work_packages SET part_of = $2, updated_at = $3 WHERE id = $1")
                .bind(package.id)
                .bind(parent.as_deref().and_then(package_id))
                .bind(now)
                .execute(&mut **tx)
                .await?;
            notes.push(match &parent {
                Some(parent) => format!("part of {parent}"),
                None => "part of no other package".into(),
            });
        }
    }
    if let (Some(parent), None, Some(_)) = (&parent, to.part_of, to.project) {
        return Err(WorkError::Invalid(format!(
            "{} is part of {parent}, so it's in that one's project: move {parent}",
            package.key
        )));
    }
    let project: Option<(i64, String)> = match (&parent, to.project.map(str::trim)) {
        // A part goes where the whole is.
        (Some(parent), _) => sqlx::query_as(
            "SELECT j.id, j.title FROM work_packages p JOIN work_projects j ON j.id = p.project_id
                 WHERE p.id = $1",
        )
        .bind(package_id(parent))
        .fetch_optional(&mut **tx)
        .await?,
        (None, Some("")) => None,
        (None, Some(named)) => Some(project_named(tx, actor, named).await?),
        (None, None) if notes.is_empty() => return Ok(()),
        // It was a part and stands alone now, in the same project.
        (None, None) => return note(tx, package, actor, &notes, now).await,
    };
    let key = project.as_ref().map(|(id, _)| format!("P-{id}"));
    if key != package.project {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE work_packages SET project_id = $2, updated_at = $3
             WHERE id = $1 OR id IN ({PARTS})"
        )))
        .bind(package.id)
        .bind(project.as_ref().map(|(id, _)| *id))
        .bind(now)
        .execute(&mut **tx)
        .await?;
        notes.push(match &project {
            Some((id, title)) => format!("project: P-{id} {title}"),
            None => "project: none".into(),
        });
    }
    note(tx, package, actor, &notes, now).await
}

/// `notes` as one edit in the package's log, if there are any.
async fn note(
    tx: &mut Tx,
    package: &WorkPackage,
    actor: By<'_>,
    notes: &[String],
    now: DateTime<Utc>,
) -> WorkResult<()> {
    if notes.is_empty() {
        return Ok(());
    }
    let notes = notes.join("\n");
    let event = NewEvent::note(EventKind::Edit, &notes);
    log(tx, package.id, actor, event, now).await
}

impl Store {
    /// The whole board, in the order drive goes through it.
    pub async fn work_board(&self) -> WorkResult<Board> {
        let mut packages = self.work_packages(None).await?;
        let pool = self.work_pool().await?;
        let titles: Vec<(String, String)> = sqlx::query_as("SELECT key, title FROM work_projects")
            .fetch_all(&pool)
            .await?;
        let started: Vec<i64> = sqlx::query_scalar(
            "SELECT DISTINCT package_id FROM work_package_events WHERE to_state = 'in_progress'",
        )
        .fetch_all(&pool)
        .await?;
        let projects = grouped(
            &packages,
            &titles.into_iter().collect(),
            &started.into_iter().collect(),
            Utc::now(),
        );
        let place: HashMap<&str, usize> = projects
            .iter()
            .flat_map(|p| &p.packages)
            .enumerate()
            .map(|(at, key)| (key.as_str(), at))
            .collect();
        packages.sort_by_key(|p| place.get(p.key.as_str()).copied());
        let open: HashMap<i64, &str> = packages
            .iter()
            .filter(|p| !p.state.is_closed())
            .map(|p| (p.id, p.key.as_str()))
            .collect();
        let mut blocked_by: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (held, by) in blockers(&mut *pool.acquire().await?, None).await? {
            if let Some(key) = open.get(&held) {
                blocked_by.entry(key.to_string()).or_default().push(by);
            }
        }
        Ok(Board {
            packages,
            projects,
            blocked_by,
        })
    }

    /// `key`'s parts, and theirs, oldest first.
    pub async fn work_package_parts(&self, package: &WorkPackage) -> WorkResult<Vec<WorkPackage>> {
        let pool = self.work_pool().await?;
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {PACKAGE} FROM work_packages WHERE id IN ({PARTS}) ORDER BY id"
        )))
        .bind(package.id)
        .fetch_all(&pool)
        .await?)
    }

    /// Put `key` in a project or under another package, by `actor`, while it
    /// isn't closed. Its approval stands: this changes when it goes, not
    /// what is done.
    pub async fn place_work_package(
        &self,
        key: &str,
        actor: &Uuid,
        to: Place<'_>,
    ) -> WorkResult<WorkPackage> {
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        if package.state.is_closed() {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action: "put in a project",
            });
        }
        place(&mut tx, &package, actor, to).await?;
        self.commit_and_read(tx, &package.key).await
    }

    /// Drive, `by`, putting a waiting proposal in plain words and with the
    /// others for its result, in one step. The body it had stays in the log.
    /// Of an approved package it only sets the project.
    pub async fn rewrite_work_package(
        &self,
        key: &str,
        by: By<'_>,
        title: Option<&str>,
        body: Option<&str>,
        to: Place<'_>,
    ) -> WorkResult<WorkPackage> {
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        let only_placed = title.is_none() && body.is_none() && to.part_of.is_none();
        if package.state != State::Proposal && (package.state.is_closed() || !only_placed) {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action: "rewritten by drive",
            });
        }
        if let Some(title) = title {
            let title = super::check_drive_title(title)?;
            super::set_title(&mut tx, &package, by, title, false, Utc::now()).await?;
        }
        if let Some(body) = body.map(str::trim).filter(|b| *b != package.body) {
            if body.is_empty() {
                return Err(WorkError::Invalid("the body is empty".into()));
            }
            super::check_words(body)?;
            super::set_body(&mut tx, &package, body, Utc::now()).await?;
            let event = NewEvent::note(EventKind::Edit, body);
            log(&mut tx, package.id, by, event, Utc::now()).await?;
        }
        place(&mut tx, &package, by, to).await?;
        self.commit_and_read(tx, &package.key).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{approve, new_package};
    use super::super::{Action, Link, LinkKind, NewPackage, PROPOSAL_WORDS, Relation, body_sha};
    use super::*;

    fn by<'a>(id: &'a Uuid, worker: &'a str) -> By<'a> {
        By {
            id,
            worker: Some(worker),
            via: None,
        }
    }

    fn within<'a>(project: &'a str) -> Place<'a> {
        Place {
            project: Some(project),
            part_of: None,
        }
    }

    fn part_of<'a>(key: &'a str) -> Place<'a> {
        Place {
            project: None,
            part_of: Some(key),
        }
    }

    async fn made(store: &Store, by: &Uuid, new: NewPackage<'_>) -> String {
        store.create_work_package(by, new).await.unwrap().key
    }

    /// As if `key` had been approved `days` ago.
    async fn waited(store: &Store, key: &str, days: i64) {
        let pool = store.work_pool().await.unwrap();
        sqlx::query("UPDATE work_packages SET approved_at = $2 WHERE key = $1")
            .bind(key)
            .bind(Utc::now() - chrono::Duration::days(days))
            .execute(&pool)
            .await
            .unwrap();
    }

    #[test]
    fn a_score_says_what_its_made_of() {
        let score = Score::new(4, 3, true);
        assert_eq!(score.score, 9);
        assert_eq!(
            score.why(),
            "score 9: priority 4, 3 days waited, +2 as it's started"
        );
        assert_eq!(
            Score::new(0, 1, false).why(),
            "score 1: priority 0, 1 day waited"
        );
    }

    #[tokio::test]
    async fn drive_takes_the_project_with_the_highest_score() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let new = |title, priority, project| NewPackage {
            priority,
            place: Place {
                project,
                part_of: None,
            },
            ..new_package(title)
        };
        let urgent = made(store, &person, new("urgent", 4, None)).await;
        let first = made(store, &person, new("first", 1, Some("The site is fast"))).await;
        let second = made(store, &person, new("second", 0, Some("the site is  fast"))).await;
        let waiting = made(store, &person, new("waiting", 0, Some("Mail arrives"))).await;
        let proposal = made(store, &person, new("proposal", 50, Some("Mail arrives"))).await;
        for key in [&urgent, &first, &second, &waiting] {
            approve(store, key, &person).await;
        }
        waited(store, &second, 2).await;

        // Named twice, it's one project; a proposal's priority counts for
        // nothing until someone approves it.
        let board = store.work_board().await.unwrap();
        let read = |board: &Board| -> Vec<(String, Option<i64>)> {
            let score = |p: &Project| p.score.map(|s| s.score);
            let projects = board.projects.iter();
            projects.map(|p| (p.title.clone(), score(p))).collect()
        };
        let named = |list: &[(&str, i64)]| -> Vec<(String, Option<i64>)> {
            list.iter()
                .map(|(title, score)| (title.to_string(), Some(*score)))
                .collect()
        };
        assert_eq!(
            read(&board),
            named(&[("urgent", 4), ("The site is fast", 3), ("Mail arrives", 0)])
        );
        assert_eq!(board.projects[1].packages, [first.clone(), second.clone()]);
        assert_eq!(board.packages[0].key, urgent);

        let next = async || {
            let next = store
                .next_work_package(&drive, "", &[], None)
                .await
                .unwrap();
            next.map(|p| p.key)
        };
        assert_eq!(next().await.as_ref(), Some(&urgent));
        assert_eq!(next().await.as_ref(), Some(&first));
        // The log says why it was its turn.
        let event = store.work_package_events(&first).await.unwrap().pop();
        let why = event.unwrap().body;
        assert_eq!(
            why,
            "P-1 The site is fast, score 3: priority 1, 2 days waited"
        );
        // Started, the project goes before one that would have tied with it.
        waited(store, &waiting, 4).await;
        let board = store.work_board().await.unwrap();
        assert_eq!(
            read(&board),
            named(&[("urgent", 6), ("The site is fast", 5), ("Mail arrives", 4)])
        );
        assert!(board.projects[1].why.ends_with("+2 as it's started"));
        assert_eq!(next().await, Some(second));
        assert_eq!(next().await, Some(waiting));
        assert_eq!(next().await, None);
        let open = store.work_package(&proposal).await.unwrap();
        assert_eq!(open.state, State::Proposal);
    }

    /// Three uz at once, told nothing, take three projects to their end.
    #[tokio::test]
    async fn several_uz_finish_three_projects_unprompted() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let mut keys = Vec::new();
        for project in ["One", "Two", "Three"] {
            let new = NewPackage {
                place: within(project),
                ..new_package("the whole")
            };
            let whole = made(store, &person, new).await;
            let mut parts = BTreeMap::new();
            for _ in 0..3 {
                let new = NewPackage {
                    place: part_of(&whole),
                    ..new_package("a part")
                };
                let part = made(store, &person, new).await;
                parts.insert(part, body_sha("do the thing"));
            }
            let sha = body_sha("do the thing");
            keys.push(whole.clone());
            keys.extend(parts.keys().cloned());
            // One yes for the whole.
            let approve = Action::Approve { sha, parts };
            store
                .advance_work_package(&whole, &person, &approve)
                .await
                .unwrap();
        }
        let finish = Action::Finish {
            summary: "did it".into(),
        };
        let uz = async |name: &str| {
            let mut took = Vec::new();
            for _ in 0..50 {
                let me = by(&drive, name);
                match store.next_work_package(me, name, &[], None).await.unwrap() {
                    Some(package) => {
                        let key = package.key;
                        store.advance_work_package(&key, me, &finish).await.unwrap();
                        took.push(key);
                    }
                    None if took.len() == keys.len() => break,
                    None => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
                }
            }
            took
        };
        let (a, b, c) = tokio::join!(uz("a"), uz("b"), uz("c"));
        assert!(!a.is_empty() && !b.is_empty() && !c.is_empty());
        let mut took = [a, b, c].concat();
        took.sort();
        keys.sort();
        assert_eq!(took, keys, "each once");
        let board = store.work_board().await.unwrap();
        assert!(board.packages.iter().all(|p| p.state == State::Review));
        assert_eq!(board.projects.len(), 3);
    }

    #[tokio::test]
    async fn a_package_is_approved_with_its_parts_and_goes_after_them() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let new = |title, place| NewPackage {
            place,
            ..new_package(title)
        };
        let whole = made(store, &person, new("whole", within("Mail arrives"))).await;
        let part = made(store, &person, new("part", part_of(&whole))).await;
        let deeper = made(store, &person, new("deeper", part_of(&part))).await;
        let given_up = made(store, &person, new("given up", part_of(&whole))).await;
        let reason = String::new();
        store
            .advance_work_package(&given_up, &person, &Action::Drop { reason })
            .await
            .unwrap();
        let now = store.work_package(&deeper).await.unwrap();
        assert_eq!(now.project.as_deref(), Some("P-1"), "in the whole's");

        // Nothing goes under itself, and a part goes where the whole is.
        for (key, to) in [
            (&whole, part_of(&deeper)),
            (&whole, part_of(&whole)),
            (&part, within("Elsewhere")),
            (&whole, within("P-99")),
        ] {
            let err = store.place_work_package(key, &person, to).await;
            assert!(matches!(err, Err(WorkError::Invalid(_))), "{key} {to:?}");
        }
        store
            .place_work_package(&whole, &person, within("Mail is read"))
            .await
            .unwrap();
        let now = store.work_package(&deeper).await.unwrap();
        assert_eq!(now.project.as_deref(), Some("P-2"), "along with the whole");

        // Approved only as a whole that was read, down to each part.
        let sha = body_sha("do the thing");
        let approval = |parts: &[(&String, &str)]| Action::Approve {
            sha: sha.clone(),
            parts: parts
                .iter()
                .map(|(key, sha)| (key.to_string(), sha.to_string()))
                .collect(),
        };
        for unread in [
            approval(&[]),
            approval(&[(&part, &sha)]),
            approval(&[(&part, &sha), (&deeper, "0000")]),
        ] {
            let err = store.advance_work_package(&whole, &person, &unread).await;
            assert!(matches!(err, Err(WorkError::Unread { .. })), "{err:?}");
            for key in [&whole, &part, &deeper] {
                let now = store.work_package(key).await.unwrap();
                assert_eq!(now.state, State::Proposal, "{key}");
            }
        }
        let read = approval(&[(&part, &sha), (&deeper, &sha)]);
        store
            .advance_work_package(&whole, &person, &read)
            .await
            .unwrap();
        for key in [&whole, &part, &deeper] {
            let now = store.work_package(key).await.unwrap();
            assert_eq!(
                (now.state, now.approved_by, now.approved_sha.as_ref()),
                (State::Backlog, Some(person), Some(&sha)),
                "{key}"
            );
        }
        let now = store.work_package(&given_up).await.unwrap();
        assert_eq!(now.state, State::Dropped);

        // A part someone adds later waits for a yes of its own.
        let later = made(store, &drive, new("later", part_of(&whole))).await;
        let now = store.work_package(&later).await.unwrap();
        assert_eq!(now.state, State::Proposal);
        let board = store.work_board().await.unwrap();
        assert_eq!(board.blocked_by[&whole], [part.clone(), later.clone()]);
        approve(store, &later, &person).await;

        // The deepest first, the whole once its parts are handed in.
        let mut order = Vec::new();
        while let Some(next) = store
            .next_work_package(&drive, "", &[], None)
            .await
            .unwrap()
        {
            let summary = "did it".into();
            store
                .advance_work_package(&next.key, &drive, &Action::Finish { summary })
                .await
                .unwrap();
            order.push(next.key);
        }
        assert_eq!(order, [deeper, part, later, whole]);
    }

    #[tokio::test]
    async fn drive_rewrites_only_what_nobody_approved() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let uz = by(&drive, "desk");
        let long = "word ".repeat(PROPOSAL_WORDS + 1);
        let new = NewPackage {
            body: &long,
            ..new_package("long")
        };
        let err = store.create_work_package(&person, new).await.unwrap_err();
        assert!(err.to_string().contains("120 plain words"), "{err}");

        let key = made(store, &person, new_package("a thing")).await;
        let to = within("The site is fast");
        let rewrite = async |title, body, to| {
            let made = store.rewrite_work_package(&key, uz, title, body, to);
            made.await
        };
        let err = rewrite(None, Some(&long), Place::default()).await;
        assert!(matches!(err, Err(WorkError::Invalid(_))));
        let plain = rewrite(Some("Pages load"), Some("Pages load fast."), to)
            .await
            .unwrap();
        assert_eq!(
            (plain.title.as_str(), plain.body.as_str()),
            ("Pages load", "Pages load fast.")
        );
        assert_eq!(plain.project.as_deref(), Some("P-1"));
        assert_eq!(plain.state, State::Proposal);
        // What it said before is in the log, and who changed it.
        let events = store.work_package_events(&key).await.unwrap();
        assert_eq!(events[0].body, "do the thing");
        assert!(events[1..].iter().all(|e| e.actor == drive));

        // One that follows from it is for the same result.
        let relates = [Link::new(LinkKind::Package, &key, Some(Relation::Relates)).unwrap()];
        let follows = NewPackage {
            links: &relates,
            ..new_package("a follow-up")
        };
        let follows = store.create_work_package(&drive, follows).await.unwrap();
        assert_eq!(follows.project.as_deref(), Some("P-1"));

        let approved = approve(store, &key, &person).await;
        for (title, body, to) in [
            (Some("Other"), None, Place::default()),
            (None, Some("Other"), Place::default()),
            (None, None, part_of(&follows.key)),
        ] {
            let err = rewrite(title, body, to).await;
            assert!(matches!(err, Err(WorkError::Refused { .. })), "{err:?}");
        }
        let moved = rewrite(None, None, within("Another")).await.unwrap();
        assert_eq!(moved.approved_sha, approved.approved_sha);
        assert_eq!(moved.project.as_deref(), Some("P-2"));
    }
}
