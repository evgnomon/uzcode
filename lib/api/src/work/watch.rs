// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! A broken primary branch is mended first (ADR-0005).
//!
//! No merge waits for the long build, so the board looks after it instead,
//! for each workflow a person asked it to watch ([`Store::watch_builds`]):
//!
//! - **It builds the primary branch** whenever that has moved and no build
//!   of it runs: one after the other, each of the newest commit, and none is
//!   cancelled by the next merge. A commit whose build didn't go well is
//!   built once more, so a fault that wasn't the code's shows as one.
//! - **When a build fails it makes a package**, which goes before all others
//!   ([`URGENT`]). Nothing else stops: the others work and merge on. There's
//!   one such package at a time, and what fails while it's open is its own to
//!   see to.
//!
//! Nobody approves that package when it's made: the yes was given before, to
//! the body it has, by a person who holds `work.approve`. The board fills in
//! only builds and commits, by number, so no words from the forge get into a
//! prompt. Its log says whose yes it was, and from when.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::{Action, By, EventKind, NewEvent, NewPackage, PACKAGE, State, WorkPackage};
use super::{WorkError, WorkResult, apply, body_sha, check_words, is_repo, log, needs};
use crate::App;
use crate::store::Store;
use crate::work_forge::{self, Build, Builds, Outcome};

/// From this priority on, a package goes before the one a uz was on before.
pub const URGENT: i32 = 1000;

/// How often the builds are looked at.
const LOOK_EVERY: Duration = Duration::from_secs(60);
/// How long one look may take: a forge that doesn't answer holds up no other.
const PATIENCE: Duration = Duration::from_secs(90);
/// How often one commit is built while its builds don't go well.
const BUILDS: usize = 2;

/// What a package of a failed build says, and what a person says yes to.
pub const BODY: &str = "\
The build of {repo}'s primary branch fails. Get it green again before anything else.

Failed: {run}, at {failed}. Last good: {good}.

Find in its log what broke it since the last good one, and mend it. When that takes more than half \
an hour, revert the commit that broke it, and name it in your summary. When the cause isn't in the \
repository, or a newer build is green, change nothing and say so.

Change nothing else, and never remove or skip a test to get there.

Proof:
- A build of the primary branch with your change in it is green. The board starts it after the \
merge: wait for it.
";

/// A workflow the board watches on a primary branch.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, Serialize)]
pub struct Watch {
    #[serde(skip)]
    id: i64,
    pub repo: String,
    /// Its file, `build.yaml`.
    pub workflow: String,
    /// What its packages say, as it was approved.
    pub body: String,
    /// What a uz has to have to take them.
    pub needs: Vec<String>,
    pub approved_by: Uuid,
    pub approved_at: DateTime<Utc>,
    /// The last package it made, `WP-<id>`.
    pub package: Option<String>,
    #[serde(skip)]
    seen_run: Option<i64>,
}

const WATCH: &str = "id, repo, workflow, body, needs, approved_by, approved_at, \
                     'WP-' || package_id AS package, seen_run";

/// A failed build to mend: its run, and the last good one.
#[derive(Debug, PartialEq, Eq)]
struct Broken<'a> {
    run: &'a Build,
    good: Option<&'a Build>,
}

/// Whether the newest commit is to be built now.
fn to_build(builds: &Builds) -> bool {
    let of_tip = || builds.runs.iter().filter(|r| r.sha == builds.tip);
    !builds.tip.is_empty()
        && !builds.runs.iter().any(|r| r.outcome == Outcome::Open)
        && !of_tip().any(|r| r.outcome == Outcome::Green)
        && of_tip().count() < BUILDS
}

/// The failed build that needs a package, when the one before (`last`) is
/// settled: a run newer than `seen`. After a package someone dropped, which
/// is a no, only once a build was green in between.
fn broken(builds: &Builds, last: Option<State>, seen: i64) -> Option<Broken<'_>> {
    let good = builds.runs.iter().find(|r| r.outcome == Outcome::Green);
    let run = builds
        .runs
        .iter()
        .find(|r| matches!(r.outcome, Outcome::Green | Outcome::Red))
        .filter(|r| r.outcome == Outcome::Red && r.id > seen)?;
    let refused = last == Some(State::Dropped) && good.is_none_or(|g| g.id <= seen);
    (!last.is_some_and(is_open) && !refused).then_some(Broken { run, good })
}

/// Whether a package is still to mend what broke. One in review has done so.
fn is_open(state: State) -> bool {
    !matches!(state, State::Review | State::Done | State::Dropped)
}

fn filled(body: &str, repo: &str, broken: &Broken<'_>) -> String {
    let good = broken.good.map(|g| g.sha.as_str());
    body.replace("{repo}", repo)
        .replace("{run}", &broken.run.url)
        .replace("{failed}", &broken.run.sha)
        .replace("{good}", good.unwrap_or("none the board knows of"))
}

fn is_workflow(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    (name.ends_with(".yaml") || name.ends_with(".yml"))
        && name.len() <= 100
        && name.bytes().all(plain)
}

impl Store {
    /// The workflows the board watches.
    pub async fn watched_builds(&self) -> WorkResult<Vec<Watch>> {
        let pool = self.work_pool().await?;
        Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {WATCH} FROM work_watches ORDER BY repo, workflow"
        )))
        .fetch_all(&pool)
        .await?)
    }

    /// A person, `by`, having the board watch `workflow` on the primary
    /// branch of `repo`, and saying yes to the packages it makes: `sha` is the
    /// sha256 of [`BODY`] as they were shown it. Said again, it's the newer
    /// yes that counts. What failed before is no matter: the board builds.
    pub async fn watch_builds(
        &self,
        by: &Uuid,
        repo: &str,
        workflow: &str,
        given: &[String],
        sha: &str,
    ) -> WorkResult<()> {
        if !is_repo(repo) || !is_workflow(workflow) {
            return Err(WorkError::Invalid(format!(
                "a build is owner/name and a workflow's file, like build.yaml, not {repo:?} and \
                 {workflow:?}"
            )));
        }
        check_words(BODY)?;
        if !sha.trim().eq_ignore_ascii_case(&body_sha(BODY)) {
            return Err(WorkError::Invalid(format!(
                "what its packages say has the sha256 {} now: read it again",
                body_sha(BODY)
            )));
        }
        sqlx::query(
            "INSERT INTO work_watches (repo, workflow, body, needs, approved_by, approved_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (repo, workflow) DO UPDATE
             SET body = $3, needs = $4, approved_by = $5, approved_at = $6",
        )
        .bind(repo)
        .bind(workflow)
        .bind(BODY)
        .bind(needs::checked(given)?)
        .bind(by)
        .bind(Utc::now())
        .execute(&self.work_pool().await?)
        .await?;
        Ok(())
    }

    /// Takes the yes back: the board leaves `workflow` alone. Whether it was
    /// watched.
    pub async fn unwatch_builds(&self, repo: &str, workflow: &str) -> WorkResult<bool> {
        let gone = sqlx::query("DELETE FROM work_watches WHERE repo = $1 AND workflow = $2")
            .bind(repo)
            .bind(workflow)
            .execute(&self.work_pool().await?)
            .await?;
        Ok(gone.rows_affected() > 0)
    }

    /// Goes by what `builds` say on watch `id`: the package it makes, if any,
    /// and whether the newest commit is to be built. `builds` is asked for
    /// with the watch held, so of several instances one goes by it, and
    /// `start` has the build started before another looks.
    async fn look_at_builds(
        &self,
        id: i64,
        builds: impl AsyncFnOnce(&Watch) -> WorkResult<Option<Builds>>,
        start: impl AsyncFnOnce(&Watch, &str) -> WorkResult<()>,
    ) -> WorkResult<Option<String>> {
        let mut tx = self.work_tx().await?;
        let watch: Option<Watch> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {WATCH} FROM work_watches WHERE id = $1 FOR UPDATE SKIP LOCKED"
        )))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(watch) = watch else { return Ok(None) };
        let Some(builds) = builds(&watch).await? else {
            return Ok(None);
        };
        let last: Option<WorkPackage> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {PACKAGE} FROM work_packages WHERE key = $1"
        )))
        .bind(&watch.package)
        .fetch_optional(&mut *tx)
        .await?;
        let last = last.map(|p| p.state);
        let newest = builds.runs.first().map_or(0, |r| r.id);

        let seen = watch.seen_run;
        let made = match seen.and_then(|seen| broken(&builds, last, seen)) {
            Some(broken) => {
                let yes = By::from(&watch.approved_by);
                let body = filled(&watch.body, &watch.repo, &broken);
                let new = NewPackage {
                    title: &format!("The build of {} is green again", watch.repo),
                    body: &body,
                    repo: &watch.repo,
                    needs: &watch.needs,
                    priority: URGENT,
                    ..NewPackage::default()
                };
                let package = Self::create_in(&mut tx, &watch.approved_by, new).await?;
                let why = format!(
                    "The board made this by itself, on the yes given on {} UTC to mending {} \
                     whenever it fails (uz work watch).",
                    watch.approved_at.format("%Y-%m-%d %H:%M"),
                    watch.workflow,
                );
                let note = NewEvent::note(EventKind::Update, &why);
                log(&mut tx, package.id, yes, note, Utc::now()).await?;
                let approve = Action::Approve {
                    sha: body_sha(&body),
                    parts: Default::default(),
                };
                apply(&mut tx, &package, yes, &approve).await?;
                Some(package)
            }
            None => None,
        };
        if made.is_some() || seen.is_none() || last.is_some_and(is_open) {
            sqlx::query(
                "UPDATE work_watches SET seen_run = $2, package_id = COALESCE($3, package_id)
                 WHERE id = $1",
            )
            .bind(id)
            .bind(newest.max(seen.unwrap_or(0)))
            .bind(made.as_ref().map(|p| p.id))
            .execute(&mut *tx)
            .await?;
        }
        if to_build(&builds)
            && let Err(err) = start(&watch, &builds.base).await
        {
            tracing::warn!("Building {} of {}: {err:#}", builds.base, watch.repo);
        }
        tx.commit().await?;
        Ok(made.map(|p| p.key))
    }
}

/// Looks at every watched build once.
async fn look(app: &App) -> WorkResult<()> {
    for watch in app.store.watched_builds().await? {
        let what = format!("{} of {}", watch.workflow, watch.repo);
        let looked = app.store.look_at_builds(
            watch.id,
            async |w| work_forge::builds(app, &w.repo, &w.workflow).await,
            async |w, base| {
                work_forge::build(app, &w.repo, &w.workflow, base).await?;
                tracing::info!("Started {} on {base} of {}", w.workflow, w.repo);
                Ok(())
            },
        );
        match tokio::time::timeout(PATIENCE, looked).await {
            Ok(Ok(Some(key))) => tracing::info!(%key, "{what} fails: made a package"),
            Ok(Ok(None)) => {}
            Ok(Err(err)) => tracing::warn!("Looking at {what}: {err:#}"),
            Err(_) => tracing::warn!("Looking at {what}: the forge took too long"),
        }
    }
    Ok(())
}

/// Watches the builds for as long as the API runs. Every instance looks; each
/// build is gone by once.
pub async fn look_forever(app: Arc<App>) {
    loop {
        tokio::time::sleep(LOOK_EVERY).await;
        if let Err(err) = look(&app).await {
            tracing::error!("Looking at the builds failed: {err:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::super::tests::{approve, new_package};
    use super::*;
    use Outcome::{Green, Nothing, Open, Red};

    /// Runs as `(id, commit, outcome)`, newest first, on a branch at `tip`.
    fn builds(tip: &str, runs: &[(i64, &str, Outcome)]) -> Builds {
        Builds {
            base: "master".into(),
            tip: tip.into(),
            runs: runs
                .iter()
                .map(|&(id, sha, outcome)| Build {
                    id,
                    sha: sha.into(),
                    outcome,
                    url: format!("https://git.example.com/o/r/actions/runs/{id}"),
                })
                .collect(),
        }
    }

    #[test]
    fn the_newest_commit_is_built_when_nothing_runs() {
        for (runs, build) in [
            (&[][..], true),
            (&[(1, "old", Green)], true),
            // Merges meanwhile cancel nothing and queue nothing.
            (&[(1, "old", Open)], false),
            (&[(1, "new", Green)], false),
            // One that went wrong gets another go, and no more.
            (&[(1, "new", Red)], true),
            (&[(1, "new", Nothing)], true),
            (&[(2, "new", Red), (1, "new", Red)], false),
            (&[(2, "new", Green), (1, "new", Red)], false),
        ] {
            assert_eq!(to_build(&builds("new", runs)), build, "{runs:?}");
        }
        assert!(!to_build(&builds("", &[])), "no such branch");
    }

    #[test]
    fn a_failed_build_is_broken_once() {
        let id = |runs: &[(i64, &str, Outcome)], last, seen| {
            broken(&builds("x", runs), last, seen).map(|b| (b.run.id, b.good.map(|g| g.id)))
        };
        let red = [(3, "c", Open), (2, "b", Red), (1, "a", Green)];
        assert_eq!(id(&red, None, 0), Some((2, Some(1))));
        assert_eq!(id(&red, None, 2), None, "seen");
        for open in [
            State::Proposal,
            State::Backlog,
            State::InProgress,
            State::Parked,
        ] {
            assert_eq!(id(&red, Some(open), 0), None, "{open}");
        }
        for settled in [State::Review, State::Done] {
            assert!(id(&red, Some(settled), 0).is_some(), "{settled}");
        }
        let mended = [(3, "c", Green), (2, "b", Red)];
        assert_eq!(id(&mended, None, 0), None);
        let cancelled = [(3, "c", Nothing), (2, "b", Green)];
        assert_eq!(id(&cancelled, None, 0), None, "that's no failure");
        // Dropped is a no, until it was green again.
        let still = [(5, "e", Red), (4, "d", Red), (3, "c", Green)];
        assert_eq!(id(&still, Some(State::Dropped), 3), None);
        assert_eq!(id(&still, Some(State::Dropped), 2), Some((5, Some(3))));
    }

    #[test]
    fn a_package_names_builds_and_commits() {
        let seen = builds("b", &[(2, "b0b", Red), (1, "a0a", Green)]);
        let body = filled(BODY, "o/r", &broken(&seen, None, 0).unwrap());
        assert!(body.contains("https://git.example.com/o/r/actions/runs/2, at b0b"));
        assert!(body.contains("Last good: a0a."), "{body}");
        assert!(!body.contains(['{', '}']), "{body}");
        let first = builds("b", &[(2, "b0b", Red)]);
        let body = filled(BODY, "o/r", &broken(&first, None, 0).unwrap());
        check_words(&body).unwrap();
    }

    #[tokio::test]
    async fn a_broken_build_goes_before_everything_on_a_yes_given_before() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let cargo = ["tool:cargo".to_string()];
        let yes = async |sha: &str| {
            store
                .watch_builds(&person, "o/r", "build.yaml", &cargo, sha)
                .await
        };
        assert!(yes("0000").await.is_err(), "a yes to other words");
        yes(&body_sha(BODY)).await.unwrap();
        yes(&body_sha(BODY)).await.unwrap();
        let watches = store.watched_builds().await.unwrap();
        assert_eq!(watches.len(), 1);
        let id = watches[0].id;
        let started = Cell::new(0);
        let look = async |seen: Builds| {
            store
                .look_at_builds(
                    id,
                    async |_| Ok(Some(seen)),
                    async |_, base| {
                        assert_eq!(base, "master");
                        started.set(started.get() + 1);
                        Ok(())
                    },
                )
                .await
                .unwrap()
        };

        // What failed before it was watched is built again, no more.
        assert_eq!(look(builds("a", &[(1, "a", Red)])).await, None);
        assert_eq!(started.get(), 1);
        assert_eq!(
            look(builds("a", &[(2, "a", Open), (1, "a", Red)])).await,
            None
        );
        assert_eq!(started.get(), 1);

        // A uz was on a package before, and there's a busy board.
        let was_on = store
            .create_work_package(&person, new_package("before"))
            .await
            .unwrap();
        approve(store, &was_on.key, &person).await;
        store
            .plan_work_package(&was_on.key, &person, 9)
            .await
            .unwrap();
        let red = [(2, "a", Red), (1, "a", Red)];
        let key = look(builds("a", &red)).await.expect("it's broken");
        assert_eq!(look(builds("a", &red)).await, None, "one at a time");
        let made = store.work_package(&key).await.unwrap();
        assert_eq!((made.state, made.priority), (State::Backlog, URGENT));
        assert_eq!(made.approved_by, Some(person));
        assert_eq!(made.approved_sha, Some(body_sha(&made.body)));
        assert_eq!(made.needs, cargo);
        let said = store.work_package_events(&key).await.unwrap();
        assert!(said.iter().any(|e| e.body.contains("made this by itself")));

        let next = async |has: &[String]| {
            let first = Some(was_on.key.as_str());
            let next = store.next_work_package(&drive, "m", has, first).await;
            next.unwrap().map(|p| p.key)
        };
        assert_eq!(next(&cargo).await.as_ref(), Some(&key));
        assert_eq!(next(&[]).await.as_ref(), Some(&was_on.key));

        // What fails while it's open is its own.
        let more = [(3, "b", Red), (2, "a", Red)];
        assert_eq!(look(builds("b", &more)).await, None);
        let finish = Action::Finish {
            summary: "mended".into(),
        };
        store
            .advance_work_package(&key, &drive, &finish)
            .await
            .unwrap();
        assert_eq!(look(builds("b", &more)).await, None);
        // And what fails after it is new, before anyone accepted the first.
        let again = [(5, "c", Red), (4, "b", Green)];
        let second = look(builds("c", &again)).await.expect("it's broken again");
        assert_ne!(second, key);

        assert!(store.unwatch_builds("o/r", "build.yaml").await.unwrap());
        assert!(!store.unwatch_builds("o/r", "build.yaml").await.unwrap());
        assert_eq!(look(builds("d", &[(6, "d", Red)])).await, None);
    }

    /// Against a real forge (`make test-forge`): it builds the newest commit,
    /// once, and sees the run.
    #[tokio::test]
    async fn the_primary_branch_is_built_on_the_forge() {
        use crate::work_forge::tests::{Real, org};
        use reqwest::Method;
        use serde_json::json;
        let Some(real) = Real::find() else { return };
        let Some(t) = real.app().await else { return };
        let repo = real.repo(&org(&real).await, "built", "trunk").await;
        let on = "on: workflow_dispatch\njobs:\n  a:\n    runs-on: none\n    steps:\n      - run: 'true'\n";
        let content = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(on)
        };
        let path = format!("/repos/{repo}/contents/.forgejo/workflows/build.yaml");
        let file = json!({"content": content, "message": "build", "branch": "trunk"});
        real.ok("boss", Method::POST, &path, file).await;
        let units = json!({"has_actions": true});
        real.ok("boss", Method::PATCH, &format!("/repos/{repo}"), units)
            .await;

        let person = Uuid::new_v4();
        let store = &t.app.store;
        store
            .watch_builds(&person, &repo, "build.yaml", &[], &body_sha(BODY))
            .await
            .unwrap();
        let seen = async || {
            let seen = work_forge::builds(&t.app, &repo, "build.yaml").await;
            seen.unwrap().unwrap()
        };
        assert_eq!(seen().await.runs, []);
        look(&t.app).await.unwrap();
        look(&t.app).await.unwrap();
        let seen = seen().await;
        assert_eq!(seen.base, "trunk");
        let [run] = &seen.runs[..] else {
            panic!("{seen:?}")
        };
        assert_eq!((&run.sha, run.outcome), (&seen.tip, Open));
    }
}
