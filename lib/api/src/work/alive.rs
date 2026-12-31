// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! In progress means a uz is on it now (ADR-0005).
//!
//! The uz on a package says so every minute ([`Store::work_package_alive`]).
//! A turn that ends early gives its package back itself, with the reason
//! ([`Store::return_work_package`]). One that can't, since its uz crashed or
//! its machine is gone, goes silent, and the board takes the package back
//! ([`Store::return_silent_work_packages`]). Either way it's in the backlog
//! again, still approved, and the log says why.
//!
//! A uz that was only out of reach (a laptop asleep, a network down) keeps
//! its package: heard of again before another took it, it's on it again.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{Action, By, EventKind, PACKAGE, State, WorkError, WorkPackage, WorkResult};
use super::{apply, body_sha, lock};
use crate::App;
use crate::store::Store;

/// How long a uz that says it's there every minute may say nothing before its
/// package goes back to the backlog. The board calls it silent before that
/// (`PACKAGE`).
const RETURNED_AFTER: Duration = Duration::from_secs(15 * 60);
/// The same for a uz that never said it's there: one from before it could.
/// No turn takes that long.
const UNHEARD_FOR: Duration = Duration::from_secs(24 * 60 * 60);
/// How often the board looks for packages to take back.
const LOOK_EVERY: Duration = Duration::from_secs(60);

/// Why the board takes `package` back at `now`; `None` while its uz may
/// still be on it.
fn lost(package: &WorkPackage, now: DateTime<Utc>) -> Option<String> {
    if package.state != State::InProgress {
        return None;
    }
    let (last, most, how) = match package.alive_at {
        Some(at) => (at, RETURNED_AFTER, "was last heard of"),
        None => (
            package.updated_at,
            UNHEARD_FOR,
            "took it, and never said it's on it, the last sign of it",
        ),
    };
    if now - last < chrono::Duration::from_std(most).ok()? {
        return None;
    }
    let on = package.worker.as_deref().unwrap_or("a uz with no name");
    Some(format!(
        "{on} went silent: it {how} at {} UTC. It crashed, or its machine is off or out of \
         reach. What it hadn't pushed is in its checkout there.",
        last.format("%Y-%m-%d %H:%M")
    ))
}

impl Store {
    /// The uz `by` saying it's still on `key`. When the board took the
    /// package back because it was silent, and nobody did anything with it
    /// since, it's on it again: then it's `true`.
    pub async fn work_package_alive(&self, key: &str, by: By<'_>) -> WorkResult<bool> {
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        let refused = || WorkError::Refused {
            key: package.key.clone(),
            from: package.state,
            action: "worked on",
        };
        let again = match package.state {
            State::InProgress => {
                super::with_worker(&package, by, "worked on")?;
                false
            }
            State::Backlog if by.worker.is_some() && package.worker.as_deref() == by.worker => {
                // Taken back by the board: an update with no uz's name on it.
                let last: Option<(EventKind, Option<String>)> = sqlx::query_as(
                    "SELECT kind, worker FROM work_package_events
                     WHERE package_id = $1 AND to_state IS NOT NULL ORDER BY id DESC LIMIT 1",
                )
                .bind(package.id)
                .fetch_optional(&mut *tx)
                .await?;
                let approved =
                    package.approved_sha.as_deref() == Some(body_sha(&package.body).as_str());
                if last != Some((EventKind::Update, None)) || !approved {
                    return Err(refused());
                }
                let why = "its uz is heard of again, and was on it all along".into();
                apply(&mut tx, &package, by, &Action::Start { why }).await?;
                true
            }
            _ => return Err(refused()),
        };
        let now = Utc::now();
        sqlx::query("UPDATE work_packages SET alive_at = $2 WHERE id = $1")
            .bind(package.id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        // On a package it doesn't ask for work, and is there all the same.
        sqlx::query("UPDATE work_workers SET seen_at = $2 WHERE name = $1")
            .bind(by.worker)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(again)
    }

    /// The uz `by` giving back `key`, which it's on, before its turn came to
    /// an end: `why` goes in the log.
    pub async fn return_work_package(
        &self,
        key: &str,
        by: By<'_>,
        why: &str,
    ) -> WorkResult<WorkPackage> {
        let action = Action::Return { why: why.into() };
        self.advance_work_package(key, by, &action).await
    }

    /// Takes back every package in progress whose uz has gone silent at
    /// `now`: their keys, each with the identity that had it.
    pub async fn return_silent_work_packages(
        &self,
        now: DateTime<Utc>,
    ) -> WorkResult<Vec<(String, Uuid)>> {
        let mut returned = Vec::new();
        for package in self.work_packages(Some(State::InProgress)).await? {
            if lost(&package, now).is_none() {
                continue;
            }
            let mut tx = self.work_tx().await?;
            // As it is now: another instance may have been first, or its uz
            // said something meanwhile.
            let package: Option<WorkPackage> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {PACKAGE} FROM work_packages WHERE id = $1 FOR UPDATE SKIP LOCKED"
            )))
            .bind(package.id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(package) = package else { continue };
            let Some(why) = lost(&package, now) else {
                continue;
            };
            // Drive's identity, which took it, and no uz's name: none said it.
            let drive: Uuid = sqlx::query_scalar(
                "SELECT actor FROM work_package_events
                 WHERE package_id = $1 AND to_state = 'in_progress' ORDER BY id DESC LIMIT 1",
            )
            .bind(package.id)
            .fetch_one(&mut *tx)
            .await?;
            apply(&mut tx, &package, &drive, &Action::Lose { why }).await?;
            tx.commit().await?;
            returned.push((package.key, drive));
        }
        Ok(returned)
    }
}

/// Takes back the packages of uz gone silent, for as long as the API runs.
/// Every instance looks; a package is taken back once.
pub async fn watch_forever(app: Arc<App>) {
    loop {
        // While the API or its database was down no uz could say anything:
        // each gets the time to, first.
        tokio::time::sleep(RETURNED_AFTER).await;
        loop {
            match app.store.return_silent_work_packages(Utc::now()).await {
                Ok(returned) => {
                    for (key, drive) in returned {
                        tracing::info!(%key, "Its uz went silent: back in the backlog");
                        crate::work_reflect::queue(&app, &drive, &key).await;
                    }
                }
                Err(err) => {
                    tracing::error!("Looking for silent uz failed: {err:#}");
                    break;
                }
            }
            tokio::time::sleep(LOOK_EVERY).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{approve, new_package};
    use super::*;

    fn by<'a>(id: &'a Uuid, worker: &'a str) -> By<'a> {
        By {
            id,
            worker: Some(worker),
            via: None,
        }
    }

    /// Sets when `key`'s uz was last heard of: `ago`, or never.
    async fn heard(store: &Store, key: &str, ago: Option<&str>) {
        sqlx::query(
            "UPDATE work_packages SET alive_at = now() - $2::text::interval WHERE key = $1",
        )
        .bind(key)
        .bind(ago)
        .execute(&store.work_pool().await.unwrap())
        .await
        .unwrap();
    }

    async fn last(store: &Store, key: &str) -> super::super::Event {
        store.work_package_events(key).await.unwrap().pop().unwrap()
    }

    #[tokio::test]
    async fn a_uz_gives_back_its_own_package_and_takes_it_up_first() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let mut keys = Vec::new();
        for body in ["one", "two"] {
            let made = store
                .create_work_package(&person, new_package(body))
                .await
                .unwrap();
            approve(store, &made.key, &person).await;
            keys.push(made.key);
        }
        let (one, two) = (&keys[0], &keys[1]);
        store.plan_work_package(two, &person, 5).await.unwrap();
        let (dev, other) = (by(&drive, "dev"), by(&drive, "other"));
        let next = async |uz, first| {
            let next = store.next_work_package(uz, "m", &[], first).await.unwrap();
            next.map(|p| p.key)
        };
        assert_eq!(next(dev, Some(one)).await.as_ref(), Some(one));

        // Only the uz on it gives it back, and it says why.
        assert!(matches!(
            store.return_work_package(one, other, "mine now").await,
            Err(WorkError::Elsewhere { .. })
        ));
        assert!(matches!(
            store.return_work_package(one, dev, " ").await,
            Err(WorkError::Invalid(_))
        ));
        let back = store
            .return_work_package(one, dev, "the turn failed: no model")
            .await
            .unwrap();
        assert_eq!(back.state, State::Backlog);
        assert!(back.approved_by.is_some() && back.approved_sha.is_some());
        let said = last(store, one).await;
        assert_eq!(
            (said.kind, said.from_state, said.to_state),
            (
                EventKind::Update,
                Some(State::InProgress),
                Some(State::Backlog)
            )
        );
        assert_eq!(said.body, "the turn failed: no model");
        assert_eq!(said.worker.as_deref(), Some("dev"));

        // What it said late doesn't put it back on what it gave back.
        assert!(matches!(
            store.work_package_alive(one, dev).await,
            Err(WorkError::Refused { .. })
        ));
        // It goes before one with a higher priority, for the uz that had it.
        assert_eq!(next(dev, Some(one)).await.as_ref(), Some(one));
        // One that another has by now, or that isn't there, is no matter.
        assert_eq!(next(other, Some(one)).await.as_ref(), Some(two));
        assert_eq!(next(other, Some("WP-999")).await, None);
    }

    #[tokio::test]
    async fn the_board_takes_back_only_what_a_silent_uz_had() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let made = store
            .create_work_package(&person, new_package("one"))
            .await
            .unwrap();
        let key = made.key.as_str();
        approve(store, key, &person).await;
        let (dev, other) = (by(&drive, "dev"), by(&drive, "other"));
        let take = async |uz| {
            let next = store.next_work_package(uz, "m", &[], None).await.unwrap();
            assert_eq!(next.expect("it's in the backlog").key, key);
        };
        let look = async || {
            store
                .return_silent_work_packages(Utc::now())
                .await
                .unwrap()
                .len()
        };
        let state = async || store.work_package(key).await.unwrap();

        take(dev).await;
        // Another uz can't speak for it.
        assert!(matches!(
            store.work_package_alive(key, other).await,
            Err(WorkError::Elsewhere { .. })
        ));
        assert!(!store.work_package_alive(key, dev).await.unwrap());
        assert!(state().await.alive_at.is_some());
        assert_eq!(look().await, 0);
        heard(store, key, Some("6 minutes")).await;
        assert!(state().await.silent, "the board says so first");
        assert_eq!(look().await, 0);
        // It was a pause.
        store.work_package_alive(key, dev).await.unwrap();
        assert!(!state().await.silent);

        heard(store, key, Some("20 minutes")).await;
        assert_eq!(look().await, 1);
        assert_eq!(look().await, 0, "once");
        let back = state().await;
        assert_eq!((back.state, back.silent), (State::Backlog, false));
        assert!(back.approved_by.is_some());
        let said = last(store, key).await;
        assert!(said.body.starts_with("dev went silent: it was last heard"));
        assert_eq!((said.actor, said.worker), (drive, None));

        // Heard of again before anyone took it, it's still on it.
        assert!(matches!(
            store.work_package_alive(key, other).await,
            Err(WorkError::Refused { .. })
        ));
        assert!(store.work_package_alive(key, dev).await.unwrap());
        let on = state().await;
        assert_eq!(on.state, State::InProgress);
        assert_eq!(on.worker.as_deref(), Some("dev"));

        // Taken by another meanwhile, it's that one's.
        heard(store, key, Some("20 minutes")).await;
        assert_eq!(look().await, 1);
        take(other).await;
        assert_eq!(state().await.alive_at, None, "the last uz's doesn't count");
        assert!(matches!(
            store.work_package_alive(key, dev).await,
            Err(WorkError::Elsewhere { .. })
        ));

        // One from before it could say so has a day.
        assert_eq!(look().await, 0);
        let tomorrow = Utc::now() + chrono::Duration::hours(25);
        let returned = store.return_silent_work_packages(tomorrow).await.unwrap();
        assert_eq!(returned, [(key.to_string(), drive)]);
        assert!(last(store, key).await.body.contains("never said"));
    }
}
