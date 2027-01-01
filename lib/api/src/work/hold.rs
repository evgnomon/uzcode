// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! A package that waits for a set time (ADR-0005).
//!
//! Some work can only go on later: a server may be deleted a day after it
//! was switched off. Such a package is held until then, saying what it
//! waits for, and [`Store::next_work_package`] leaves it alone. After that
//! it's like any other in the backlog, with its approval and its answers as
//! they were, so it carries on with nobody doing anything.
//!
//! A hold only ever keeps a package back. One that is a proposal or parked
//! when its time comes still waits for its approval or its answer.

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use super::{
    Action, By, EventKind, NewEvent, State, Tx, WorkError, WorkPackage, WorkResult, apply, lock,
    log,
};
use crate::store::Store;

/// The most days ahead a package is held: more is a slip of the year.
const MOST_DAYS: i64 = 366;
/// The most characters of what it waits for.
const MOST_CHARS: usize = 200;

/// A time to wait for, and what comes with it.
#[derive(Debug, Clone, Copy)]
pub struct Hold<'a> {
    pub until: DateTime<Utc>,
    /// What it waits for, in a line: "the old bastion off for a day".
    pub what: &'a str,
}

/// A time as the log has it.
pub(super) fn said(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d %H:%M UTC").to_string()
}

/// Whether `package` still waits for its time at `now`.
pub(super) fn waits(package: &WorkPackage, now: DateTime<Utc>) -> bool {
    package.held_until.is_some_and(|until| until > now)
}

/// `hold` as it's kept, or why it can't be: what it waits for in one line,
/// and a time to come.
fn checked(hold: Hold<'_>, now: DateTime<Utc>) -> WorkResult<(DateTime<Utc>, String)> {
    let what = hold.what.split_whitespace().collect::<Vec<_>>().join(" ");
    if what.is_empty() {
        return Err(WorkError::Invalid("say what the package waits for".into()));
    }
    if what.chars().count() > MOST_CHARS {
        return Err(WorkError::Invalid(format!(
            "what a package waits for is a line of {MOST_CHARS} characters at most"
        )));
    }
    if hold.until <= now {
        return Err(WorkError::Invalid(format!(
            "{} has passed: it's {} now",
            said(hold.until),
            said(now)
        )));
    }
    if hold.until > now + Duration::days(MOST_DAYS) {
        return Err(WorkError::Invalid(format!(
            "a package waits {MOST_DAYS} days at most, and {} is later",
            said(hold.until)
        )));
    }
    Ok((hold.until, what))
}

async fn set(
    tx: &mut Tx,
    package: &WorkPackage,
    hold: Option<&(DateTime<Utc>, String)>,
) -> WorkResult<()> {
    sqlx::query(
        "UPDATE work_packages SET held_until = $2, held_for = $3, updated_at = $4 WHERE id = $1",
    )
    .bind(package.id)
    .bind(hold.map(|(until, _)| *until))
    .bind(hold.map(|(_, what)| what))
    .bind(Utc::now())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

impl Store {
    /// Drive, `by`, finding that `key` can only go on after a time: the
    /// package it's on goes back to the backlog until then, and one in the
    /// backlog stays there. It can only make a package wait longer: letting
    /// one go sooner is a person's to do. `note` says where the work so far
    /// is.
    pub async fn hold_work_package(
        &self,
        key: &str,
        by: By<'_>,
        hold: Hold<'_>,
        note: &str,
    ) -> WorkResult<WorkPackage> {
        let now = Utc::now();
        let hold = checked(hold, now)?;
        let mut body = format!("it waits until {}, for: {}", said(hold.0), hold.1);
        if !note.trim().is_empty() {
            body.push_str(&format!("\n\n{}", note.trim()));
        }
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        match package.state {
            State::InProgress => {
                apply(&mut tx, &package, by, &Action::HandBack { note: body }).await?;
            }
            State::Backlog => {
                if let Some(until) = package.held_until.filter(|until| *until > hold.0) {
                    return Err(WorkError::Invalid(format!(
                        "{} waits until {} already",
                        package.key,
                        said(until)
                    )));
                }
                let event = NewEvent::note(EventKind::Edit, &body);
                log(&mut tx, package.id, by, event, now).await?;
            }
            from => {
                return Err(WorkError::Refused {
                    key: package.key,
                    from,
                    action: "made to wait for a time",
                });
            }
        }
        set(&mut tx, &package, Some(&hold)).await?;
        self.commit_and_read(tx, &package.key).await
    }

    /// A person, `actor`, setting the time `key` waits for, or `None` to let
    /// it go now, while no uz is on it or handed it in. The approval stands:
    /// this changes when it goes, not what is done.
    pub async fn set_work_package_hold(
        &self,
        key: &str,
        actor: &Uuid,
        hold: Option<Hold<'_>>,
    ) -> WorkResult<WorkPackage> {
        let now = Utc::now();
        let hold = hold.map(|hold| checked(hold, now)).transpose()?;
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        if !package.state.is_editable() {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action: "given a time to wait for",
            });
        }
        let had = package.held_until.zip(package.held_for.clone());
        if hold != had {
            set(&mut tx, &package, hold.as_ref()).await?;
            let mut body = match &hold {
                Some((until, what)) => format!("it waits until {}, for: {what}", said(*until)),
                None => "it waits for no time any more".into(),
            };
            if let Some((until, _)) = had {
                body.push_str(&format!(" (was until {})", said(until)));
            }
            let event = NewEvent::note(EventKind::Edit, &body);
            log(&mut tx, package.id, actor, event, now).await?;
        }
        self.commit_and_read(tx, &package.key).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{approve, new_package};
    use super::*;

    const WHAT: &str = "the old bastion off for a day";

    fn hold(minutes: i64) -> Hold<'static> {
        Hold {
            until: Utc::now() + Duration::minutes(minutes),
            what: WHAT,
        }
    }

    /// `key`'s time comes, without the waiting.
    async fn time_comes(store: &Store, key: &str) {
        let pool = store.work_pool().await.unwrap();
        sqlx::query(
            "UPDATE work_packages SET held_until = now() - interval '1 second' WHERE key = $1",
        )
        .bind(key)
        .execute(&pool)
        .await
        .unwrap();
    }

    async fn made(store: &Store, by: &Uuid) -> String {
        let made = store.create_work_package(by, new_package("the bastion"));
        made.await.unwrap().key
    }

    async fn next(store: &Store, by: By<'_>) -> Option<WorkPackage> {
        store
            .next_work_package(by, "desk", &[], None)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_held_package_goes_by_itself_once_its_time_comes() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let desk = By {
            id: &drive,
            worker: Some("desk"),
            via: None,
        };
        let pod = By {
            id: &drive,
            worker: Some("pod"),
            via: None,
        };
        let key = made(store, &person).await;
        let approved = approve(store, &key, &person).await;
        next(store, desk).await.unwrap();

        // Only the uz on it, for a time to come, saying what for.
        let err = store.hold_work_package(&key, pod, hold(5), "").await;
        assert!(matches!(err, Err(WorkError::Elsewhere { .. })), "{err:?}");
        let nothing = Hold {
            what: " ",
            ..hold(5)
        };
        for bad in [hold(-1), hold(60 * 24 * 400), nothing] {
            let err = store.hold_work_package(&key, desk, bad, "").await;
            assert!(matches!(err, Err(WorkError::Invalid(_))), "{err:?}");
        }
        let held = store
            .hold_work_package(&key, desk, hold(5), "its work is on origin/wp-1")
            .await
            .unwrap();
        assert_eq!(held.state, State::Backlog);
        assert_eq!(held.held_for.as_deref(), Some(WHAT));
        assert_eq!(held.approved_sha, approved.approved_sha);
        assert_eq!(held.approved_by, Some(person));
        let event = store
            .work_package_events(&key)
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            (event.kind, event.from_state, event.to_state),
            (
                EventKind::Transition,
                Some(State::InProgress),
                Some(State::Backlog)
            )
        );
        assert!(event.body.contains(WHAT) && event.body.contains("origin/wp-1"));

        // Not before its time, whichever way it's asked for.
        assert_eq!(next(store, desk).await, None);
        assert_eq!(next(store, pod).await, None);
        let start = Action::Start { why: String::new() };
        let err = store.advance_work_package(&key, desk, &start).await;
        assert!(matches!(err, Err(WorkError::Held { .. })), "{err:?}");
        // Drive makes it wait longer, never shorter.
        let err = store.hold_work_package(&key, desk, hold(1), "").await;
        assert!(matches!(err, Err(WorkError::Invalid(_))), "{err:?}");
        store
            .hold_work_package(&key, desk, hold(10), "")
            .await
            .unwrap();
        assert_eq!(next(store, desk).await, None);

        time_comes(store, &key).await;
        let taken = next(store, pod).await.unwrap();
        assert_eq!((&taken.key, taken.state), (&key, State::InProgress));
        assert_eq!((taken.held_until, taken.held_for), (None, None));
        assert_eq!(taken.approved_sha, approved.approved_sha);
    }

    #[tokio::test]
    async fn a_hold_replaces_no_approval_and_no_answer() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let uz = By::from(&drive);

        // A proposal: drive can't hold it, and its time is no approval.
        let proposal = made(store, &person).await;
        let err = store.hold_work_package(&proposal, uz, hold(5), "").await;
        assert!(matches!(err, Err(WorkError::Refused { .. })), "{err:?}");
        store
            .set_work_package_hold(&proposal, &person, Some(hold(5)))
            .await
            .unwrap();
        time_comes(store, &proposal).await;
        assert_eq!(next(store, uz).await, None);

        // Parked while it waits: its time is no answer.
        let asked = made(store, &person).await;
        approve(store, &asked, &person).await;
        store
            .hold_work_package(&asked, uz, hold(5), "")
            .await
            .unwrap();
        let park = Action::Park {
            question: "may it go?".into(),
            options: Vec::new(),
        };
        store.advance_work_package(&asked, uz, &park).await.unwrap();
        let err = store.hold_work_package(&asked, uz, hold(9), "").await;
        assert!(matches!(err, Err(WorkError::Refused { .. })), "{err:?}");
        time_comes(store, &asked).await;
        assert_eq!(next(store, uz).await, None);
        assert_eq!(
            store.work_package(&asked).await.unwrap().state,
            State::Parked
        );

        // And an answer doesn't end the wait.
        store
            .set_work_package_hold(&asked, &person, Some(hold(5)))
            .await
            .unwrap();
        let answer = Action::Answer {
            answer: "yes".into(),
        };
        let answered = store
            .advance_work_package(&asked, &person, &answer)
            .await
            .unwrap();
        // Asked ahead, it's to be approved again, and still waits then.
        assert_eq!(answered.state, State::Proposal);
        assert_eq!(answered.held_for.as_deref(), Some(WHAT));
        approve(store, &asked, &person).await;
        assert_eq!(next(store, uz).await, None);

        // A person lets it go.
        let free = store
            .set_work_package_hold(&asked, &person, None)
            .await
            .unwrap();
        assert_eq!((free.held_until, free.held_for), (None, None));
        assert_eq!(next(store, uz).await.unwrap().key, asked);
        // Under way, there's nothing to wait for.
        let err = store
            .set_work_package_hold(&asked, &person, Some(hold(5)))
            .await;
        assert!(matches!(err, Err(WorkError::Refused { .. })), "{err:?}");
    }
}
