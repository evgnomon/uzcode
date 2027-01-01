// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What a package needs and what a uz has (ADR-0005).
//!
//! A capability is `kind:name`, one of [`KINDS`]: `kube:core`,
//! `secret:cloudflare`, `tool:podman`, `arch:arm64`, `os:windows`,
//! `hw:yubikey`. A package names the ones it takes, a uz the ones it tested
//! it has, and [`Store::next_work_package`] matches them. A uz that finds
//! it lacks one hands the package back with the need added
//! ([`Store::need_for_work_package`]).
//!
//! They send work to the right place and give no access: what a uz can
//! really do is up to the credentials it was given.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::{
    Action, By, EventKind, NewEvent, State, Tx, WorkError, WorkPackage, WorkResult, apply, lock,
    log,
};
use crate::store::Store;

/// The kinds of capability there are.
pub const KINDS: [&str; 6] = ["kube", "secret", "tool", "arch", "os", "hw"];

/// The most needs a package has.
const MOST: usize = 20;
/// The most capabilities a uz is taken to have.
const MOST_HAS: usize = 200;

/// `value` as a capability is kept: lower case, `arch:` by its Debian name.
/// `None` when it isn't one.
pub fn capability(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_lowercase();
    let (kind, name) = value.split_once(':')?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._+-".contains(&b);
    if !KINDS.contains(&kind) || !(1..=64).contains(&name.len()) || !name.bytes().all(plain) {
        return None;
    }
    Some(match (kind, name) {
        ("arch", "x86_64") => "arch:amd64".into(),
        ("arch", "aarch64") => "arch:arm64".into(),
        _ => value,
    })
}

/// `needs` as a package keeps them: each once, in order.
pub fn checked(needs: &[String]) -> WorkResult<Vec<String>> {
    let mut out = BTreeSet::new();
    for need in needs {
        out.insert(capability(need).ok_or_else(|| {
            WorkError::Invalid(format!(
                "a need is kind:name, with {} as its kind, like kube:core, not {need:?}",
                KINDS.join(", ")
            ))
        })?);
    }
    if out.len() > MOST {
        return Err(WorkError::Invalid(format!(
            "a package has {MOST} needs at most"
        )));
    }
    Ok(out.into_iter().collect())
}

/// What a uz says it has, as far as it's understood here: a newer one may
/// know kinds this API doesn't.
pub fn understood(has: &[String]) -> Vec<String> {
    let has: BTreeSet<String> = has.iter().filter_map(|h| capability(h)).collect();
    has.into_iter().take(MOST_HAS).collect()
}

/// A uz that asked for work in the last week.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow, Serialize)]
pub struct Worker {
    pub name: String,
    /// The machine or workspace it runs on.
    pub machine: String,
    pub has: Vec<String>,
    pub seen_at: DateTime<Utc>,
    /// It asked for work, or said it's on its package, in the last ten
    /// minutes.
    pub running: bool,
}

/// What a package with `needs` waits for: nothing when a running uz has it
/// all, else what none of them has, or all of it when each has a part.
pub fn waits_for(needs: &[String], workers: &[Worker]) -> Vec<String> {
    let running = || workers.iter().filter(|w| w.running);
    if needs.is_empty() || running().any(|w| needs.iter().all(|n| w.has.contains(n))) {
        return Vec::new();
    }
    let nobodys: Vec<String> = needs
        .iter()
        .filter(|n| !running().any(|w| w.has.contains(n)))
        .cloned()
        .collect();
    match nobodys.is_empty() {
        true => needs.to_vec(),
        false => nobodys,
    }
}

/// What each package in the backlog waits for, by key; those that wait for
/// no capability aren't in it.
pub fn waiting(packages: &[WorkPackage], workers: &[Worker]) -> BTreeMap<String, Vec<String>> {
    packages
        .iter()
        .filter(|p| p.state == State::Backlog)
        .map(|p| (p.key.clone(), waits_for(&p.needs, workers)))
        .filter(|(_, waits)| !waits.is_empty())
        .collect()
}

async fn set(tx: &mut Tx, package: &WorkPackage, needs: &[String]) -> WorkResult<()> {
    sqlx::query("UPDATE work_packages SET needs = $2, updated_at = $3 WHERE id = $1")
        .bind(package.id)
        .bind(needs)
        .bind(Utc::now())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// `package`'s needs become `needs`, by `actor`, with a line in its log
/// when that changes them.
pub(super) async fn change(
    tx: &mut Tx,
    package: &WorkPackage,
    actor: impl Into<By<'_>>,
    needs: &[String],
    why: &str,
) -> WorkResult<()> {
    if needs == package.needs {
        return Ok(());
    }
    set(tx, package, needs).await?;
    let listed = |needs: &[String]| match needs.is_empty() {
        true => "nothing".to_string(),
        false => needs.join(", "),
    };
    let mut note = format!("needs: {} (was {})", listed(needs), listed(&package.needs));
    if !why.trim().is_empty() {
        note.push_str(&format!("\n\n{}", why.trim()));
    }
    let event = NewEvent::note(EventKind::Edit, &note);
    log(tx, package.id, actor, event, Utc::now()).await
}

impl Store {
    /// Keeps that the uz `name` asked for work, on `machine`, with what it
    /// `has`.
    pub(super) async fn saw_worker(
        &self,
        name: &str,
        machine: &str,
        has: &[String],
    ) -> WorkResult<()> {
        let pool = self.work_pool().await?;
        sqlx::query(
            "INSERT INTO work_workers (name, machine, has, seen_at) VALUES ($1, $2, $3, $4)
             ON CONFLICT (name) DO UPDATE SET machine = excluded.machine, has = excluded.has,
                 seen_at = excluded.seen_at",
        )
        .bind(name)
        .bind(machine)
        .bind(has)
        .bind(Utc::now())
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// The uz seen in the last week, by name. One in the middle of a
    /// package doesn't ask for work, but says every minute that it's there
    /// ([`super::alive`]).
    pub async fn work_workers(&self) -> WorkResult<Vec<Worker>> {
        let pool = self.work_pool().await?;
        Ok(sqlx::query_as(
            "SELECT name, machine, has, seen_at,
                    seen_at > $1 - interval '10 minutes' AS running
             FROM work_workers WHERE seen_at > $1 - interval '7 days' ORDER BY name",
        )
        .bind(Utc::now())
        .fetch_all(&pool)
        .await?)
    }

    /// Drive, `by`, finding that `key` needs what it doesn't have. The
    /// package it's on goes back to the backlog with the needs added, for
    /// a uz that has them; one in the backlog only gets them. `has` is what
    /// the uz has now, else what it had when it asked for work: it can't
    /// name what it said it has, or a package could go round between uz
    /// that all have it.
    pub async fn need_for_work_package(
        &self,
        key: &str,
        by: By<'_>,
        needs: &[String],
        why: &str,
        has: Option<&[String]>,
    ) -> WorkResult<WorkPackage> {
        let needs = checked(needs)?;
        if needs.is_empty() {
            return Err(WorkError::Invalid("say what the package needs".into()));
        }
        if let Some(name) = by.worker {
            let pool = self.work_pool().await?;
            // What it tested just now, which a long turn may have changed.
            if let Some(has) = has {
                sqlx::query("UPDATE work_workers SET has = $2 WHERE name = $1")
                    .bind(name)
                    .bind(understood(has))
                    .execute(&pool)
                    .await?;
            }
            let has: Option<Vec<String>> =
                sqlx::query_scalar("SELECT has FROM work_workers WHERE name = $1")
                    .bind(name)
                    .fetch_optional(&pool)
                    .await?;
            let has = has.unwrap_or_default();
            if let Some(need) = needs.iter().find(|n| has.contains(n)) {
                return Err(WorkError::Invalid(format!(
                    "{name} has {need}, so another uz would do no better"
                )));
            }
        }
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        let all: BTreeSet<String> = package.needs.iter().chain(&needs).cloned().collect();
        let all = checked(&all.into_iter().collect::<Vec<_>>())?;
        if package.state == State::Backlog {
            change(&mut tx, &package, by, &all, why).await?;
        } else {
            let mut note = format!("it takes {}, which this uz doesn't have", needs.join(", "));
            if !why.trim().is_empty() {
                note.push_str(&format!("\n\n{}", why.trim()));
            }
            apply(&mut tx, &package, by, &Action::HandBack { note }).await?;
            set(&mut tx, &package, &all).await?;
        }
        self.commit_and_read(tx, &package.key).await
    }

    /// A person, `actor`, setting what `key` needs, while it isn't closed.
    /// The approval stands: needs narrow who takes a package, not what is
    /// done.
    pub async fn set_work_package_needs(
        &self,
        key: &str,
        actor: &Uuid,
        needs: &[String],
    ) -> WorkResult<WorkPackage> {
        let needs = checked(needs)?;
        let mut tx = self.work_tx().await?;
        let package = lock(&mut tx, key).await?;
        if package.state.is_closed() {
            return Err(WorkError::Refused {
                key: package.key,
                from: package.state,
                action: "given other needs",
            });
        }
        change(&mut tx, &package, actor, &needs, "").await?;
        self.commit_and_read(tx, &package.key).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{approve, new_package};
    use super::super::{Edit, NewPackage};
    use super::*;

    fn list(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn by<'a>(id: &'a Uuid, worker: &'a str) -> By<'a> {
        By {
            id,
            worker: Some(worker),
            via: None,
        }
    }

    #[test]
    fn a_capability_is_a_kind_and_a_name() {
        for (given, kept) in [
            ("kube:core", "kube:core"),
            (" Tool:Podman ", "tool:podman"),
            ("tool:g++", "tool:g++"),
            ("arch:x86_64", "arch:amd64"),
            ("arch:aarch64", "arch:arm64"),
        ] {
            assert_eq!(capability(given).as_deref(), Some(kept), "{given}");
        }
        for bad in [
            "",
            "core",
            "kube:",
            ":core",
            "host:silvermoon",
            "tool:a b",
            "tool:a:b",
        ] {
            assert_eq!(capability(bad), None, "{bad}");
        }
        assert_eq!(
            checked(&list(&["tool:podman", "kube:core", "TOOL:podman"])).unwrap(),
            ["kube:core", "tool:podman"]
        );
        assert!(checked(&list(&["host:silvermoon"])).is_err());
        assert_eq!(understood(&list(&["new:kind", "os:linux"])), ["os:linux"]);
    }

    #[test]
    fn a_package_waits_for_what_no_running_uz_has() {
        let worker = |name: &str, has: &[&str], running| Worker {
            name: name.into(),
            machine: name.into(),
            has: list(has),
            seen_at: Utc::now(),
            running,
        };
        let workers = [
            worker("pod", &["tool:cargo", "os:linux"], true),
            worker("desk", &["kube:core", "os:linux"], true),
            worker("old", &["secret:cloudflare"], false),
        ];
        let waits = |needs: &[&str]| waits_for(&list(needs), &workers);
        assert!(waits(&[]).is_empty());
        assert!(waits(&["kube:core", "os:linux"]).is_empty());
        assert_eq!(
            waits(&["kube:core", "secret:cloudflare"]),
            ["secret:cloudflare"]
        );
        // Each is there, but not on one uz.
        assert_eq!(
            waits(&["kube:core", "tool:cargo"]),
            ["kube:core", "tool:cargo"]
        );
        assert_eq!(waits_for(&list(&["os:linux"]), &[]), ["os:linux"]);
    }

    #[tokio::test]
    async fn next_gives_a_uz_only_what_it_can_do() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let mut keys = Vec::new();
        for (title, needs, priority) in [
            ("anyone's", list(&[]), 0),
            ("a deploy", list(&["kube:core", "tool:podman"]), 0),
            ("urgent, on Arm", list(&["arch:aarch64"]), 9),
        ] {
            let new = NewPackage {
                needs: &needs,
                priority,
                ..new_package(title)
            };
            let made = store.create_work_package(&person, new).await.unwrap();
            approve(store, &made.key, &person).await;
            keys.push(made.key);
        }
        let desk = list(&["kube:core", "tool:podman", "tool:cargo", "arch:amd64"]);
        // With as high a priority, what fewer can do goes first.
        let next = store
            .next_work_package(by(&drive, "desk"), "desk", &desk, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next.key, keys[1]);
        // One that says nothing gets what needs nothing, and no more.
        let next = store
            .next_work_package(&drive, "", &[], None)
            .await
            .unwrap();
        assert_eq!(next.unwrap().key, keys[0]);
        assert_eq!(
            store
                .next_work_package(&drive, "", &[], None)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .next_work_package(by(&drive, "desk"), "desk", &desk, None)
                .await
                .unwrap(),
            None
        );
        let workers = store.work_workers().await.unwrap();
        assert_eq!(workers.len(), 1, "{workers:?}");
        assert!(workers[0].running && workers[0].has.contains(&"kube:core".to_string()));
        // On a package and not a word for an hour: it isn't there any more.
        let pool = store.work_pool().await.unwrap();
        let seen = async |ago: &str| {
            sqlx::query("UPDATE work_workers SET seen_at = now() - $1::text::interval")
                .bind(ago)
                .execute(&pool)
                .await
                .unwrap();
            store.work_workers().await.unwrap()
        };
        assert!(!seen("1 hour").await[0].running);
        let workers = seen("0").await;
        let board = store.work_packages(None).await.unwrap();
        let waits = waiting(&board, &workers);
        assert_eq!(
            waits,
            BTreeMap::from([(keys[2].clone(), list(&["arch:arm64"]))])
        );
        let arm = list(&["arch:arm64"]);
        let next = store
            .next_work_package(by(&drive, "arm"), "arm", &arm, None)
            .await
            .unwrap();
        assert_eq!(next.unwrap().key, keys[2]);
    }

    /// WP-48 as it should have gone: a uz without kubectl hands the deploy
    /// back, and it goes to one that has it.
    #[tokio::test]
    async fn a_uz_hands_back_what_it_cant_do() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let made = store
            .create_work_package(&person, new_package("deploy the site"))
            .await
            .unwrap();
        approve(store, &made.key, &person).await;
        let key = made.key.as_str();
        let (pod, desk) = (by(&drive, "pod"), by(&drive, "desk"));
        let pod_has = list(&["tool:git"]);
        let desk_has = list(&["tool:git", "kube:core"]);
        store
            .next_work_package(pod, "pod", &pod_has, None)
            .await
            .unwrap()
            .unwrap();

        let kube = list(&["kube:core"]);
        // Only the uz on it, and only for what it lacks.
        let err = store
            .need_for_work_package(key, desk, &kube, "", None)
            .await
            .unwrap_err();
        assert!(matches!(err, WorkError::Elsewhere { .. }), "{err}");
        for bad in [list(&["tool:git"]), list(&[]), list(&["host:desk"])] {
            let err = store
                .need_for_work_package(key, pod, &bad, "", None)
                .await
                .unwrap_err();
            assert!(matches!(err, WorkError::Invalid(_)), "{bad:?}: {err}");
        }
        let back = store
            .need_for_work_package(key, pod, &kube, "its work is on origin/wp-1", None)
            .await
            .unwrap();
        assert_eq!((back.state, &back.needs), (State::Backlog, &kube));
        assert!(back.approved_sha.is_some(), "the approval stands");
        let event = store.work_package_events(key).await.unwrap().pop().unwrap();
        assert_eq!(event.kind, EventKind::Transition);
        assert_eq!(
            (event.from_state, event.to_state),
            (Some(State::InProgress), Some(State::Backlog))
        );
        assert!(event.body.contains("kube:core") && event.body.contains("origin/wp-1"));

        assert_eq!(
            store
                .next_work_package(pod, "pod", &pod_has, None)
                .await
                .unwrap(),
            None
        );
        // In the backlog a need is only added.
        let tool = list(&["tool:podman"]);
        let more = store
            .need_for_work_package(key, pod, &tool, "", None)
            .await
            .unwrap();
        assert_eq!(more.state, State::Backlog);
        assert_eq!(more.needs, ["kube:core", "tool:podman"]);
        // A person takes it away again.
        store
            .set_work_package_needs(key, &person, &kube)
            .await
            .unwrap();
        let taken = store
            .next_work_package(desk, "desk", &desk_has, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (taken.key.as_str(), taken.worker.as_deref()),
            (key, Some("desk"))
        );
    }

    #[tokio::test]
    async fn an_edit_sets_only_a_proposals_needs() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let store = &t.app.store;
        let person = Uuid::new_v4();
        let made = store
            .create_work_package(&person, new_package("x"))
            .await
            .unwrap();
        let needs = list(&["os:windows"]);
        let edit = Edit {
            needs: Some(&needs),
            ..Edit::default()
        };
        let edited = store
            .edit_work_package(&made.key, &person, edit)
            .await
            .unwrap();
        assert_eq!(edited.needs, needs);
        approve(store, &made.key, &person).await;
        let none = Edit {
            needs: Some(&[]),
            ..Edit::default()
        };
        let err = store
            .edit_work_package(&made.key, &person, none)
            .await
            .unwrap_err();
        assert!(matches!(err, WorkError::Invalid(_)), "{err}");
        let set = store
            .set_work_package_needs(&made.key, &person, &[])
            .await
            .unwrap();
        assert!(set.needs.is_empty() && set.state == State::Backlog);
    }
}
