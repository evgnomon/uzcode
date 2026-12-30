// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Where a job comes from, and whether it may run: a job that comes from a
//! pull request from a fork is refused, whatever the forge's settings or an
//! approval there say, and so is one whose origin can't be told (ADR-0001,
//! Amendment 6: no outsider starts a pod).
//!
//! The list of waiting jobs doesn't say where a job comes from. Its run
//! does: Forgejo's API gives a run's event, the event's payload with the
//! pull request's two repositories, and `is_fork_pull_request`. What's left
//! is which run a job is from:
//!
//! - From Forgejo 16 on, a job names its run (`run_id`).
//! - Forgejo 15 doesn't, so it goes the other way around. Every run of the
//!   repository that has to do with a pull request, and may still have a
//!   job waiting, is looked at. With none from a fork, the job isn't either.
//!   With one, the run's own page says which jobs are its (its JSON has
//!   their ids). Only a public repository's page can be read without
//!   logging in, and a token doesn't log in to pages. So in a repository
//!   that isn't public, a run from a fork that didn't succeed leaves the
//!   others' origin untold, and they're refused.
//!
//! A run's status doesn't say whether a job of it waits: with one job
//! failed it's `failure`, whatever the others still do. Only `success` and
//! `skipped` rule it out, so those are the only runs left out.

use super::Job;
use super::forgejo::Forgejo;
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

/// Where a job comes from.
#[derive(Debug, Clone, PartialEq)]
pub enum Origin {
    /// The repository itself: someone who may write to it pushed the commit.
    Own,
    /// A pull request from a fork, with which one.
    Fork(String),
    /// Nobody can tell, with why.
    Unknown(String),
}

impl Origin {
    /// Why the job isn't run, for its log; `None` when it may run.
    pub fn refusal(&self) -> Option<String> {
        match self {
            Origin::Own => None,
            Origin::Fork(which) => {
                Some(format!("it comes from a pull request from a fork: {which}"))
            }
            Origin::Unknown(why) => Some(format!(
                "it can't be told whether it comes from a pull request from a fork: {why}"
            )),
        }
    }
}

/// The events of Forgejo 15 that have to do with a pull request, as it
/// keeps them on a run. A comment on a pull request is one of an issue too.
pub const PULL_EVENTS: [&str; 11] = [
    "pull_request",
    "pull_request_assign",
    "pull_request_label",
    "pull_request_milestone",
    "pull_request_comment",
    "pull_request_review_approved",
    "pull_request_review_rejected",
    "pull_request_review_comment",
    "pull_request_sync",
    "pull_request_review_request",
    "issue_comment",
];

/// The statuses of a run that may still have a job waiting.
pub const MAYBE_WAITING: [&str; 6] = [
    "unknown",
    "waiting",
    "running",
    "blocked",
    "failure",
    "cancelled",
];

/// The triggers (`on:` in a workflow) that have nothing to do with a pull
/// request, but for `issue_comment`, whose payload says so.
const OTHER_TRIGGERS: [&str; 13] = [
    "create",
    "delete",
    "fork",
    "gollum",
    "issue_comment",
    "issues",
    "package",
    "push",
    "registry_package",
    "release",
    "schedule",
    "wiki",
    "workflow_dispatch",
];

/// A run, as `GET .../actions/runs` gives it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Run {
    pub id: i64,
    #[serde(default)]
    pub index_in_repo: i64,
    /// What `on:` in the workflow matched.
    #[serde(default)]
    pub trigger_event: Option<String>,
    /// The event's payload, JSON in a string.
    #[serde(default)]
    pub event_payload: Option<String>,
    #[serde(default)]
    pub is_fork_pull_request: Option<bool>,
    /// When anything of it last changed.
    #[serde(default)]
    pub updated: String,
}

/// What a run says about itself.
#[derive(Debug, Clone, PartialEq)]
pub enum Said {
    Origin(Origin),
    /// It's about this pull request, whose repositories it doesn't give.
    Pull(i64),
}

/// Where `run` comes from, by what Forgejo says of it. Anything missing or
/// unheard of is [`Origin::Unknown`].
pub fn said(run: &Run) -> Said {
    let unknown = |why: String| Said::Origin(Origin::Unknown(why));
    let Some(fork) = run.is_fork_pull_request else {
        return unknown("its run doesn't say (no is_fork_pull_request)".into());
    };
    let payload: Value = match run.event_payload.as_deref().map(serde_json::from_str) {
        Some(Ok(payload @ Value::Object(_))) => payload,
        _ => return unknown("its run has no payload that can be read".into()),
    };
    let pull = &payload["pull_request"];
    if fork {
        return Said::Origin(Origin::Fork(name_of(pull)));
    }
    if pull.is_object() {
        return Said::Origin(of_pull(pull));
    }
    let trigger = run.trigger_event.as_deref().unwrap_or_default();
    if payload["is_pull"] == true || payload["issue"]["pull_request"].is_object() {
        return match payload["issue"]["number"].as_i64() {
            Some(number) => Said::Pull(number),
            None => unknown("its run is about a pull request it doesn't name".into()),
        };
    }
    if OTHER_TRIGGERS.contains(&trigger) {
        return Said::Origin(Origin::Own);
    }
    unknown(format!(
        "its run's trigger is {trigger:?}, with no pull request in it"
    ))
}

/// Where a pull request comes from, as Forgejo's API describes it.
pub fn of_pull(pull: &Value) -> Origin {
    // 1 is AGit: pushed to refs/for/ by anyone who can read the repository.
    if pull["flow"].as_i64().unwrap_or(0) != 0 {
        return Origin::Fork(format!("{}, pushed with AGit", name_of(pull)));
    }
    let repo = |side: &str| pull[side]["repo_id"].as_i64().filter(|id| *id > 0);
    match (repo("head"), repo("base")) {
        (Some(head), Some(base)) if head == base => Origin::Own,
        (Some(_), Some(_)) => Origin::Fork(name_of(pull)),
        _ => Origin::Unknown(format!(
            "{} doesn't say which repository it comes from",
            name_of(pull)
        )),
    }
}

fn name_of(pull: &Value) -> String {
    let number = match pull["number"].as_i64() {
        Some(n) => format!("pull request #{n}"),
        None => "a pull request".into(),
    };
    match pull["head"]["repo"]["full_name"].as_str() {
        Some(head) => format!("{number} from {head}"),
        None => number,
    }
}

/// What the controller has found out so far, so it asks once: a run's
/// origin never changes, nor does which jobs a run that is done has until
/// something of it changes.
#[derive(Default)]
pub struct Known {
    runs: HashMap<i64, Origin>,
    jobs: HashMap<(i64, String), Vec<i64>>,
}

/// The pull requests' runs in a repository that aren't its own, for this
/// round. Asked for after the list of jobs, so each job's run is in it.
pub type Suspects = Vec<(Run, Origin)>;

async fn of_run(forgejo: &Forgejo, repo: &str, run: &Run, known: &mut Known) -> Result<Origin> {
    if let Some(origin) = known.runs.get(&run.id) {
        return Ok(origin.clone());
    }
    let origin = match said(run) {
        Said::Origin(origin) => origin,
        Said::Pull(number) => match forgejo.pull(repo, number).await? {
            Some(pull) => of_pull(&pull),
            None => Origin::Unknown(format!("there is no pull request #{number} any more")),
        },
    };
    known.runs.insert(run.id, origin.clone());
    Ok(origin)
}

/// The runs of `repo` that may have a job waiting and aren't its own.
async fn suspects(forgejo: &Forgejo, repo: &str, known: &mut Known) -> Result<Suspects> {
    let mut found = Vec::new();
    for run in forgejo
        .runs(repo, &PULL_EVENTS, &MAYBE_WAITING)
        .await
        .context("asking for the pull requests' runs")?
    {
        let origin = of_run(forgejo, repo, &run, known).await?;
        if origin != Origin::Own {
            found.push((run, origin));
        }
    }
    Ok(found)
}

/// Where `job` of `repo` comes from. An error is one of Forgejo not
/// answering, which may pass; what it answers that says nothing is
/// [`Origin::Unknown`]. The repository's `suspects` are asked for when it
/// takes them, once for all its jobs.
pub async fn of_job(
    forgejo: &Forgejo,
    repo: &str,
    job: &Job,
    asked: &mut Option<Suspects>,
    known: &mut Known,
) -> Result<Origin> {
    if let Some(id) = job.run() {
        return match forgejo.run(repo, id).await? {
            Some(run) if run.id == id => of_run(forgejo, repo, &run, known).await,
            _ => Ok(Origin::Unknown(format!("Forgejo has no run {id} for it"))),
        };
    }
    let suspects = match asked {
        Some(suspects) => suspects,
        None => asked.insert(suspects(forgejo, repo, known).await?),
    };
    let mut unread = None;
    for (run, origin) in suspects.iter() {
        let key = (run.id, run.updated.clone());
        let jobs = match known.jobs.get(&key) {
            Some(jobs) => Some(jobs.clone()),
            None => match forgejo.jobs_of_run(repo, run.index_in_repo).await? {
                Some((jobs, done)) => {
                    if done {
                        known.jobs.insert(key, jobs.clone());
                    }
                    Some(jobs)
                }
                None => None,
            },
        };
        match jobs {
            Some(jobs) if jobs.contains(&job.id) => return Ok(origin.clone()),
            Some(_) => {}
            None => unread = Some(run.index_in_repo),
        }
    }
    Ok(match unread {
        None => Origin::Own,
        Some(index) => Origin::Unknown(format!(
            "run {index} of {repo} comes from a fork, or may, and this Forgejo says which jobs \
             are its only for a public repository (from version 16 on, for any)"
        )),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(trigger: &str, fork: Option<bool>, payload: Value) -> Run {
        Run {
            id: 1,
            index_in_repo: 1,
            trigger_event: Some(trigger.into()),
            event_payload: Some(payload.to_string()),
            is_fork_pull_request: fork,
            updated: String::new(),
        }
    }

    fn pull(head: Value, base: Value) -> Value {
        json!({"number": 3, "flow": 0,
            "head": {"repo_id": head, "repo": {"full_name": "eve/app"}},
            "base": {"repo_id": base}})
    }

    fn origin(run: &Run) -> Origin {
        match said(run) {
            Said::Origin(o) => o,
            Said::Pull(n) => panic!("asks for pull request {n}"),
        }
    }

    #[test]
    fn a_push_is_the_repositorys_own() {
        for trigger in ["push", "schedule", "workflow_dispatch", "release", "issues"] {
            assert_eq!(origin(&run(trigger, Some(false), json!({}))), Origin::Own);
        }
        // A pull request between two branches of the repository.
        let own = json!({"pull_request": pull(json!(7), json!(7))});
        assert_eq!(origin(&run("pull_request", Some(false), own)), Origin::Own);
    }

    #[test]
    fn a_pull_request_from_a_fork_is_told() {
        let from_fork = json!({"pull_request": pull(json!(8), json!(7))});
        // By Forgejo's flag, by the two repositories, and by both.
        for (trigger, flag, payload) in [
            ("pull_request", true, from_fork.clone()),
            ("pull_request", false, from_fork.clone()),
            ("pull_request_target", true, from_fork.clone()),
            ("pull_request_review", false, from_fork),
            ("pull_request", true, json!({})),
        ] {
            let o = origin(&run(trigger, Some(flag), payload));
            assert!(matches!(o, Origin::Fork(_)), "{trigger} {flag}: {o:?}");
            assert!(o.refusal().unwrap().contains("fork"));
        }
        // AGit: the head is the repository itself, pushed by anyone.
        let mut agit = pull(json!(7), json!(7));
        agit["flow"] = json!(1);
        assert!(matches!(of_pull(&agit), Origin::Fork(_)));
        let named = origin(&run(
            "pull_request",
            Some(true),
            json!({"pull_request": pull(json!(8), json!(7))}),
        ));
        assert_eq!(
            named,
            Origin::Fork("pull request #3 from eve/app".to_string())
        );
    }

    #[test]
    fn what_says_nothing_cant_be_told() {
        let own = json!({"pull_request": pull(json!(7), json!(7))});
        let mut mute = run("push", Some(false), json!({}));
        mute.event_payload = None;
        let mut garbled = run("push", Some(false), json!({}));
        garbled.event_payload = Some("{".into());
        for r in [
            // No flag, though the rest looks fine.
            run("pull_request", None, own),
            mute,
            garbled,
            run("push", Some(false), Value::Null),
            // The fork is gone, or a side isn't given.
            run(
                "pull_request",
                Some(false),
                json!({"pull_request": pull(Value::Null, json!(7))}),
            ),
            run(
                "pull_request",
                Some(false),
                json!({"pull_request": pull(json!(0), json!(0))}),
            ),
            // A pull request's event without the pull request.
            run("pull_request", Some(false), json!({})),
            // A trigger nobody here has heard of.
            run("workflow_run", Some(false), json!({})),
            run("", Some(false), json!({})),
            run("issue_comment", Some(false), json!({"is_pull": true})),
        ] {
            let o = origin(&r);
            assert!(matches!(o, Origin::Unknown(_)), "{r:?}: {o:?}");
            assert!(o.refusal().unwrap().contains("can't be told"));
        }
    }

    #[test]
    fn a_comment_on_a_pull_request_asks_for_it() {
        let on_pull = json!({"is_pull": true, "issue": {"number": 3}});
        assert_eq!(
            said(&run("issue_comment", Some(false), on_pull)),
            Said::Pull(3)
        );
        let on_issue = json!({"is_pull": false, "issue": {"number": 3, "pull_request": null}});
        assert_eq!(
            said(&run("issue_comment", Some(false), on_issue)),
            Said::Origin(Origin::Own)
        );
    }
}
