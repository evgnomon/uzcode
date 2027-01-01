// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Drive's own account on the forge (ADR-0005): `uz-drive`, which pushes
//! each package's work to a branch of its own, and the pull requests that
//! bring it to a person.
//!
//! - **Letting it in** ([`grant`]). The account can write nowhere by
//!   itself. The uz on a package asks for a repository the package names
//!   (its `repo`, its approved body, or a person's answer or comment on it),
//!   and only then the account becomes a collaborator there. First the
//!   repository's primary branch, whatever it's called, is closed to it: a
//!   protection rule whose push and merge lists hold everyone who may write
//!   there now, and not drive. A rule that is there already keeps all it
//!   says. Whether it holds is asked of the forge as drive, not assumed.
//! - **Issues** ([`file_issue`], [`say_on_issue`]). What the uz on a package
//!   writes on one is written here, as `uz-drive` and with a link to the
//!   package, in the repositories the package names and nowhere else. So
//!   it's never under the login of whoever's machine uz runs on.
//! - **Handing in** ([`hand_in`]). Each of those repositories where the
//!   package's branch (`wp-7-pages-load-fast`) has commits the primary one
//!   hasn't gets a pull request by `uz-drive`, linked to the package with the
//!   commit it stood at.
//! - **Merging** ([`merge_approved`]) is part of what a person approved: the
//!   uz on the package asks, the API opens the pull requests, waits for no
//!   one but their checks, and merges them as `uz-work`. So drive can put
//!   its work live and prove it in the same turn.
//! - **Accepting** ([`merge`]) merges what is still open, before the package
//!   is done: one that can't be merged leaves it in review, and says why.
//!   Only what was handed in goes: a branch that moved since is refused.
//! - **Letting go** ([`release`]). Once no open package is there with a
//!   repository, the account is taken out of it.
//!
//! Three tokens do it, none of them ever in a repository: `uz-drive`'s for
//! repositories, which the uz on a package gets for as long as it's on it,
//! its one for issues, and `uz-work`'s for repositories. Those two never
//! leave the API.

use std::time::Duration;

use anyhow::{Context, anyhow};
use chrono::{DateTime, TimeDelta, Utc};
use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};

use crate::App;
use crate::work::{
    By, Event, EventKind, Link, LinkKind, State, WorkError, WorkPackage, WorkResult, is_repo,
};
use crate::work_reflect::{Forge, Refused};

/// The forge account drive pushes and opens pull requests as.
const DRIVE: &str = iam::DRIVE_USERNAME;
/// The one that lets it in and merges: `work_reflect`'s, with another token.
const KEEPER: &str = "uz-work";

/// The key of the advisory lock held while the account is let in somewhere
/// or taken out, so one package's end can't undo another's start.
const LOCK: i64 = 0x5750_0004;

/// How many entries a page holds: Forgejo's most.
const PAGE: usize = 50;
/// How often, a second apart, a merge is tried while Forgejo still works
/// out whether it can be made.
const TRIES: usize = 15;
/// The same when drive asks: nobody looks on, and a busy forge needs a
/// while for a big repository.
const PATIENT_TRIES: usize = 120;
/// How often, a second apart, a commit without checks is looked at again: a
/// new pull request's are there a moment after it.
const SETTLE: usize = 5;
/// For how many minutes after a push a commit without checks, in a repository
/// with workflows, is taken to be waiting for them: a busy forge took two to
/// list them. After that none of its workflows is for this branch.
const LISTED: i64 = 10;
/// Where Forgejo looks for workflows.
const WORKFLOWS: [&str; 3] = [
    ".forgejo/workflows",
    ".gitea/workflows",
    ".github/workflows",
];

/// The branch drive's work on `package` is on, in every repository: named
/// as a uz first took it ([`crate::work::branch_for`]).
pub fn branch(package: &WorkPackage) -> String {
    let named = package.branch.clone();
    named.unwrap_or_else(|| package.key.to_lowercase())
}

/// What the uz on a package needs to push its work to one repository.
#[derive(Debug, Serialize)]
pub struct Granted {
    /// `https://git.example.com`.
    pub forge: String,
    pub login: &'static str,
    pub token: String,
    pub repo: String,
    /// The primary branch, which drive can't write to.
    pub base: String,
    /// The one its work goes to.
    pub branch: String,
}

/// The forge with both accounts signed in.
struct Accounts<'a> {
    keeper: Forge<'a>,
    drive: Forge<'a>,
    url: &'a str,
    token: &'a str,
}

impl<'a> Accounts<'a> {
    fn of(app: &'a App) -> Option<Self> {
        let token = app.settings.forgejo_drive_token.as_deref()?;
        Some(Self {
            keeper: Forge::with(app, app.settings.forgejo_merge_token.as_deref()?)?,
            drive: Forge::with(app, token)?,
            url: app.settings.forgejo_url.as_deref()?,
            token,
        })
    }

    async fn get(&self, path: &str) -> WorkResult<Option<Value>> {
        found(self.keeper.call(Method::GET, path, None).await)
    }

    /// Every entry of a paged list.
    async fn all(&self, path: &str) -> WorkResult<Vec<Value>> {
        let mut out = Vec::new();
        for page in 1.. {
            let sep = if path.contains('?') { '&' } else { '?' };
            let path = format!("{path}{sep}limit={PAGE}&page={page}");
            let got = self.keeper.call(Method::GET, &path, None).await?;
            let Value::Array(got) = got else { break };
            let last = got.len() < PAGE;
            out.extend(got);
            if last {
                break;
            }
        }
        Ok(out)
    }

    /// The repository `repo`, as the forge has it.
    async fn repo(&self, repo: &str) -> WorkResult<Value> {
        self.get(&format!("/repos/{repo}")).await?.ok_or_else(|| {
            WorkError::Forge(format!("there's no repository {repo} on {}", self.url))
        })
    }

    /// Who may write to `repo` now, drive left out: people and teams.
    async fn writers(&self, repo: &str, owner: &str) -> WorkResult<(Vec<String>, Vec<String>)> {
        let writes = |v: &Value| matches!(v.as_str(), Some("write" | "admin" | "owner"));
        let mut people = Vec::new();
        for user in self.all(&format!("/repos/{repo}/collaborators")).await? {
            let login = text(&user["login"]).to_string();
            let path = format!("/repos/{repo}/collaborators/{login}/permission");
            let may = self.get(&path).await?.unwrap_or_default();
            if writes(&may["permission"]) && !is(&login, DRIVE) {
                people.push(login);
            }
        }
        // Only an organization's repository has teams.
        let teams = match self
            .keeper
            .call(Method::GET, &format!("/repos/{repo}/teams"), None)
            .await
        {
            Ok(teams) => teams,
            Err(err) if err.is::<Refused>() => {
                people.push(owner.to_string());
                Value::Null
            }
            Err(err) => return Err(err.into()),
        };
        let teams = teams
            .as_array()
            .into_iter()
            .flatten()
            .filter(|t| match &t["units_map"]["repo.code"] {
                Value::Null => writes(&t["permission"]),
                code => writes(code),
            })
            .map(|t| text(&t["name"]).to_string())
            .collect();
        Ok((people, teams))
    }

    /// Closes `base` of `repo` to drive, and lets the keeper merge there.
    async fn close(&self, repo: &str, owner: &str, base: &str) -> WorkResult<()> {
        let at = format!("/repos/{repo}/branches/{}", path_of(base));
        let Some(seen) = self.get(&at).await? else {
            return Err(WorkError::Forge(format!(
                "{repo} has no commit on {base} yet, so there's nothing to open a pull request \
                 against: it needs a first one"
            )));
        };
        let rules = format!("/repos/{repo}/branch_protections");
        let name = text(&seen["effective_branch_protection_name"]);
        let rule = match name {
            "" => None,
            name => self.get(&format!("{rules}/{}", segment(name))).await?,
        };
        let merges = seen["user_can_merge"] == true;
        if rule.as_ref().is_some_and(|r| closed(r) == (true, true)) && merges {
            return Ok(());
        }
        let (people, teams) = self.writers(repo, owner).await?;
        let change = closing(rule.as_ref(), &people, &teams, merges);
        let (method, path, body) = match &rule {
            Some(_) => (Method::PATCH, format!("{rules}/{}", segment(name)), change),
            None => {
                let mut new = change;
                new["rule_name"] = json!(base);
                (Method::POST, rules, new)
            }
        };
        self.keeper.call(method, &path, Some(&body)).await?;
        Ok(())
    }

    /// Lets drive write to `repo`, and makes sure it can't to `base`.
    async fn let_in(&self, repo: &str, base: &str) -> WorkResult<()> {
        let member = format!("/repos/{repo}/collaborators/{DRIVE}");
        let write = json!({"permission": "write"});
        self.keeper.call(Method::PUT, &member, Some(&write)).await?;
        let at = format!("/repos/{repo}/branches/{}", path_of(base));
        let seen = self.drive.call(Method::GET, &at, None).await;
        if let Ok(seen) = &seen
            && seen["user_can_push"] == false
            && seen["user_can_merge"] == false
        {
            return Ok(());
        }
        self.keeper.call(Method::DELETE, &member, None).await?;
        seen?;
        Err(WorkError::Forge(format!(
            "{DRIVE} could still write to {base} of {repo}, so it isn't let in: see the branch \
             protection there"
        )))
    }

    /// The pull request of `branch` into `base`, open: the one that's there,
    /// else a new one by drive.
    async fn pull(
        &self,
        repo: &str,
        base: &str,
        branch: &str,
        title: &str,
        body: &str,
    ) -> WorkResult<u64> {
        let new = json!({"base": base, "head": branch, "title": title, "body": body});
        let path = format!("/repos/{repo}/pulls");
        match self.drive.call(Method::POST, &path, Some(&new)).await {
            Ok(made) => return number(&made),
            Err(err) if status(&err) == Some(StatusCode::CONFLICT) => {}
            Err(err) => return Err(refused(err)),
        }
        let open = self.all(&format!("{path}?state=open")).await?;
        open.iter()
            .find(|p| ours(p, base, branch))
            .map(number)
            .unwrap_or_else(|| {
                Err(WorkError::Forge(format!(
                    "{repo} has a pull request of {branch} into {base} that can't be found"
                )))
            })
    }

    /// Closes pull request `n` of `repo` without merging it.
    async fn shut(&self, repo: &str, n: u64) -> WorkResult<()> {
        let path = format!("/repos/{repo}/pulls/{n}");
        let close = json!({"state": "closed"});
        self.keeper.call(Method::PATCH, &path, Some(&close)).await?;
        Ok(())
    }

    /// Waits for the forge to have worked out whether pull request `n` of
    /// `repo` can be merged; whether it can.
    async fn mergeable(&self, repo: &str, n: u64, tries: usize) -> WorkResult<bool> {
        for _ in 0..tries {
            let pull = self.get(&format!("/repos/{repo}/pulls/{n}")).await?;
            if pull.is_some_and(|p| p["mergeable"] == true) {
                return Ok(true);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        Ok(false)
    }

    /// What the checks of commit `sha` of `repo` say against merging it into
    /// `base`; `None` when nothing does. One that fails on `base` too is no
    /// fault of this work, and a repository without checks has none to wait
    /// for. One with workflows has: that they aren't listed yet, for a pull
    /// request last `touched` just now, doesn't mean that they passed.
    async fn unchecked(
        &self,
        repo: &str,
        base: &str,
        sha: &str,
        touched: &Value,
    ) -> WorkResult<Option<String>> {
        let mut seen = Value::Null;
        for left in (0..SETTLE).rev() {
            let path = format!("/repos/{repo}/commits/{sha}/status");
            seen = self.get(&path).await?.unwrap_or_default();
            if !statuses(&seen).is_empty() || left == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if statuses(&seen).is_empty()
            && awaited(touched, Utc::now())
            && self.has_workflows(repo, sha).await?
        {
            return Ok(Some(
                "its checks haven't started yet. Wait for them, and ask again".into(),
            ));
        }
        let path = format!("/repos/{repo}/commits/{}/status", path_of(base));
        let there = match statuses(&seen).iter().any(|(_, s)| !passed(s)) {
            true => self.get(&path).await?.unwrap_or_default(),
            false => Value::Null,
        };
        Ok(against(&seen, &there))
    }

    /// Whether the forge has workflows to run for commit `sha` of `repo`.
    async fn has_workflows(&self, repo: &str, sha: &str) -> WorkResult<bool> {
        if self.repo(repo).await?["has_actions"] == false {
            return Ok(false);
        }
        for dir in WORKFLOWS {
            let path = format!("/repos/{repo}/contents/{dir}?ref={sha}");
            let files = self.get(&path).await?.unwrap_or_default();
            let mut files = files.as_array().into_iter().flatten();
            if files.any(|f| {
                let name = text(&f["name"]);
                name.ends_with(".yaml") || name.ends_with(".yml")
            }) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// How many runs of a workflow are looked at: the newest ones. The forge goes
/// by it only when the page is named too, and lists every run without.
const RUNS: usize = 20;

/// Where a run of a workflow is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It waits or runs.
    Open,
    Green,
    Red,
    /// It ended and says nothing: cancelled or skipped.
    Nothing,
}

/// A run of a workflow on a primary branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    pub id: i64,
    pub sha: String,
    pub outcome: Outcome,
    /// Its page on the forge.
    pub url: String,
}

/// A primary branch, and a workflow's runs on it, newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Builds {
    pub base: String,
    /// The commit the branch is at.
    pub tip: String,
    pub runs: Vec<Build>,
}

/// The runs of `workflow` on the primary branch of `repo`; `None` when the
/// API has no accounts on the forge.
pub async fn builds(app: &App, repo: &str, workflow: &str) -> WorkResult<Option<Builds>> {
    let Some(accounts) = Accounts::of(app) else {
        return Ok(None);
    };
    let base = text(&accounts.repo(repo).await?["default_branch"]).to_string();
    let path = format!("/repos/{repo}/branches/{}", path_of(&base));
    let tip = accounts.get(&path).await?.unwrap_or_default();
    let path = format!(
        "/repos/{repo}/actions/runs?page=1&limit={RUNS}&workflow_id={}&ref={}",
        segment(workflow),
        segment(&format!("refs/heads/{base}")),
    );
    let seen = accounts.keeper.call(Method::GET, &path, None).await?;
    let list = seen["workflow_runs"].as_array().into_iter().flatten();
    let mut runs: Vec<Build> = list
        .filter_map(|run| {
            Some(Build {
                id: run["id"].as_i64()?,
                sha: text(&run["commit_sha"]).to_string(),
                outcome: match text(&run["status"]) {
                    "success" => Outcome::Green,
                    "failure" => Outcome::Red,
                    "cancelled" | "skipped" => Outcome::Nothing,
                    _ => Outcome::Open,
                },
                url: format!(
                    "{}/{repo}/actions/runs/{}",
                    accounts.url, run["index_in_repo"]
                ),
            })
        })
        .collect();
    runs.sort_by_key(|run| std::cmp::Reverse(run.id));
    Ok(Some(Builds {
        tip: text(&tip["commit"]["id"]).to_string(),
        base,
        runs,
    }))
}

/// Starts `workflow` on `base` of `repo`, as it is now.
pub async fn build(app: &App, repo: &str, workflow: &str, base: &str) -> WorkResult<()> {
    let accounts = Accounts::of(app).ok_or_else(no_account)?;
    let path = format!(
        "/repos/{repo}/actions/workflows/{}/dispatches",
        segment(workflow)
    );
    let how = json!({"ref": base});
    accounts
        .keeper
        .call(Method::POST, &path, Some(&how))
        .await?;
    Ok(())
}

/// Whether checks may still turn up `now` for a pull request last `touched`
/// then, as the forge writes a time.
fn awaited(touched: &Value, now: DateTime<Utc>) -> bool {
    DateTime::parse_from_rfc3339(text(touched))
        .map_or(true, |at| now - at.to_utc() < TimeDelta::minutes(LISTED))
}

/// The checks of a commit, each with where it stands: `build / test`, less
/// the event that set it off.
fn statuses(seen: &Value) -> Vec<(&str, &str)> {
    let list = seen["statuses"].as_array().into_iter().flatten();
    list.map(|s| {
        let name = text(&s["context"]);
        let name = name.rsplit_once(" (").map_or(name, |(name, _)| name);
        (name, text(&s["status"]))
    })
    .collect()
}

fn passed(status: &str) -> bool {
    matches!(status, "success" | "warning" | "skipped")
}

/// What the checks `seen` on a commit say against merging it where those
/// `there` are as they are.
fn against(seen: &Value, there: &Value) -> Option<String> {
    let there = statuses(there);
    let (mut waits, mut fails) = (Vec::new(), Vec::new());
    for (name, status) in statuses(seen) {
        if status == "pending" {
            waits.push(name);
        } else if !passed(status)
            && !there
                .iter()
                .any(|(n, s)| *n == name && matches!(*s, "failure" | "error"))
        {
            fails.push(name);
        }
    }
    if !fails.is_empty() {
        return Some(format!(
            "these checks fail, and don't on the primary branch: {}. Mend them, push, and ask \
             again",
            fails.join(", ")
        ));
    }
    (!waits.is_empty()).then(|| {
        format!(
            "these checks still run: {}. Wait for them, and ask again",
            waits.join(", ")
        )
    })
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

/// Whether two names are the same to the forge.
fn is(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn status(err: &anyhow::Error) -> Option<StatusCode> {
    err.downcast_ref::<Refused>().map(|r| r.status)
}

/// `None` for what isn't there.
fn found(answer: anyhow::Result<Value>) -> WorkResult<Option<Value>> {
    match answer {
        Ok(value) => Ok(Some(value)),
        Err(err) if status(&err) == Some(StatusCode::NOT_FOUND) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// A refusal in the forge's own words, for a person to act on.
fn refused(err: anyhow::Error) -> WorkError {
    match err.downcast_ref::<Refused>() {
        Some(r) => WorkError::Forge(format!("the forge refused it: {}", r.said)),
        None => err.into(),
    }
}

fn number(pull: &Value) -> WorkResult<u64> {
    let n = pull["number"].as_u64();
    Ok(n.context("the forge gave it no number")?)
}

/// `name` as one part of a path.
fn segment(name: &str) -> String {
    name.bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() || b"-._~".contains(&b) => (b as char).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

/// A branch in a path, whose slashes stay.
fn path_of(branch: &str) -> String {
    let parts: Vec<String> = branch.split('/').map(segment).collect();
    parts.join("/")
}

fn names_in(list: &Value) -> Vec<String> {
    let list = list.as_array().into_iter().flatten();
    list.filter_map(|n| n.as_str().map(str::to_string))
        .collect()
}

/// Whether a protection rule keeps drive from pushing, and from merging.
fn closed(rule: &Value) -> (bool, bool) {
    let without = |list: &Value| !names_in(list).iter().any(|n| is(n, DRIVE));
    let push = rule["enable_push"] == false
        || rule["enable_push_whitelist"] == true && without(&rule["push_whitelist_usernames"]);
    let merge =
        rule["enable_merge_whitelist"] == true && without(&rule["merge_whitelist_usernames"]);
    (push, merge)
}

/// What makes `rule` (or none) one that's closed to drive, and nothing
/// else of it: a list that is on keeps who's on it, one that isn't gets
/// everyone who may write there now. The keeper is on the merge list, when
/// it can't merge (`merges`) without.
fn closing(rule: Option<&Value>, people: &[String], teams: &[String], merges: bool) -> Value {
    let none = Value::Null;
    let rule = rule.unwrap_or(&none);
    let mut change = json!({});
    let mut list = |what: &str, also: Option<&str>| {
        let on = format!("enable_{what}_whitelist");
        let (users, groups) = (
            format!("{what}_whitelist_usernames"),
            format!("{what}_whitelist_teams"),
        );
        let (mut who, which) = match rule[&on] == true {
            true => (names_in(&rule[&users]), names_in(&rule[&groups])),
            false => (people.to_vec(), teams.to_vec()),
        };
        who.retain(|n| !is(n, DRIVE));
        if let Some(also) = also.filter(|a| !who.iter().any(|n| is(n, a))) {
            who.push(also.to_string());
        }
        change[&on] = json!(true);
        change[&users] = json!(who);
        change[&groups] = json!(which);
    };
    let (push, merge) = closed(rule);
    if !push {
        list("push", None);
    }
    if !merge || !merges {
        list("merge", Some(KEEPER));
    }
    if !push {
        // Without it, the forge leaves a rule's push list as it was.
        change["enable_push"] = json!(true);
        // Deploy keys push as they did.
        if rule["enable_push_whitelist"] != true {
            change["push_whitelist_deploy_keys"] = json!(true);
        }
    }
    change
}

/// Whether `pull` brings `branch` of its own repository into `base`.
fn ours(pull: &Value, base: &str, branch: &str) -> bool {
    pull["head"]["ref"] == branch
        && pull["base"]["ref"] == base
        && !pull["base"]["repo_id"].is_null()
        && pull["head"]["repo_id"] == pull["base"]["repo_id"]
}

/// Whether `text` names the repository `repo`: as `owner/name`, or in an
/// address on the forge at `host`.
fn mentions(text: &str, repo: &str, host: &str) -> bool {
    text.split(|c: char| !(c.is_alphanumeric() || "._-/".contains(c)))
        .any(|word| {
            let word = word.trim_matches('/').trim_end_matches('.');
            let mut parts: Vec<&str> = word.split('/').collect();
            if parts.first().is_some_and(|p| is(p, host)) {
                parts.remove(0);
                parts.truncate(2);
            }
            let [owner, name] = parts[..] else {
                return false;
            };
            is(
                &format!("{owner}/{}", name.strip_suffix(".git").unwrap_or(name)),
                repo,
            )
        })
}

/// Whether people named `repo` for `package`: it's done there, its approved
/// body says so, or someone's answer or comment on it does.
fn named(package: &WorkPackage, events: &[Event], repo: &str, forge: &str) -> bool {
    // The host alone: a port isn't part of a word here.
    let host = forge.split("://").nth(1).unwrap_or(forge);
    let host = host.split(':').next().unwrap_or(host);
    package.repo.as_deref().is_some_and(|r| is(r, repo))
        || mentions(&package.body, repo, host)
        || events
            .iter()
            .filter(|e| matches!(e.kind, EventKind::Answer | EventKind::Comment))
            .any(|e| mentions(&e.body, repo, host))
}

/// Whether drive has an account here.
pub fn ready(app: &App) -> bool {
    Accounts::of(app).is_some()
}

fn no_account() -> WorkError {
    WorkError::Forge(
        "this board has no forge account for drive yet: the console's kube role makes it on a \
         cluster with forgejo_host (uz kube sync -t console)"
            .into(),
    )
}

/// The rows and the memberships of the account change under one lock.
async fn locked(app: &App) -> WorkResult<Transaction<'static, Postgres>> {
    let mut tx = app.store.work_pool().await?.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK)
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Lets drive's account into `repo` (the package's own without one) for
/// `package`, which is in progress, and gives the uz on it what it takes to
/// push there.
pub async fn grant(app: &App, package: &WorkPackage, repo: Option<&str>) -> WorkResult<Granted> {
    let accounts = Accounts::of(app).ok_or_else(no_account)?;
    let key = &package.key;
    let asked = repo
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .or(package.repo.as_deref())
        .ok_or_else(|| {
            WorkError::Invalid(format!("{key} names no repository of its own: say which"))
        })?;
    if !is_repo(asked) || asked.split('/').any(|p| p.bytes().all(|b| b == b'.')) {
        return Err(WorkError::Invalid(format!(
            "a repository is owner/name, not {asked:?}"
        )));
    }
    let events = app.store.work_package_events(key).await?;
    if !named(package, &events, asked, accounts.url) {
        return Err(WorkError::Forge(format!(
            "{key} doesn't name {asked}, so {DRIVE} isn't let in there. A person names it, in an \
             answer or a comment on {key}"
        )));
    }
    let mut tx = locked(app).await?;
    let seen = accounts.repo(asked).await?;
    // As it's spelled there; a repository that moved answers by its new name.
    let repo = text(&seen["full_name"]).to_string();
    let base = text(&seen["default_branch"]).to_string();
    if !is(&repo, asked) {
        return Err(WorkError::Forge(format!(
            "{asked} is {repo} on the forge now, which {key} doesn't name"
        )));
    }
    if is(&base, &branch(package)) {
        return Err(WorkError::Forge(format!(
            "the primary branch of {repo} is {base}, the one drive's work on {key} goes to"
        )));
    }
    let owner = text(&seen["owner"]["login"]);
    accounts.close(&repo, owner, &base).await.map_err(plain)?;
    accounts.let_in(&repo, &base).await.map_err(plain)?;
    sqlx::query(
        "INSERT INTO work_package_repos (package_id, repo, granted_at) VALUES ($1, $2, $3)
         ON CONFLICT (package_id, repo) DO UPDATE SET granted_at = EXCLUDED.granted_at",
    )
    .bind(package.id)
    .bind(&repo)
    .bind(Utc::now())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Granted {
        forge: accounts.url.to_string(),
        login: DRIVE,
        token: accounts.token.to_string(),
        repo,
        base,
        branch: branch(package),
    })
}

/// What the forge refused, said to whoever asked, not kept for the log.
fn plain(err: WorkError) -> WorkError {
    match err {
        WorkError::Other(err) => refused(err),
        err => err,
    }
}

/// What drive wrote on an issue, and where.
#[derive(Debug, Serialize)]
pub struct Written {
    /// `owner/name#N`.
    pub issue: String,
    /// Its page on the forge.
    pub url: String,
    pub login: &'static str,
}

/// The forge signed in to as drive, for issues only.
fn issues(app: &App) -> WorkResult<Forge<'_>> {
    let token = app.settings.forgejo_issue_token.as_deref();
    token.and_then(|t| Forge::with(app, t)).ok_or_else(|| {
        WorkError::Forge(format!(
            "this board can't write on issues as {DRIVE} yet: the console's kube role makes the \
             token for it on a cluster with forgejo_host (uz kube sync -t console)"
        ))
    })
}

/// What drive writes on an issue: its words, then whose they are and the
/// package they're for.
fn signed(body: &str, key: &str, console: &str) -> String {
    format!(
        "{}\n\n---\nWritten by uz, for [**{key}**]({console}/work?wp={key}).\n",
        body.trim()
    )
    .trim_start()
    .to_string()
}

/// Files an issue as drive in `repo` (the package's own without one), which
/// `package` has to name like one drive pushes to.
pub async fn file_issue(
    app: &App,
    package: &WorkPackage,
    repo: Option<&str>,
    title: &str,
    body: &str,
) -> WorkResult<Written> {
    let drive = issues(app)?;
    let title = title.split_whitespace().collect::<Vec<_>>().join(" ");
    if title.is_empty() {
        return Err(WorkError::Invalid("an issue needs a title".into()));
    }
    let repo = grant(app, package, repo).await?.repo;
    let new = json!({
        "title": title,
        "body": signed(body, &package.key, &app.settings.console_url),
    });
    let path = format!("/repos/{repo}/issues");
    let made = drive.call(Method::POST, &path, Some(&new)).await;
    let made = made.map_err(refused)?;
    Ok(Written {
        issue: format!("{repo}#{}", number(&made)?),
        url: text(&made["html_url"]).to_string(),
        login: DRIVE,
    })
}

/// Says `body` as drive on `issue` (`owner/name#N`), in a repository
/// `package` names, and closes it when `close`.
pub async fn say_on_issue(
    app: &App,
    package: &WorkPackage,
    issue: &str,
    body: &str,
    close: bool,
) -> WorkResult<Written> {
    let drive = issues(app)?;
    let (repo, n) = issue
        .trim()
        .split_once('#')
        .and_then(|(repo, n)| Some((repo, n.parse::<u64>().ok()?)))
        .ok_or_else(|| WorkError::Invalid(format!("an issue is owner/name#N, not {issue:?}")))?;
    if body.trim().is_empty() {
        return Err(WorkError::Invalid("a comment needs its words".into()));
    }
    let repo = grant(app, package, Some(repo)).await?.repo;
    let at = format!("/repos/{repo}/issues/{n}");
    let seen = drive.call(Method::GET, &at, None).await;
    let seen =
        found(seen)?.ok_or_else(|| WorkError::Forge(format!("there's no issue {n} in {repo}")))?;
    if close && !seen["pull_request"].is_null() {
        return Err(WorkError::Invalid(format!(
            "{repo}#{n} is a pull request, which isn't closed this way"
        )));
    }
    let said = json!({"body": signed(body, &package.key, &app.settings.console_url)});
    let path = format!("{at}/comments");
    let made = drive.call(Method::POST, &path, Some(&said)).await;
    let made = made.map_err(refused)?;
    if close {
        let closed = json!({"state": "closed"});
        let done = drive.call(Method::PATCH, &at, Some(&closed)).await;
        done.map_err(refused)?;
    }
    Ok(Written {
        issue: format!("{repo}#{n}"),
        url: text(&made["html_url"]).to_string(),
        login: DRIVE,
    })
}

/// The repositories drive was let into for `package`.
async fn repos(app: &App, package: &WorkPackage) -> WorkResult<Vec<String>> {
    let pool = app.store.work_pool().await?;
    Ok(sqlx::query_scalar(
        "SELECT repo FROM work_package_repos WHERE package_id = $1 ORDER BY repo",
    )
    .bind(package.id)
    .fetch_all(&pool)
    .await?)
}

/// How many commits the branch `head` of `repo` has that `base` hasn't;
/// `None` when one of them is gone.
async fn ahead(
    accounts: &Accounts<'_>,
    repo: &str,
    base: &str,
    head: &str,
) -> WorkResult<Option<u64>> {
    let path = format!(
        "/repos/{repo}/compare/{}...{}",
        path_of(base),
        path_of(head)
    );
    let seen = accounts.get(&path).await?;
    Ok(seen.and_then(|s| s["total_commits"].as_u64()))
}

/// Opens a pull request in each repository `package` has work in, or finds
/// the one that's open, and gives the links to them and to the commit each
/// is at. None where the package's branch has nothing new.
pub async fn hand_in(app: &App, package: &WorkPackage, links: &[Link]) -> WorkResult<Vec<Link>> {
    let Some(accounts) = Accounts::of(app) else {
        return Ok(Vec::new());
    };
    let key = &package.key;
    let head = branch(package);
    let mut out = Vec::new();
    for repo in repos(app, package).await? {
        let base = text(&accounts.repo(&repo).await?["default_branch"]).to_string();
        let at = format!("/repos/{repo}/branches/{}", path_of(&head));
        let Some(tip) = accounts.get(&at).await? else {
            continue;
        };
        if matches!(ahead(&accounts, &repo, &base, &head).await?, None | Some(0)) {
            continue;
        }
        let title = format!("{key}: {}", package.title.replace(['\r', '\n'], " "));
        let body = describe(package, links, &app.settings.console_url);
        let n = accounts.pull(&repo, &base, &head, &title, &body).await?;
        out.push(Link::new(LinkKind::Pr, &format!("{repo}#{n}"), None)?);
        let commit = format!("{repo}@{}", text(&tip["commit"]["id"]));
        out.push(Link::new(LinkKind::Commit, &commit, None)?);
    }
    Ok(out)
}

/// What a pull request says: whose work it is and how it's settled. What
/// was said on the package stays there, as with its issues.
fn describe(package: &WorkPackage, links: &[Link], console: &str) -> String {
    let key = &package.key;
    let mut out = format!(
        "uz's work on [**{key}**]({console}/work?wp={key}).\n\nuz merges this on the package's \
         approval once its checks pass; if it's still open after that, accepting the package \
         merges it. Something missing? Send the package back with a word on it, and uz takes \
         it up again.\n"
    );
    let issues: Vec<&str> = links
        .iter()
        .filter(|l| l.kind == LinkKind::ForgejoIssue)
        .map(|l| l.target.as_str())
        .collect();
    if !issues.is_empty() {
        out.push_str(&format!("\nRefs {}\n", issues.join(", ")));
    }
    out
}

/// The pull requests drive handed `package` in with, each with its
/// repository and number, as the forge has them now. A pull request someone
/// linked that isn't the package's own branch is left out.
async fn pulls(
    accounts: &Accounts<'_>,
    app: &App,
    package: &WorkPackage,
    links: &[Link],
) -> WorkResult<Vec<(String, u64, Value)>> {
    let head = branch(package);
    let let_in = repos(app, package).await?;
    let mut out = Vec::new();
    for link in links.iter().filter(|l| l.kind == LinkKind::Pr) {
        let Some((repo, n)) = link.target.split_once('#') else {
            continue;
        };
        let Some(n) = n
            .parse()
            .ok()
            .filter(|_| let_in.iter().any(|r| is(r, repo)))
        else {
            continue;
        };
        let Some(pull) = accounts.get(&format!("/repos/{repo}/pulls/{n}")).await? else {
            continue;
        };
        let base = text(&accounts.repo(repo).await?["default_branch"]).to_string();
        if ours(&pull, &base, &head) {
            out.push((repo.to_string(), n, pull));
        }
    }
    Ok(out)
}

/// Merges what `package`, in review, was handed in with, for `by`, who
/// accepts it.
pub async fn merge(app: &App, package: &WorkPackage, by: &str) -> WorkResult<()> {
    let Some(accounts) = Accounts::of(app) else {
        return Ok(());
    };
    let word = format!("Accepted-by: {by}");
    bring_in(&accounts, app, package, &word, false).await?;
    Ok(())
}

/// Merges the work of `package`, in progress, on the strength of its
/// approval, for the uz on it (`by`): its pull requests are opened and linked
/// as on handing in, and go in once their checks have passed. What was
/// merged, as `owner/name#N`: nothing when the primary branches have it all.
pub async fn merge_approved(
    app: &App,
    package: &WorkPackage,
    by: By<'_>,
) -> WorkResult<Vec<String>> {
    let accounts = Accounts::of(app).ok_or_else(no_account)?;
    let key = &package.key;
    let links = app.store.work_package_links(key).await?;
    for link in &hand_in(app, package, &links).await? {
        app.store.link_work_package(key, by, link).await?;
    }
    let word = format!(
        "Merged-by: {DRIVE}\nApproved-sha: {}",
        package.approved_sha.as_deref().unwrap_or_default()
    );
    let merged = bring_in(&accounts, app, package, &word, true).await?;
    if !merged.is_empty() {
        let said = format!("Merged on its approval: {}", merged.join(", "));
        app.store.note_work_package(key, by, &said).await?;
    }
    Ok(merged)
}

/// Merges the open pull requests of `package`, with `word` on whose yes it
/// was in the message, and with `checked` only once their checks passed. All
/// of it is looked at before the first is merged; one merged already, by hand
/// or on a try before, is fine.
async fn bring_in(
    accounts: &Accounts<'_>,
    app: &App,
    package: &WorkPackage,
    word: &str,
    checked: bool,
) -> WorkResult<Vec<String>> {
    let key = &package.key;
    let links = app.store.work_package_links(key).await?;
    let tries = if checked { PATIENT_TRIES } else { TRIES };
    let back = match checked {
        true => format!(
            "Bring the primary branch into {}, see to it there, push, and ask again",
            branch(package)
        ),
        false => format!("Send {key} back with a word on it, and uz sees to it"),
    };
    let clash = |what: &str, base: &str| {
        WorkError::Forge(format!(
            "{what} doesn't merge into {base} as that is now. {back}"
        ))
    };
    let (mut open, mut settled) = (Vec::new(), Vec::new());
    for (repo, n, pull) in pulls(accounts, app, package, &links).await? {
        if pull["merged"] == true {
            continue;
        }
        let what = format!("{repo}#{n}");
        // All of it came in with another package, one it's a part of: there
        // is nothing to merge, and the forge would never get round to it.
        let (base, head) = (text(&pull["base"]["ref"]), text(&pull["head"]["ref"]));
        if ahead(accounts, &repo, base, head).await? == Some(0) {
            settled.push((repo, n));
            continue;
        }
        if pull["state"] != "open" {
            return Err(WorkError::Forge(format!(
                "{what} was closed without being merged. Open it again there, or send {key} back"
            )));
        }
        let sha = text(&pull["head"]["sha"]).to_string();
        let commit = format!("{repo}@{sha}");
        if !links
            .iter()
            .any(|l| l.kind == LinkKind::Commit && is(&l.target, &commit))
        {
            return Err(WorkError::Forge(format!(
                "{what} has moved since {key} was handed in: {} isn't what was. Read it and \
                 link it (uz work link {key} commit {commit}), or send {key} back",
                &sha[..sha.len().min(10)]
            )));
        }
        if !accounts.mergeable(&repo, n, tries).await? {
            return Err(clash(&what, base));
        }
        if checked {
            let touched = &pull["updated_at"];
            if let Some(why) = accounts.unchecked(&repo, base, &sha, touched).await? {
                return Err(WorkError::Forge(format!("{what} isn't merged yet: {why}")));
            }
        }
        open.push((repo, n, sha, base.to_string()));
    }
    let mut merged = Vec::new();
    for (repo, n) in settled {
        accounts.shut(&repo, n).await?;
    }
    for (repo, n, sha, base) in open {
        let style = text(&accounts.repo(&repo).await?["default_merge_style"]).to_string();
        let how = json!({
            "Do": if style.is_empty() { "merge" } else { &style },
            "head_commit_id": sha,
            "MergeTitleField": format!("{key}: {} (#{n})", package.title.replace(['\r', '\n'], " ")),
            "MergeMessageField": format!("Work-Package: {key}\n{word}"),
            // The forge deletes it a moment later, and with it what drive
            // pushed there meanwhile: while drive is at it, the branch goes
            // with the package ([`let_go`]).
            "delete_branch_after_merge": !checked,
        });
        let path = format!("/repos/{repo}/pulls/{n}/merge");
        for left in (0..tries).rev() {
            match accounts.keeper.call(Method::POST, &path, Some(&how)).await {
                Ok(_) => break,
                // It still works out whether the merge can be made.
                Err(err)
                    if left > 0
                        && err
                            .downcast_ref::<Refused>()
                            .is_some_and(|r| r.said.contains("try again later")) =>
                {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(err) => {
                    let why = match err.downcast_ref::<Refused>() {
                        // The primary branch moved just before.
                        Some(r) if r.said.contains("CONFLICT") => {
                            return Err(clash(&format!("{repo}#{n}"), &base));
                        }
                        Some(r) => r.said.clone(),
                        None => return Err(err.into()),
                    };
                    return Err(WorkError::Forge(format!(
                        "{repo}#{n} wasn't merged, the forge refused it: {why}. {back}"
                    )));
                }
            }
        }
        tracing::info!("{key}: merged {repo}#{n}, {}", word.replace('\n', ", "));
        merged.push(format!("{repo}#{n}"));
    }
    Ok(merged)
}

/// After `package` is closed: a pull request of one that was dropped is
/// closed with it (the branch stays), and drive's account goes out of every
/// repository no open package is there with. What fails is tried again when
/// the next package closes.
pub async fn release(app: &App, package: &WorkPackage) {
    if let Err(err) = let_go(app, package).await {
        tracing::warn!("{}: letting go of its repositories: {err:#}", package.key);
    }
}

async fn let_go(app: &App, package: &WorkPackage) -> anyhow::Result<()> {
    let Some(accounts) = Accounts::of(app) else {
        return Ok(());
    };
    if package.state == State::Dropped {
        let links = app.store.work_package_links(&package.key).await?;
        for (repo, n, pull) in pulls(&accounts, app, package, &links).await? {
            if pull["state"] == "open" {
                accounts.shut(&repo, n).await?;
            }
        }
    }
    if package.state == State::Done {
        // Merged, all of it: the branch has done its work.
        let head = branch(package);
        for repo in repos(app, package).await? {
            let base = text(&accounts.repo(&repo).await?["default_branch"]).to_string();
            if ahead(&accounts, &repo, &base, &head).await? == Some(0) {
                let path = format!("/repos/{repo}/branches/{}", path_of(&head));
                found(accounts.keeper.call(Method::DELETE, &path, None).await)?;
            }
        }
    }
    let mut tx = locked(app).await?;
    let done: Vec<String> = sqlx::query_scalar(
        "SELECT r.repo FROM work_package_repos r JOIN work_packages p ON p.id = r.package_id
         GROUP BY r.repo HAVING bool_and(p.state IN ('done', 'dropped')) ORDER BY r.repo",
    )
    .fetch_all(&mut *tx)
    .await?;
    for repo in done {
        let member = format!("/repos/{repo}/collaborators/{DRIVE}");
        match accounts.keeper.call(Method::DELETE, &member, None).await {
            Ok(_) => {}
            // The repository is gone, or drive isn't in it any more.
            Err(err)
                if matches!(
                    status(&err),
                    Some(StatusCode::NOT_FOUND | StatusCode::UNPROCESSABLE_ENTITY)
                ) => {}
            Err(err) => return Err(anyhow!("taking {DRIVE} out of {repo}: {err:#}")),
        }
        sqlx::query("DELETE FROM work_package_repos WHERE repo = $1")
            .bind(&repo)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;
    use std::process::Command;
    use std::sync::Arc;

    use uuid::Uuid;

    use super::*;
    use crate::testing::TestApp;
    use crate::work::{Action, NewPackage, body_sha};

    #[test]
    fn a_repository_is_named_whole_or_by_its_address() {
        let host = "git.example.com";
        for text in [
            "Fix it in uzcode/site.",
            "See https://git.example.com/uzcode/site.git and carry on",
            "https://git.example.com/uzcode/site/issues/4",
            "as in UZCODE/Site#12",
            "(uzcode/site)",
        ] {
            assert!(mentions(text, "uzcode/site", host), "{text}");
        }
        for text in [
            "Fix it in uzcode/sites",
            "see lib/uzcode/site",
            "https://github.com/uzcode/site",
            "uzcode / site",
            "",
        ] {
            assert!(!mentions(text, "uzcode/site", host), "{text}");
        }
    }

    #[test]
    fn a_rule_is_closed_to_drive_and_else_keeps_what_it_says() {
        let (people, teams) = (["ann".to_string()], ["Owners".to_string()]);
        // None yet: everyone who may write goes on both lists.
        let new = closing(None, &people, &teams, true);
        assert_eq!(new["push_whitelist_usernames"], json!(["ann"]));
        assert_eq!(new["push_whitelist_teams"], json!(["Owners"]));
        assert_eq!(new["push_whitelist_deploy_keys"], true);
        assert_eq!(new["merge_whitelist_usernames"], json!(["ann", KEEPER]));
        // Lists of the owner's own stay, but for drive on one.
        let rule = json!({
            "enable_push": true, "enable_push_whitelist": true,
            "push_whitelist_usernames": ["bob", "uz-drive"], "push_whitelist_teams": [],
            "enable_merge_whitelist": false, "required_approvals": 1,
        });
        assert_eq!(closed(&rule), (false, false));
        let change = closing(Some(&rule), &people, &teams, true);
        assert_eq!(change["push_whitelist_usernames"], json!(["bob"]));
        assert_eq!(change["push_whitelist_teams"], json!([]));
        assert!(change["push_whitelist_deploy_keys"].is_null());
        assert!(change["required_approvals"].is_null(), "{change}");
        // Nobody pushes there: only the merge list is missing.
        let rule = json!({"enable_push": false, "enable_merge_whitelist": false});
        let change = closing(Some(&rule), &people, &teams, true);
        assert!(change["enable_push_whitelist"].is_null(), "{change}");
        assert_eq!(change["enable_merge_whitelist"], true);
    }

    /// The throwaway Forgejo of `make test-forge`; without one, the tests
    /// that take it are skipped.
    pub(crate) struct Real {
        pub url: String,
        tokens: Value,
        http: reqwest::Client,
    }

    impl Real {
        pub(crate) fn find() -> Option<Real> {
            let file = std::env::var("UZCODE_AGENT_TEST_FORGE").ok()?;
            let Ok(text) = std::fs::read_to_string(&file) else {
                eprintln!("skipped, no test forge: make test-forge starts one");
                return None;
            };
            let tokens: Value = serde_json::from_str(&text).unwrap();
            let _ = rustls_graviola::default_provider().install_default();
            Some(Real {
                url: self::text(&tokens["url"]).to_string(),
                tokens,
                http: reqwest::Client::new(),
            })
        }

        pub(crate) fn token(&self, who: &str) -> &str {
            text(&self.tokens[who])
        }

        /// A call as `who`: its status, and what came back.
        pub(crate) async fn call(
            &self,
            who: &str,
            method: Method,
            path: &str,
            body: Value,
        ) -> (StatusCode, Value) {
            let url = format!("{}/api/v1{path}", self.url);
            let auth = format!("token {}", self.token(who));
            let request = self.http.request(method, url).header("authorization", auth);
            let answer = request.json(&body).send().await.unwrap();
            let status = answer.status();
            (status, answer.json().await.unwrap_or_default())
        }

        pub(crate) async fn ok(&self, who: &str, method: Method, path: &str, body: Value) -> Value {
            let (status, answer) = self.call(who, method, path, body).await;
            assert!(status.is_success(), "{path}: {status} {answer}");
            answer
        }

        /// A repository of `org` whose primary branch is `base`; `ann` may
        /// write to it.
        pub(crate) async fn repo(&self, org: &str, name: &str, base: &str) -> String {
            let new = json!({"name": name, "auto_init": true, "default_branch": base,
                             "private": true});
            let path = format!("/orgs/{org}/repos");
            self.ok("boss", Method::POST, &path, new).await;
            let ann = format!("/repos/{org}/{name}/collaborators/ann");
            let write = json!({"permission": "write"});
            self.ok("boss", Method::PUT, &ann, write).await;
            format!("{org}/{name}")
        }

        pub(crate) async fn tip(&self, repo: &str, branch: &str) -> String {
            let path = format!("/repos/{repo}/branches/{branch}");
            let seen = self.ok("boss", Method::GET, &path, Value::Null).await;
            text(&seen["commit"]["id"]).to_string()
        }

        pub(crate) async fn app(&self) -> Option<TestApp> {
            crate::testing::app(|s| {
                s.forgejo_url = Some(self.url.clone());
                s.forgejo_drive_token = Some(self.token("drive").into());
                s.forgejo_merge_token = Some(self.token("merge").into());
                s.forgejo_issue_token = Some(self.token("issue").into());
            })
            .await
        }
    }

    /// git in `dir`, with nothing of this machine's settings; whether it
    /// went well, and what it said.
    fn git(dir: &Path, args: &[&str]) -> (bool, String) {
        let out = Command::new("git")
            .current_dir(dir)
            .args(["-c", "user.name=uz", "-c", "user.email=uz@example.com"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("GIT_CONFIG_COUNT")
            .output()
            .unwrap();
        let said = [out.stdout, out.stderr].concat();
        (
            out.status.success(),
            String::from_utf8_lossy(&said).into_owned(),
        )
    }

    fn done(ran: (bool, String)) {
        assert!(ran.0, "{}", ran.1);
    }

    /// `repo` cloned as whoever `granted` is for, into `dir`.
    fn clone(granted: &Granted, dir: &Path) {
        let address = granted.forge.replacen(
            "://",
            &format!("://{}:{}@", granted.login, granted.token),
            1,
        );
        let url = format!("{address}/{}.git", granted.repo);
        done(git(
            dir.parent().unwrap(),
            &["clone", "-q", &url, &dir.to_string_lossy()],
        ));
    }

    fn commit(dir: &Path, file: &str, text: &str) {
        std::fs::write(dir.join(file), text).unwrap();
        done(git(dir, &["add", file]));
        done(git(dir, &["commit", "-q", "-m", file]));
    }

    struct Board {
        app: Arc<App>,
        person: Uuid,
        drive: Uuid,
        _db: TestApp,
    }

    impl Board {
        async fn new(real: &Real) -> Option<Board> {
            let t = real.app().await?;
            Some(Board {
                app: t.app.clone(),
                person: Uuid::new_v4(),
                drive: Uuid::new_v4(),
                _db: t,
            })
        }

        /// A package for `repo` that drive has just taken.
        async fn taken(&self, repo: &str, body: &str) -> WorkPackage {
            let store = &self.app.store;
            let new = NewPackage {
                title: "Say hello",
                body,
                repo,
                ..NewPackage::default()
            };
            let made = store.create_work_package(&self.person, new).await.unwrap();
            let approve = Action::Approve {
                sha: body_sha(body),
                parts: Default::default(),
            };
            store
                .advance_work_package(&made.key, &self.person, &approve)
                .await
                .unwrap();
            let next = store.next_work_package(&self.drive, "", &[], None).await;
            let next = next.unwrap().unwrap();
            assert_eq!(next.key, made.key);
            next
        }

        async fn hand_in(&self, package: &WorkPackage) -> (WorkPackage, Vec<Link>) {
            let links = hand_in(&self.app, package, &[]).await.unwrap();
            let store = &self.app.store;
            let handed = store
                .review_work_package(&package.key, &self.drive, "said hello", &links)
                .await
                .unwrap();
            (handed, links)
        }

        async fn close(&self, key: &str, action: Action) {
            let store = &self.app.store;
            let closed = store.advance_work_package(key, &self.person, &action).await;
            let_go(&self.app, &closed.unwrap()).await.unwrap();
        }
    }

    /// An organization of this test's own.
    pub(crate) async fn org(real: &Real) -> String {
        let org = format!("t{}", &Uuid::new_v4().simple().to_string()[..12]);
        let new = json!({"username": org});
        real.ok("boss", Method::POST, "/orgs", new).await;
        org
    }

    /// The whole way: let in only where the package names, the primary
    /// branch closed whatever it's called, a linked pull request once it's
    /// handed in, merged once it's accepted, and out again.
    #[tokio::test]
    async fn a_package_arrives_as_a_pull_request_and_is_merged_once_accepted() {
        let Some(real) = Real::find() else { return };
        let Some(board) = Board::new(&real).await else {
            return;
        };
        let org = org(&real).await;
        for base in ["main", "master", "trunk"] {
            let repo = real.repo(&org, &format!("on-{base}"), base).await;
            let other = real.repo(&org, &format!("beside-{base}"), "main").await;
            let before = real.tip(&repo, base).await;
            let package = board.taken(&repo, "Say hello.").await;
            let see = format!("/repos/{repo}");
            let (status, _) = real.call("drive", Method::GET, &see, Value::Null).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "in before it's let in");

            // Not where the package doesn't say.
            let refused = grant(&board.app, &package, Some(&other)).await.unwrap_err();
            assert!(refused.to_string().contains("doesn't name"), "{refused}");
            let granted = grant(&board.app, &package, None).await.unwrap();
            assert_eq!((granted.base.as_str(), &granted.repo), (base, &repo));
            let see = format!("/repos/{other}");
            let (status, _) = real.call("drive", Method::GET, &see, Value::Null).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            // Nor anywhere of its own.
            let fork = format!("/repos/{repo}/forks");
            let (status, _) = real.call("drive", Method::POST, &fork, json!({})).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "drive has a fork");

            // The primary branch takes nothing from drive, in any way.
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("work");
            clone(&granted, &dir);
            commit(&dir, "hello", "hello\n");
            let (went, said) = git(&dir, &["push", "origin", &format!("HEAD:{base}")]);
            assert!(!went, "{said}");
            let branch = granted.branch.as_str();
            let named = format!("{}-say-hello", package.key.to_lowercase());
            assert_eq!(branch, named);
            done(git(
                &dir,
                &["push", "-q", "origin", &format!("HEAD:refs/heads/{branch}")],
            ));
            let (handed, links) = board.hand_in(&package).await;
            let [pull, at] = &links[..] else {
                panic!("{links:?}")
            };
            assert_eq!(pull.target, format!("{repo}#1"));
            let tip = real.tip(&repo, branch).await;
            assert_eq!(at.target, format!("{repo}@{tip}"));
            let path = format!("/repos/{repo}/pulls/1");
            let seen = real.ok("boss", Method::GET, &path, Value::Null).await;
            assert_eq!(seen["user"]["login"], DRIVE);
            assert_eq!(seen["base"]["ref"], base);
            let title = text(&seen["title"]);
            assert_eq!(title, format!("{}: Say hello", package.key));
            let merge_it = format!("{path}/merge");
            let how = json!({"Do": "merge"});
            let (status, _) = real.call("drive", Method::POST, &merge_it, how).await;
            assert!(!status.is_success(), "drive merged its own");
            assert_eq!(real.tip(&repo, base).await, before, "{base} moved");

            // Others push there as they did.
            let file = format!("/repos/{repo}/contents/ann");
            let hers = json!({"content": "aGk=", "message": "hi", "branch": base});
            real.ok("ann", Method::POST, &file, hers).await;

            merge(&board.app, &handed, "ada").await.unwrap();
            // A second yes finds it merged.
            merge(&board.app, &handed, "ada").await.unwrap();
            let seen = real.ok("boss", Method::GET, &path, Value::Null).await;
            assert_eq!(seen["merged"], true);
            let tip = real.tip(&repo, base).await;
            let path = format!("/repos/{repo}/git/commits/{tip}");
            let seen = real.ok("boss", Method::GET, &path, Value::Null).await;
            let message = text(&seen["commit"]["message"]);
            assert!(message.contains("Accepted-by: ada"), "{message}");
            board.close(&package.key, Action::Accept).await;
            let see = format!("/repos/{repo}");
            let (status, _) = real.call("drive", Method::GET, &see, Value::Null).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "still in after the end");
        }
    }

    /// What drive writes on issues is its own account's, names the package,
    /// and goes only where the package says.
    #[tokio::test]
    async fn an_issue_is_by_drive_and_names_its_package() {
        let Some(real) = Real::find() else { return };
        let Some(board) = Board::new(&real).await else {
            return;
        };
        let org = org(&real).await;
        let repo = real.repo(&org, "site", "main").await;
        let other = real.repo(&org, "beside", "main").await;
        let package = board.taken(&repo, "Say hello.").await;
        let app = &board.app;
        let link = format!("{}/work?wp={}", app.settings.console_url, package.key);

        let made = file_issue(app, &package, None, "It's\nbroken", "Look: here.").await;
        let made = made.unwrap();
        assert_eq!(made.issue, format!("{repo}#1"));
        let at = format!("/repos/{repo}/issues/1");
        let seen = real.ok("boss", Method::GET, &at, Value::Null).await;
        assert_eq!(seen["user"]["login"], DRIVE);
        assert_eq!(seen["title"], "It's broken");
        assert_eq!(made.url, text(&seen["html_url"]));
        let body = text(&seen["body"]);
        assert!(
            body.starts_with("Look: here.") && body.contains(&link),
            "{body}"
        );

        // Someone else's, too.
        let hers = json!({"title": "hers"});
        let path = format!("/repos/{repo}/issues");
        real.ok("ann", Method::POST, &path, hers).await;
        let hers = format!("{repo}#2");
        let said = say_on_issue(app, &package, &hers, "Done.", false).await;
        assert_eq!(said.unwrap().issue, hers);
        let at = format!("/repos/{repo}/issues/2");
        let seen = real.ok("boss", Method::GET, &at, Value::Null).await;
        assert_eq!(
            (text(&seen["state"]), &seen["comments"]),
            ("open", &json!(1))
        );
        say_on_issue(app, &package, &hers, "Closed.", true)
            .await
            .unwrap();
        let seen = real.ok("boss", Method::GET, &at, Value::Null).await;
        assert_eq!(
            (text(&seen["state"]), text(&seen["user"]["login"])),
            ("closed", "ann")
        );
        let comments = format!("{at}/comments");
        let seen = real.ok("boss", Method::GET, &comments, Value::Null).await;
        for (said, words) in seen.as_array().unwrap().iter().zip(["Done.", "Closed."]) {
            assert_eq!(said["user"]["login"], DRIVE);
            let body = text(&said["body"]);
            assert!(body.starts_with(words) && body.contains(&link), "{body}");
        }

        // Nowhere the package doesn't name, and it says so.
        let there = file_issue(app, &package, Some(&other), "Hi", "").await;
        let why = there.unwrap_err().to_string();
        assert!(why.contains("doesn't name"), "{why}");
        let gone = say_on_issue(app, &package, &format!("{repo}#9"), "Hi", false).await;
        let why = gone.unwrap_err().to_string();
        assert!(why.contains("no issue 9"), "{why}");

        // The token is for issues alone.
        let file = format!("/repos/{repo}/contents/x");
        let new = json!({"content": "aGk=", "message": "hi", "branch": "x"});
        let (status, _) = real.call("issue", Method::POST, &file, new).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[test]
    fn a_check_that_fails_on_the_primary_branch_too_holds_nothing_up() {
        let of = |list: &[(&str, &str)]| {
            let list: Vec<Value> = list
                .iter()
                .map(|(name, status)| json!({"context": name, "status": status}))
                .collect();
            json!({"statuses": list})
        };
        let none = json!({});
        assert_eq!(against(&none, &none), None);
        let good = of(&[("ci / test (pull_request)", "success")]);
        assert_eq!(against(&good, &none), None);
        let bad = of(&[
            ("ci / test (pull_request)", "failure"),
            ("ci / lint (push)", "pending"),
        ]);
        let why = against(&bad, &none).unwrap();
        assert!(why.contains("fail") && why.contains("ci / test"), "{why}");
        // It fails there without this work: only the other one counts.
        let there = of(&[("ci / test (push)", "failure")]);
        let why = against(&bad, &there).unwrap();
        assert!(why.contains("still run: ci / lint."), "{why}");
        let there_too = of(&[("ci / test (push)", "error")]);
        let bad = of(&[("ci / test (pull_request)", "failure")]);
        assert_eq!(against(&bad, &there_too), None);
    }

    #[test]
    fn checks_that_never_turn_up_are_waited_for_ten_minutes() {
        let now = "2026-12-31T19:30:00Z".parse().unwrap();
        assert!(awaited(&json!("2026-12-31T19:29:00Z"), now));
        assert!(awaited(&json!("2026-12-31T20:21:00+01:00"), now));
        assert!(!awaited(&json!("2026-12-31T19:19:00Z"), now));
        // No time, no telling: it waits.
        assert!(awaited(&Value::Null, now));
    }

    /// The forge lists a push's checks a while after it: until then they
    /// aren't there, which isn't the same as passed.
    #[tokio::test]
    async fn checks_that_are_not_listed_yet_hold_the_merge_up() {
        let Some(real) = Real::find() else { return };
        let Some(board) = Board::new(&real).await else {
            return;
        };
        let org = org(&real).await;
        let repo = real.repo(&org, "site", "main").await;
        let package = board.taken(&repo, "Say hello.").await;
        let granted = grant(&board.app, &package, None).await.unwrap();
        let ask = || merge_approved(&board.app, &package, By::from(&board.drive));
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("work");
        clone(&granted, &dir);
        // Only for tags, so that the forge lists nothing for the branch.
        std::fs::create_dir_all(dir.join(".forgejo/workflows")).unwrap();
        let flow =
            "on: {push: {tags: ['*']}}\njobs: {test: {runs-on: none, steps: [{run: 'true'}]}}\n";
        commit(&dir, ".forgejo/workflows/ci.yaml", flow);
        let to = format!("HEAD:refs/heads/{}", granted.branch);
        done(git(&dir, &["push", "-q", "origin", &to]));
        let before = real.tip(&repo, "main").await;
        let held = ask().await.unwrap_err().to_string();
        assert!(held.contains("haven't started yet"), "{held}");
        assert_eq!(real.tip(&repo, "main").await, before, "main moved");

        let sha = real.tip(&repo, &granted.branch).await;
        let path = format!("/repos/{repo}/statuses/{sha}");
        let check = json!({"state": "success", "context": "ci / test (push)"});
        real.ok("boss", Method::POST, &path, check).await;
        assert_eq!(ask().await.unwrap(), [format!("{repo}#1")]);
    }

    /// On the strength of the approval alone: held up by its checks and by
    /// nobody, and more work after it goes the same way, in the same turn.
    #[tokio::test]
    async fn drive_has_its_work_merged_on_the_approval_once_checks_pass() {
        let Some(real) = Real::find() else { return };
        let Some(board) = Board::new(&real).await else {
            return;
        };
        let org = org(&real).await;
        let repo = real.repo(&org, "site", "main").await;
        let package = board.taken(&repo, "Say hello.").await;
        let granted = grant(&board.app, &package, None).await.unwrap();
        let ask = || merge_approved(&board.app, &package, By::from(&board.drive));
        // Nothing pushed, nothing to merge.
        assert!(ask().await.unwrap().is_empty());

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("work");
        clone(&granted, &dir);
        commit(&dir, "hello", "hello\n");
        let to = format!("HEAD:refs/heads/{}", granted.branch);
        done(git(&dir, &["push", "-q", "origin", &to]));
        let before = real.tip(&repo, "main").await;
        let path = format!(
            "/repos/{repo}/statuses/{}",
            real.tip(&repo, &granted.branch).await
        );
        for (state, says) in [("pending", "still run"), ("failure", "fail")] {
            let check = json!({"state": state, "context": "ci / test (pull_request)"});
            real.ok("boss", Method::POST, &path, check).await;
            let held = ask().await.unwrap_err().to_string();
            assert!(held.contains(says) && held.contains("ci / test"), "{held}");
        }
        assert_eq!(real.tip(&repo, "main").await, before, "main moved");
        let check = json!({"state": "success", "context": "ci / test (pull_request)"});
        real.ok("boss", Method::POST, &path, check).await;
        assert_eq!(ask().await.unwrap(), [format!("{repo}#1")]);
        let tip = real.tip(&repo, "main").await;
        let path = format!("/repos/{repo}/git/commits/{tip}");
        let seen = real.ok("boss", Method::GET, &path, Value::Null).await;
        let message = text(&seen["commit"]["message"]);
        let sha = format!("Approved-sha: {}", body_sha("Say hello."));
        assert!(message.contains(&sha), "{message}");
        assert!(ask().await.unwrap().is_empty(), "merged twice");

        // What it finds once that's live, on the same branch again.
        commit(&dir, "more", "more\n");
        done(git(&dir, &["push", "-q", "origin", &to]));
        assert_eq!(ask().await.unwrap(), [format!("{repo}#2")]);
        let store = &board.app.store;
        let log = store.work_package_events(&package.key).await.unwrap();
        let said = format!("Merged on its approval: {repo}#2");
        assert!(log.iter().any(|e| e.body == said), "{log:?}");

        // Handed in and accepted, there's nothing left to merge.
        let (handed, links) = board.hand_in(&package).await;
        assert!(links.is_empty(), "{links:?}");
        merge(&board.app, &handed, "ada").await.unwrap();
        board.close(&handed.key, Action::Accept).await;
        let path = format!("/repos/{repo}/branches/{}", granted.branch);
        let (status, _) = real.call("boss", Method::GET, &path, Value::Null).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "the branch is still there");
    }

    /// What can't be merged as it was handed in stays in review and says
    /// why; what a person sent back updates the same pull request.
    #[tokio::test]
    async fn only_what_was_handed_in_is_merged() {
        let Some(real) = Real::find() else { return };
        let Some(board) = Board::new(&real).await else {
            return;
        };
        let org = org(&real).await;
        let repo = real.repo(&org, "site", "main").await;
        // The owner's own rule, on a pattern, which stays as it is.
        let rules = format!("/repos/{repo}/branch_protections");
        let rule =
            json!({"rule_name": "m*", "enable_push": true, "block_on_outdated_branch": true});
        real.ok("boss", Method::POST, &rules, rule).await;
        let package = board.taken("", &format!("Say hello in {repo}.")).await;
        let none = grant(&board.app, &package, None).await.unwrap_err();
        assert!(none.to_string().contains("names no repository"), "{none}");
        let granted = grant(&board.app, &package, Some(&repo)).await.unwrap();
        let all = real.ok("boss", Method::GET, &rules, Value::Null).await;
        assert_eq!(all.as_array().unwrap().len(), 1, "{all}");
        assert_eq!(all[0]["block_on_outdated_branch"], true);
        assert_eq!(closed(&all[0]), (true, true));

        // Nothing pushed, nothing to review there.
        assert!(hand_in(&board.app, &package, &[]).await.unwrap().is_empty());
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("work");
        clone(&granted, &dir);
        commit(&dir, "README.md", "drive's\n");
        let to = format!("HEAD:refs/heads/{}", granted.branch);
        done(git(&dir, &["push", "-q", "origin", &to]));
        let (handed, links) = board.hand_in(&package).await;

        // It moved after it was handed in.
        commit(&dir, "more", "more\n");
        done(git(&dir, &["push", "-q", "origin", &to]));
        let moved = merge(&board.app, &handed, "ada").await.unwrap_err();
        assert!(moved.to_string().contains("has moved since"), "{moved}");

        // Sent back and handed in again: the same pull request.
        let notes = "and more".to_string();
        let store = &board.app.store;
        store
            .advance_work_package(&handed.key, &board.person, &Action::Reopen { notes })
            .await
            .unwrap();
        let again = store.next_work_package(&board.drive, "", &[], None).await;
        let (handed, relinked) = board.hand_in(&again.unwrap().unwrap()).await;
        assert_eq!(relinked[0], links[0]);

        // Someone else changed the same lines meanwhile.
        let file = format!("/repos/{repo}/contents/README.md");
        let old = real.ok("boss", Method::GET, &file, Value::Null).await;
        let hers = json!({"content": "YW5uJ3MK", "message": "hers", "sha": old["sha"],
                          "branch": "main"});
        real.ok("ann", Method::PUT, &file, hers).await;
        let clash = merge(&board.app, &handed, "ada").await.unwrap_err();
        assert!(
            clash.to_string().contains("doesn't merge into main"),
            "{clash}"
        );

        // Dropped, its pull request goes with it.
        let reason = "not now".to_string();
        board.close(&handed.key, Action::Drop { reason }).await;
        let path = format!("/repos/{repo}/pulls/1");
        let seen = real.ok("boss", Method::GET, &path, Value::Null).await;
        assert_eq!(
            (&seen["state"], &seen["merged"]),
            (&json!("closed"), &json!(false))
        );
    }

    /// The whole and its part, on branches that hold the same commits: both
    /// end merged, whichever is accepted first.
    #[tokio::test]
    async fn a_part_whose_work_is_in_the_whole_is_accepted_after_it() {
        let Some(real) = Real::find() else { return };
        let Some(board) = Board::new(&real).await else {
            return;
        };
        let org = org(&real).await;
        let repo = real.repo(&org, "site", "main").await;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("work");
        let mut handed = Vec::new();
        for file in ["part", "whole"] {
            let package = board.taken(&repo, file).await;
            let granted = grant(&board.app, &package, None).await.unwrap();
            if !dir.exists() {
                clone(&granted, &dir);
            }
            commit(&dir, file, file);
            let to = format!("HEAD:refs/heads/{}", granted.branch);
            done(git(&dir, &["push", "-q", "origin", &to]));
            handed.push(board.hand_in(&package).await.0);
        }
        let [part, whole] = &handed[..] else { panic!() };
        merge(&board.app, whole, "ada").await.unwrap();
        board.close(&whole.key, Action::Accept).await;
        // Its part is still there with the repository, so drive is too.
        let see = format!("/repos/{repo}");
        real.ok("drive", Method::GET, &see, Value::Null).await;
        merge(&board.app, part, "ada").await.unwrap();
        board.close(&part.key, Action::Accept).await;
        let (status, _) = real.call("drive", Method::GET, &see, Value::Null).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
