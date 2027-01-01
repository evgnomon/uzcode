// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Work packages, back to Forgejo, one way (#224, ADR-0005).
//!
//! When a package linked to Forgejo issues moves, each issue is told: it
//! carries a `work:<state>` label for every package linking it, and gets
//! one comment per transition naming the package (`WP-42`), its state and,
//! at `review` and `done`, the commits. That's all that goes out: pending
//! decisions, their options, updates and summaries stay on the package.
//!
//! Nothing comes back. The board never reads an issue's text or its
//! comments; the only thing read from Forgejo is which labels exist, so
//! the `work:*` ones can be put right.
//!
//! It runs as a resumable task (`reflect_work`, see `tasks.rs`), queued by
//! the routes after each write that may have moved a package or linked an
//! issue. The package's log is the outbox: `work_package_reflections`
//! keeps, per issue, the last transition a comment went out for, so a task
//! that stops half way (Forgejo down, the instance restarted) says only
//! what's left when it runs again, and two tasks for the same package
//! never both say it: one holds the package's advisory lock while it
//! writes, the other waits its turn. An issue linked to a package that has
//! moved before gets one comment, for where the package is now.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::App;
use crate::tasks::{self, Next, TaskContext};
use crate::work::{Event, Link, LinkKind, State, WorkPackage, package_id};

/// The task kind, and the one state it waits in.
pub const REFLECT_WORK: &str = "reflect_work";
pub const PENDING: &str = "pending";

/// The first key of the advisory lock a package's reflection holds; the
/// second is the package's id.
const LOCK_CLASS: i32 = 0x5750_0224;

/// The label a package in `state` puts on its issues.
pub fn label(state: State) -> String {
    format!("work:{}", state.as_str())
}

/// The label's colour, the board's order from grey to green.
fn color(state: State) -> &'static str {
    match state {
        State::Proposal => "#c5c8cc",
        State::Backlog => "#5b9bd5",
        State::InProgress => "#f2c94c",
        State::Parked => "#f2994a",
        State::Review => "#9b51e0",
        State::Done => "#27ae60",
        State::Dropped => "#6c757d",
    }
}

fn description(state: State) -> String {
    format!(
        "A work package linking this issue is {} (set by uz work)",
        state.as_str().replace('_', " ")
    )
}

/// `owner/name#N`, split.
fn issue_of(target: &str) -> Option<(&str, u64)> {
    let (repo, n) = target.split_once('#')?;
    Some((repo, n.parse().ok()?))
}

/// The comment an issue gets for `event`, a move of `package`, whose
/// commits are `commits` (`owner/name@sha`). `board` is where the console
/// shows the package, and `forge` Forgejo's address.
pub fn comment(
    package: &WorkPackage,
    event: &Event,
    commits: &[&str],
    board: &str,
    forge: &str,
) -> String {
    let to = event.to_state.unwrap_or(package.state);
    let title = package.title.replace(['\r', '\n'], " ");
    let mut text = format!(
        "[**{key}**]({board}/work?wp={key}) is `{to}` now",
        key = package.key,
        to = to.as_str(),
    );
    if let Some(from) = event.from_state {
        text.push_str(&format!(" (was `{}`)", from.as_str()));
    }
    text.push_str(&format!(": {title}\n"));
    if matches!(to, State::Review | State::Done) && !commits.is_empty() {
        text.push_str("\nCommits:\n");
        for commit in commits {
            let Some((repo, sha)) = commit.split_once('@') else {
                continue;
            };
            let short = &sha[..sha.len().min(10)];
            text.push_str(&format!(
                "- [{repo}@{short}]({forge}/{repo}/commit/{sha})\n"
            ));
        }
    }
    text.push_str(
        "\n<sub>Status from the work package, one way: what's decided about it is on the \
         package, and replies here don't reach it.</sub>\n",
    );
    text
}

/// A label as Forgejo lists it.
#[derive(Debug, Clone, Deserialize)]
struct Label {
    id: i64,
    name: String,
}

/// Forgejo, as the API talks to it: with the token of the account that
/// labels and comments.
pub struct Forge<'a> {
    http: &'a reqwest::Client,
    url: &'a str,
    token: &'a str,
}

/// A call Forgejo refused for good: the issue isn't there, or the account
/// may not touch it. Retrying won't help until someone changes that.
#[derive(Debug, thiserror::Error)]
#[error("{what}")]
pub(crate) struct Refused {
    pub status: StatusCode,
    /// Forgejo's own words.
    pub said: String,
    what: String,
}

/// How many labels a page holds: Forgejo's most.
const PAGE: usize = 50;

impl<'a> Forge<'a> {
    /// The forge, when the API is told where it is and how to sign in.
    pub fn of(app: &'a App) -> Option<Self> {
        Some(Self {
            http: &app.http,
            url: app.settings.forgejo_url.as_deref()?,
            token: app.settings.forgejo_token.as_deref()?,
        })
    }

    /// The forge, signed in to with another account's `token`.
    pub(crate) fn with(app: &'a App, token: &'a str) -> Option<Self> {
        Some(Self {
            http: &app.http,
            url: app.settings.forgejo_url.as_deref()?,
            token,
        })
    }

    pub(crate) async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value> {
        let url = format!("{}/api/v1{path}", self.url);
        let mut request = self
            .http
            .request(method.clone(), &url)
            .header("authorization", format!("token {}", self.token))
            .header("accept", "application/json");
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .with_context(|| format!("{method} {url}"))?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if !status.is_success() {
            let said = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v["message"].as_str().map(str::to_string));
            let text: String = text.chars().take(300).collect();
            let what = format!("{method} {url}: {status} {text}");
            return Err(
                if status.is_client_error() && status != StatusCode::TOO_MANY_REQUESTS {
                    Refused {
                        status,
                        said: said.unwrap_or(text),
                        what,
                    }
                    .into()
                } else {
                    anyhow!(what)
                },
            );
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).with_context(|| format!("{method} {url} answered {text:?}"))
    }

    async fn repo_labels(&self, repo: &str) -> Result<Vec<Label>> {
        let mut labels = Vec::new();
        for page in 1.. {
            let path = format!("/repos/{repo}/labels?limit={PAGE}&page={page}");
            let got: Vec<Label> =
                serde_json::from_value(self.call(Method::GET, &path, None).await?)
                    .context("Forgejo's labels")?;
            let last = got.len() < PAGE;
            labels.extend(got);
            if last {
                break;
            }
        }
        Ok(labels)
    }

    async fn issue_labels(&self, repo: &str, n: u64) -> Result<Vec<Label>> {
        let path = format!("/repos/{repo}/issues/{n}/labels");
        serde_json::from_value(self.call(Method::GET, &path, None).await?)
            .context("Forgejo's issue labels")
    }
}

/// What a reflection came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Reflected {
    /// Every issue is told all there is, or refused for good.
    Done,
    /// Another reflection of the package holds its lock: try again later.
    Busy,
}

/// Tell every issue `key` links to what it hasn't been told yet, and put
/// their `work:*` labels right.
pub async fn reflect(app: &App, forge: &Forge<'_>, key: &str) -> Result<Reflected> {
    let package = app.store.work_package(key).await?;
    let links = app.store.work_package_links(key).await?;
    let issues: Vec<&Link> = links
        .iter()
        .filter(|l| l.kind == LinkKind::ForgejoIssue)
        .collect();
    if issues.is_empty() {
        return Ok(Reflected::Done);
    }
    let pool = app.store.work_pool().await?;
    // A connection of its own holds the lock: it goes back to the pool
    // unlocked, or closes (and the lock with it) if unlocking fails.
    let mut lock = pool.acquire().await?;
    let id = package.id as i32;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1, $2)")
        .bind(LOCK_CLASS)
        .bind(id)
        .fetch_one(&mut *lock)
        .await?;
    if !locked {
        return Ok(Reflected::Busy);
    }
    let result = reflect_locked(app, forge, &package, &links, &issues).await;
    let unlocked = sqlx::query("SELECT pg_advisory_unlock($1, $2)")
        .bind(LOCK_CLASS)
        .bind(id)
        .execute(&mut *lock)
        .await;
    if unlocked.is_err() {
        lock.detach();
    }
    result.map(|()| Reflected::Done)
}

async fn reflect_locked(
    app: &App,
    forge: &Forge<'_>,
    package: &WorkPackage,
    links: &[Link],
    issues: &[&Link],
) -> Result<()> {
    let pool = app.store.work_pool().await?;
    let moves: Vec<Event> = app
        .store
        .work_package_events(&package.key)
        .await?
        .into_iter()
        .filter(|e| e.to_state.is_some())
        .collect();
    let commits: Vec<&str> = links
        .iter()
        .filter(|l| l.kind == LinkKind::Commit)
        .map(|l| l.target.as_str())
        .collect();
    let mut repo_labels: HashMap<String, Vec<Label>> = HashMap::new();
    for issue in issues {
        let Some((repo, n)) = issue_of(&issue.target) else {
            continue;
        };
        let told: Option<i64> = sqlx::query_scalar(
            "SELECT event_id FROM work_package_reflections WHERE package_id = $1 AND issue = $2",
        )
        .bind(package.id)
        .bind(&issue.target)
        .fetch_optional(&pool)
        .await?;
        // A newly linked issue hears where the package is, not its past.
        let untold: Vec<&Event> = match told {
            Some(told) => moves.iter().filter(|e| e.id > told).collect(),
            None => moves.last().into_iter().collect(),
        };
        let reflected = async {
            for event in untold {
                let body = comment(
                    package,
                    event,
                    &commits,
                    &app.settings.console_url,
                    forge.url,
                );
                let path = format!("/repos/{repo}/issues/{n}/comments");
                forge
                    .call(Method::POST, &path, Some(&json!({"body": body})))
                    .await?;
                sqlx::query(
                    "INSERT INTO work_package_reflections (package_id, issue, event_id, reflected_at)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT (package_id, issue)
                     DO UPDATE SET event_id = EXCLUDED.event_id, reflected_at = EXCLUDED.reflected_at",
                )
                .bind(package.id)
                .bind(&issue.target)
                .bind(event.id)
                .bind(Utc::now())
                .execute(&pool)
                .await?;
            }
            put_labels(app, forge, repo, n, &issue.target, &mut repo_labels).await
        };
        match reflected.await {
            Ok(()) => {}
            Err(err) if err.is::<Refused>() => {
                // Its place is kept: once the account may write there, the
                // next move of the package says all that's left.
                tracing::warn!("{}: {} refused: {err:#}", package.key, issue.target);
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// The issue's `work:*` labels made the states of the packages linking it:
/// one each, no others; labels that aren't `work:*` stay as they are.
async fn put_labels(
    app: &App,
    forge: &Forge<'_>,
    repo: &str,
    n: u64,
    target: &str,
    repo_labels: &mut HashMap<String, Vec<Label>>,
) -> Result<()> {
    let pool = app.store.work_pool().await?;
    let states: Vec<State> = sqlx::query_scalar(
        "SELECT DISTINCT p.state FROM work_package_links l
         JOIN work_packages p ON p.id = l.package_id
         WHERE l.kind = 'forgejo_issue' AND l.target = $1",
    )
    .bind(target)
    .fetch_all(&pool)
    .await?;
    let want: BTreeSet<String> = states.iter().map(|s| label(*s)).collect();
    let has = forge.issue_labels(repo, n).await?;
    for gone in has
        .iter()
        .filter(|l| l.name.starts_with("work:") && !want.contains(&l.name))
    {
        let path = format!("/repos/{repo}/issues/{n}/labels/{}", gone.id);
        forge.call(Method::DELETE, &path, None).await?;
    }
    let mut add = Vec::new();
    for state in states {
        let name = label(state);
        if has.iter().any(|l| l.name == name) {
            continue;
        }
        if !repo_labels.contains_key(repo) {
            let labels = forge.repo_labels(repo).await?;
            repo_labels.insert(repo.to_string(), labels);
        }
        let known = repo_labels.get_mut(repo).expect("just fetched");
        let id = match known.iter().find(|l| l.name == name) {
            Some(l) => l.id,
            None => {
                let made = json!({
                    "name": name,
                    "color": color(state),
                    "description": description(state),
                });
                let path = format!("/repos/{repo}/labels");
                let made: Label =
                    serde_json::from_value(forge.call(Method::POST, &path, Some(&made)).await?)
                        .context("the label Forgejo made")?;
                known.push(made.clone());
                made.id
            }
        };
        add.push(id);
    }
    if !add.is_empty() {
        let path = format!("/repos/{repo}/issues/{n}/labels");
        forge
            .call(Method::POST, &path, Some(&json!({"labels": add})))
            .await?;
    }
    Ok(())
}

/// The task's one step.
pub async fn step(app: &App, ctx: &TaskContext) -> Result<Next> {
    let key = ctx.payload["key"]
        .as_str()
        .ok_or_else(|| anyhow!("a reflect_work task names its package"))?;
    // Turned off since it was queued: there's no one to tell.
    let Some(forge) = Forge::of(app) else {
        return Ok(Next::Done);
    };
    Ok(match reflect(app, &forge, key).await? {
        Reflected::Done => Next::Done,
        Reflected::Busy => Next::Park {
            state: PENDING,
            payload: ctx.payload.clone(),
        },
    })
}

/// After `actor` moved `key` or linked it to an issue: a task telling its
/// issues, started right away and carried on by the sweep. The write it
/// follows is made already, so a task that can't be made is a warning,
/// not the request's failure; the package's next move says what this one
/// didn't.
pub async fn queue(app: &Arc<App>, actor: &Uuid, key: &str) {
    if Forge::of(app).is_none() {
        return;
    }
    let Some(id) = package_id(key) else {
        return;
    };
    let key = format!("WP-{id}");
    let queued = async {
        let links = app.store.work_package_links(&key).await?;
        if !links.iter().any(|l| l.kind == LinkKind::ForgejoIssue) {
            return Ok(None);
        }
        tasks::create_task(
            app,
            actor,
            REFLECT_WORK,
            PENDING,
            json!({"work_package": key}),
            json!({"key": key}),
        )
        .await
        .map(Some)
    };
    match queued.await {
        Ok(Some(task)) => {
            let app = Arc::clone(app);
            tokio::spawn(async move {
                if let Err(err) = tasks::advance(&app, &task.assignee, &task.id).await {
                    tracing::warn!("Reflecting {key} onto its issues: {err:#}");
                }
            });
        }
        Ok(None) => {}
        Err(err) => tracing::warn!("Couldn't queue reflecting {key} onto its issues: {err:#}"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use axum::Json;
    use axum::Router;
    use axum::extract::{Path, State as Axum};
    use axum::http::{HeaderMap, StatusCode as Http};
    use axum::routing::{delete, get, post};

    use super::*;
    use crate::work::{Action, NewPackage, body_sha};

    /// A Forgejo with one repo, `uzcode/uzcode`, as far as labels and
    /// comments go.
    #[derive(Default)]
    struct Mock {
        labels: Vec<(i64, String)>,
        issue_labels: HashMap<u64, Vec<i64>>,
        comments: Vec<(u64, String)>,
    }

    type Shared = Arc<Mutex<Mock>>;

    fn authorized(headers: &HeaderMap) -> Result<(), Http> {
        match headers.get("authorization").and_then(|v| v.to_str().ok()) {
            Some("token sekret") => Ok(()),
            _ => Err(Http::UNAUTHORIZED),
        }
    }

    fn label_json(mock: &Mock, id: i64) -> Value {
        let name = &mock.labels.iter().find(|l| l.0 == id).unwrap().1;
        json!({"id": id, "name": name, "color": "ffffff"})
    }

    async fn forge() -> (String, Shared) {
        let shared: Shared = Arc::default();
        shared.lock().unwrap().labels.push((1, "bug".into()));
        shared.lock().unwrap().issue_labels.insert(7, vec![1]);
        type Issue = Path<(String, String, u64)>;
        let app = Router::new()
            .route(
                "/api/v1/repos/{o}/{r}/labels",
                get(|Axum(s): Axum<Shared>, h: HeaderMap| async move {
                    authorized(&h)?;
                    let m = s.lock().unwrap();
                    let all: Vec<Value> = m.labels.iter().map(|l| label_json(&m, l.0)).collect();
                    Ok::<_, Http>(Json(json!(all)))
                })
                .post(
                    |Axum(s): Axum<Shared>, h: HeaderMap, Json(b): Json<Value>| async move {
                        authorized(&h)?;
                        let mut m = s.lock().unwrap();
                        let id = m.labels.len() as i64 + 1;
                        m.labels.push((id, b["name"].as_str().unwrap().into()));
                        Ok::<_, Http>((Http::CREATED, Json(label_json(&m, id))))
                    },
                ),
            )
            .route(
                "/api/v1/repos/{o}/{r}/issues/{n}/labels",
                get(
                    |Axum(s): Axum<Shared>, h: HeaderMap, Path((_, _, n)): Issue| async move {
                        authorized(&h)?;
                        let m = s.lock().unwrap();
                        let ids = m.issue_labels.get(&n).cloned().unwrap_or_default();
                        let all: Vec<Value> = ids.iter().map(|id| label_json(&m, *id)).collect();
                        Ok::<_, Http>(Json(json!(all)))
                    },
                )
                .post(
                    |Axum(s): Axum<Shared>,
                     h: HeaderMap,
                     Path((_, _, n)): Issue,
                     Json(b): Json<Value>| async move {
                        authorized(&h)?;
                        let mut m = s.lock().unwrap();
                        let ids: Vec<i64> = serde_json::from_value(b["labels"].clone()).unwrap();
                        m.issue_labels.entry(n).or_default().extend(ids);
                        Ok::<_, Http>(Json(json!([])))
                    },
                ),
            )
            .route(
                "/api/v1/repos/{o}/{r}/issues/{n}/labels/{id}",
                delete(
                    |Axum(s): Axum<Shared>,
                     h: HeaderMap,
                     Path((_, _, n, id)): Path<(String, String, u64, i64)>| async move {
                        authorized(&h)?;
                        let mut m = s.lock().unwrap();
                        m.issue_labels.entry(n).or_default().retain(|l| *l != id);
                        Ok::<_, Http>(Http::NO_CONTENT)
                    },
                ),
            )
            .route(
                "/api/v1/repos/{o}/{r}/issues/{n}/comments",
                post(
                    |Axum(s): Axum<Shared>,
                     h: HeaderMap,
                     Path((_, _, n)): Issue,
                     Json(b): Json<Value>| async move {
                        authorized(&h)?;
                        if n == 404 {
                            return Err(Http::NOT_FOUND);
                        }
                        let mut m = s.lock().unwrap();
                        m.comments.push((n, b["body"].as_str().unwrap().into()));
                        Ok::<_, Http>((Http::CREATED, Json(json!({"id": m.comments.len()}))))
                    },
                ),
            )
            .with_state(shared.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (url, shared)
    }

    fn labels_of(mock: &Shared, n: u64) -> BTreeSet<String> {
        let m = mock.lock().unwrap();
        m.issue_labels[&n]
            .iter()
            .map(|id| m.labels.iter().find(|l| l.0 == *id).unwrap().1.clone())
            .collect()
    }

    fn comments_on(mock: &Shared, n: u64) -> Vec<String> {
        let m = mock.lock().unwrap();
        m.comments
            .iter()
            .filter(|c| c.0 == n)
            .map(|c| c.1.clone())
            .collect()
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_comment_names_the_package_its_state_and_at_the_end_its_commits() {
        let now = Utc::now();
        let package = WorkPackage {
            id: 42,
            key: "WP-42".into(),
            title: "Reflect\nstatus".into(),
            auto_title: false,
            body: "the body stays on the package".into(),
            repo: Some("uzcode/uzcode".into()),
            branch: None,
            needs: Vec::new(),
            held_until: None,
            held_for: None,
            state: State::Done,
            priority: 0,
            created_by: Uuid::nil(),
            approved_by: None,
            approved_at: None,
            approved_sha: None,
            drafted_with: None,
            project: None,
            part_of: None,
            worker: None,
            asked_ahead: false,
            alive_at: None,
            silent: false,
            budget_ms: Some(1),
            budget_tokens: None,
            used_ms: 0,
            used_tokens: 0,
            left_ms: Some(1),
            left_tokens: None,
            over_budget: None,
            created_at: now,
            updated_at: now,
        };
        let event = |kind, from, to: State| Event {
            id: 1,
            package_id: 42,
            kind,
            actor: Uuid::nil(),
            body: "a question or a summary, which stays on the package".into(),
            options: Some(vec!["an option".into()]),
            from_state: from,
            to_state: Some(to),
            worker: None,
            via: None,
            at: now,
        };
        let commits = ["uzcode/uzcode@0123456789abcdef"];
        let (board, forge) = ("https://uzcode.ai", "https://git.clusterlean.com");
        let review = comment(
            &package,
            &event(
                crate::work::EventKind::Summary,
                Some(State::InProgress),
                State::Review,
            ),
            &commits,
            board,
            forge,
        );
        assert!(review.starts_with(
            "[**WP-42**](https://uzcode.ai/work?wp=WP-42) is `review` now (was `in_progress`): \
             Reflect status\n"
        ));
        assert!(review.contains(
            "- [uzcode/uzcode@0123456789](https://git.clusterlean.com/uzcode/uzcode/commit/\
             0123456789abcdef)"
        ));
        assert!(!review.contains("summary") && !review.contains("option"));
        assert!(!review.contains("the body"));
        let parked = comment(
            &package,
            &event(
                crate::work::EventKind::Decision,
                Some(State::InProgress),
                State::Parked,
            ),
            &commits,
            board,
            forge,
        );
        assert!(parked.contains("is `parked` now"));
        assert!(!parked.contains("Commits") && !parked.contains("question"));
        let made = comment(
            &package,
            &event(crate::work::EventKind::Transition, None, State::Proposal),
            &[],
            board,
            forge,
        );
        assert!(made.contains("is `proposal` now: "));
    }

    /// A package walked from proposal to done tells its issue each move
    /// once, with the commits at the end, and keeps one `work:*` label on
    /// it per package linking it; a second issue linked late hears only
    /// where the package is; an issue Forgejo refuses doesn't stop the rest.
    #[tokio::test]
    async fn a_package_tells_its_issues_each_move_once() {
        let (url, mock) = forge().await;
        let Some(t) = crate::testing::app(|s| {
            s.forgejo_url = Some(url.clone());
            s.forgejo_token = Some("sekret".into());
        })
        .await
        else {
            return;
        };
        let (app, store) = (&t.app, &t.app.store);
        let forge = Forge::of(app).unwrap();
        let (person, drive) = (Uuid::new_v4(), Uuid::new_v4());
        let new = NewPackage {
            title: "reflect status",
            body: "do it",
            repo: "uzcode/uzcode",
            ..NewPackage::default()
        };
        let package = store.create_work_package(&person, new).await.unwrap();
        let key = package.key.as_str();
        let issue = |n: u64| Link::new(LinkKind::ForgejoIssue, &format!("uzcode/uzcode#{n}"), None);
        store
            .link_work_package(key, &person, &issue(7).unwrap())
            .await
            .unwrap();
        store
            .link_work_package(key, &person, &issue(404).unwrap())
            .await
            .unwrap();
        assert_eq!(reflect(app, &forge, key).await.unwrap(), Reflected::Done);
        assert_eq!(labels_of(&mock, 7), set(&["bug", "work:proposal"]));
        assert_eq!(comments_on(&mock, 7).len(), 1);

        let sha = body_sha("do it");
        store
            .advance_work_package(
                key,
                &person,
                &Action::Approve {
                    sha,
                    parts: Default::default(),
                },
            )
            .await
            .unwrap();
        store
            .next_work_package(&drive, "", &[], None)
            .await
            .unwrap()
            .unwrap();
        reflect(app, &forge, key).await.unwrap();
        let comments = comments_on(&mock, 7);
        assert_eq!(comments.len(), 3, "{comments:#?}");
        assert!(comments[1].contains("is `backlog` now (was `proposal`)"));
        assert!(comments[2].contains("is `in_progress` now (was `backlog`)"));
        assert_eq!(labels_of(&mock, 7), set(&["bug", "work:in_progress"]));

        let park = Action::Park {
            question: "which way?".into(),
            options: vec!["left".into(), "right".into()],
        };
        store
            .advance_work_package(key, &drive, &park)
            .await
            .unwrap();
        let answer = Action::Answer {
            answer: "left".into(),
        };
        store
            .advance_work_package(key, &person, &answer)
            .await
            .unwrap();
        store
            .next_work_package(&drive, "", &[], None)
            .await
            .unwrap()
            .unwrap();
        let commit = Link::new(LinkKind::Commit, "uzcode/uzcode@abcdef0123456789", None).unwrap();
        store
            .review_work_package(key, &drive, "made it", &[commit])
            .await
            .unwrap();
        reflect(app, &forge, key).await.unwrap();
        let comments = comments_on(&mock, 7);
        assert_eq!(comments.len(), 7, "{comments:#?}");
        assert!(comments[3].contains("is `parked` now"));
        assert!(comments[6].contains("is `review` now"));
        assert!(comments[6].contains("/uzcode/uzcode/commit/abcdef0123456789"));
        let all = comments.join("\n");
        for kept in ["which way", "left", "right", "made it", "do it"] {
            assert!(!all.contains(kept), "{kept:?} went out to the issue");
        }

        store
            .advance_work_package(key, &person, &Action::Accept)
            .await
            .unwrap();
        store
            .link_work_package(key, &person, &issue(8).unwrap())
            .await
            .unwrap();
        reflect(app, &forge, key).await.unwrap();
        let comments = comments_on(&mock, 7);
        assert_eq!(comments.len(), 8);
        assert!(comments[7].contains("is `done` now (was `review`)"));
        assert!(comments[7].contains("commit/abcdef0123456789"));
        assert_eq!(labels_of(&mock, 7), set(&["bug", "work:done"]));
        let late = comments_on(&mock, 8);
        assert_eq!(late.len(), 1, "{late:#?}");
        assert!(late[0].contains("is `done` now"));

        // Nothing new, nothing said.
        reflect(app, &forge, key).await.unwrap();
        assert_eq!(comments_on(&mock, 7).len(), 8);
        assert_eq!(comments_on(&mock, 8).len(), 1);
        // Labels are made once per repo.
        let made = mock.lock().unwrap().labels.len();
        assert_eq!(
            made,
            1 + 4,
            "bug, and the four states it was in when reflected"
        );

        // Two packages on one issue: a label each.
        let other = store
            .create_work_package(
                &person,
                NewPackage {
                    title: "more",
                    ..new
                },
            )
            .await
            .unwrap();
        store
            .link_work_package(&other.key, &person, &issue(7).unwrap())
            .await
            .unwrap();
        reflect(app, &forge, &other.key).await.unwrap();
        assert_eq!(
            labels_of(&mock, 7),
            set(&["bug", "work:done", "work:proposal"])
        );
    }

    /// A move through the routes' `queue` reaches the issue by the task
    /// engine, and a second reflection of the same package waits its turn.
    #[tokio::test]
    async fn moves_are_queued_as_tasks() {
        let (url, mock) = forge().await;
        let Some(t) = crate::testing::app(|s| {
            s.forgejo_url = Some(url.clone());
            s.forgejo_token = Some("sekret".into());
        })
        .await
        else {
            return;
        };
        let (app, store) = (&t.app, &t.app.store);
        let person = Uuid::new_v4();
        let new = NewPackage {
            title: "queued",
            body: "",
            repo: "uzcode/uzcode",
            ..NewPackage::default()
        };
        let package = store.create_work_package(&person, new).await.unwrap();
        // No issue, no task.
        queue(app, &person, &package.key).await;
        assert!(store.list_tasks("test").await.unwrap().is_empty());

        let issue = Link::new(LinkKind::ForgejoIssue, "uzcode/uzcode#7", None).unwrap();
        store
            .link_work_package(&package.key, &person, &issue)
            .await
            .unwrap();

        // Someone else holds the package's lock: the task waits.
        let pool = store.work_pool().await.unwrap();
        let mut held = pool.acquire().await.unwrap();
        sqlx::query("SELECT pg_advisory_lock($1, $2)")
            .bind(LOCK_CLASS)
            .bind(package.id as i32)
            .execute(&mut *held)
            .await
            .unwrap();
        queue(app, &person, &package.key.to_lowercase()).await;
        tasks::sweep(app).await.unwrap();
        let waiting = store.list_tasks("test").await.unwrap();
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].kind, REFLECT_WORK);
        assert_eq!(waiting[0].user_id, person);
        assert!(comments_on(&mock, 7).is_empty());

        sqlx::query("SELECT pg_advisory_unlock($1, $2)")
            .bind(LOCK_CLASS)
            .bind(package.id as i32)
            .execute(&mut *held)
            .await
            .unwrap();
        // The run queue started may still be going; the sweep finishes it.
        for _ in 0..100 {
            tasks::sweep(app).await.unwrap();
            if store.list_tasks("test").await.unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(store.list_tasks("test").await.unwrap().is_empty());
        assert_eq!(comments_on(&mock, 7).len(), 1);
        assert_eq!(labels_of(&mock, 7), set(&["bug", "work:proposal"]));
    }
}
