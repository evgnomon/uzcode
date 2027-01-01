// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Work packages, back to Forgejo, one way (#224, ADR-0005).
//!
//! An issue carries a `work:<state>` label for every package linking it.
//! That's all that goes out, and never as a comment: Forgejo mails each one
//! to everyone watching the repository, and a label to nobody. Who has to
//! hear of a package is told by `work_mail`; its moves, pending decisions,
//! commits and summaries stay on the package.
//!
//! Nothing comes back. The board never reads an issue's text or its
//! comments; the only thing read from Forgejo is which labels exist, so
//! the `work:*` ones can be put right.
//!
//! It runs as a resumable task (`reflect_work`, see `tasks.rs`), queued by
//! the routes after each write that may have moved a package or linked an
//! issue. It puts the labels to what the packages are now, so a task that
//! stops half way (Forgejo down, the instance restarted) does what's left
//! when it runs again. Two tasks for the same package take turns: one holds
//! the package's advisory lock while it writes.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::App;
use crate::environment::EnvironmentId;
use crate::tasks::{self, Next, TaskContext};
use crate::work::{Link, LinkKind, State, package_id};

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

/// A label as Forgejo lists it.
#[derive(Debug, Clone, Deserialize)]
struct Label {
    id: i64,
    name: String,
}

/// Forgejo, as the API talks to it: with the token of the account that
/// labels.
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
    /// Every issue has its labels, or refused them for good.
    Done,
    /// Another reflection of the package holds its lock: try again later.
    Busy,
}

/// Put the `work:*` labels of every issue `key` links to right.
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
    let result = reflect_locked(app, forge, key, &issues).await;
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

async fn reflect_locked(app: &App, forge: &Forge<'_>, key: &str, issues: &[&Link]) -> Result<()> {
    let mut repo_labels: HashMap<String, Vec<Label>> = HashMap::new();
    for issue in issues {
        let Some((repo, n)) = issue_of(&issue.target) else {
            continue;
        };
        match put_labels(app, forge, repo, n, &issue.target, &mut repo_labels).await {
            Ok(()) => {}
            Err(err) if err.is::<Refused>() => {
                // Once the account may write there, the package's next move
                // puts it right.
                tracing::warn!("{key}: {} refused: {err:#}", issue.target);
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

/// After `actor` moved `key` or linked it to an issue: a task labelling
/// its issues, started right away and carried on by the sweep. The write it
/// follows is made already, so a task that can't be made is a warning,
/// not the request's failure; the package's next move puts the labels
/// right.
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
            &EnvironmentId::first_of(actor),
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
        /// How many comments it got, on any issue.
        comments: usize,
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
                        if n == 404 {
                            return Err(Http::NOT_FOUND);
                        }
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
                post(|Axum(s): Axum<Shared>| async move {
                    s.lock().unwrap().comments += 1;
                    (Http::CREATED, Json(json!({"id": 1})))
                }),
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

    fn comments(mock: &Shared) -> usize {
        mock.lock().unwrap().comments
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// A package walked from proposal to done keeps one `work:*` label on
    /// its issue per package linking it, and never comments there: each
    /// comment is a mail to everyone watching. An issue Forgejo refuses
    /// doesn't stop the rest.
    #[tokio::test]
    async fn a_package_labels_its_issues_and_never_comments() {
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
            .link_work_package(key, &person, &issue(404).unwrap())
            .await
            .unwrap();
        store
            .link_work_package(key, &person, &issue(7).unwrap())
            .await
            .unwrap();
        assert_eq!(reflect(app, &forge, key).await.unwrap(), Reflected::Done);
        assert_eq!(labels_of(&mock, 7), set(&["bug", "work:proposal"]));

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
        assert_eq!(labels_of(&mock, 7), set(&["bug", "work:review"]));

        store
            .advance_work_package(key, &person, &Action::Accept)
            .await
            .unwrap();
        store
            .link_work_package(key, &person, &issue(8).unwrap())
            .await
            .unwrap();
        reflect(app, &forge, key).await.unwrap();
        assert_eq!(labels_of(&mock, 7), set(&["bug", "work:done"]));
        assert_eq!(labels_of(&mock, 8), set(&["work:done"]));

        // Nothing new, nothing changes.
        reflect(app, &forge, key).await.unwrap();
        assert_eq!(labels_of(&mock, 7), set(&["bug", "work:done"]));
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
        assert_eq!(comments(&mock), 0);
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
        assert_eq!(waiting[0].environment_id, EnvironmentId::first_of(&person));
        assert_eq!(labels_of(&mock, 7), set(&["bug"]));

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
        assert_eq!(labels_of(&mock, 7), set(&["bug", "work:proposal"]));
        assert_eq!(comments(&mock), 0);
    }
}
