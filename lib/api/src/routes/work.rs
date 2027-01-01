// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! /work: work packages, drive's control plane (ADR-0005).
//!
//! Each route names the one `work.*` permission it needs (ADR-0003), so
//! who may make which move is decided before the handler runs; the store
//! (`crate::work`) refuses the moves nobody may make, with a 409. Every
//! write names its caller in the package's log, in the same transaction
//! as the change.
//!
//! - reading the board and a package's log and links: `work.read`;
//! - proposing and editing, linking, and putting a package in a project or
//!   under another (`crate::work::projects`): `work.propose`;
//! - approving (with the sha256 of the body the approver was shown, and of
//!   each part's that goes with it; the log says where from, a package
//!   with no text is refused) and dropping: `work.approve`; the priority,
//!   what an approved package needs, the time a package waits for, its
//!   budget, and what a day may use (`crate::work::budgets`): `work.plan`;
//! - which builds of a primary branch the board watches, and what the
//!   package it makes of a failed one says (`crate::work::watch`):
//!   `work.read`; having it watch one, which approves those packages ahead,
//!   or leave it alone: `work.approve`;
//! - taking the next package the caller has all the needs of
//!   (`crate::work::needs`), handing it back when it turns out to lack one
//!   or can only go on after a set time (`crate::work::hold`), parking (one in progress, or a coming one
//!   from the backlog), handing in for review, writing updates, giving the
//!   package in progress a better title and
//!   proposing what its triage and review found missing, under its own
//!   name, putting waiting proposals in plain words and in their projects,
//!   and attaching each turn's session and the commits it pushed
//!   (#229), saying what its turn has used so far, and parking the package
//!   that's past its budget: `work.run`, drive's own; reading a session back, and what the
//!   sessions took (`/work/stats`, and on each package): `work.read`;
//!   Several uz may run as drive at a time, each naming itself in
//!   `X-Uz-Worker`: the package says which one took it, and while it's in
//!   progress only that one parks it, titles it or hands it in (a 409 for
//!   any other);
//! - pushing as drive's own forge account (`crate::work_forge`): whether
//!   there is one, and for the package a uz is on, being let into a
//!   repository it names, and having its work merged on its approval, once
//!   the checks pass: `work.run`. Handing in opens the pull requests that
//!   aren't yet, and accepting merges those still open first: one that
//!   can't be merged is a 409, and the package stays in review;
//! - handing in a document of the package a uz is on, its text with the
//!   images and files it names (`crate::work::documents`): `work.run`;
//!   reading one, and each of its files: `work.read`, as the package itself;
//! - answering a parked decision (one drive asked ahead, from the backlog,
//!   sends the package back to be approved with the answer in its body),
//!   and commenting, which drive reads the
//!   same way the next time it takes the package: `work.answer`;
//!   accepting or reopening a review, which a comment on one does too:
//!   `work.accept`;
//! - issuing drive's API key (#230): `work.approve`, since it's what lets
//!   approved packages run; the key carries `work.read` and `work.run`
//!   only, and the ones drive had before are revoked.
//!
//! A write that may have moved a package, or linked it to an issue, queues
//! labelling its Forgejo issues (`crate::work_reflect`, #224) once it's made.
//! One that parks a package also queues the board's one mail, to whoever
//! approved it (`crate::work_mail`).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::handler::Handler;
use axum::http::request::Parts;
use axum::http::{HeaderName, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::App;
use crate::environment::EnvironmentId;
use crate::error::{AppError, AppResult};
use crate::extract::Client;
use crate::routes::access::Api;
use crate::work::{
    self, Action, By, Edit, Event, Link, LinkKind, NewPackage, Relation, SessionStats, Trace,
    WorkError, WorkPackage, WorkSession,
    budgets::{Budget, Day},
    documents::{self, Delivery, Document, File},
    hold::Hold,
    needs::{self, Worker},
    projects::{Place, Project},
    watch::{self, Watch},
};
use crate::{work_forge, work_mail, work_reflect};

pub fn routes(api: Api) -> Api {
    api.get("/work", "work.read", list)
        .post("/work", "work.propose", propose)
        .post("/work/drive-key", "work.approve", drive_key)
        .post("/work/next", iam::WORK_RUN, next)
        .post("/work/proposals", iam::WORK_RUN, suggest)
        .post("/work/limits", "work.plan", limit_day)
        .get("/work/stats", "work.read", stats)
        .get("/work/watches", "work.read", watches)
        .post("/work/watches", "work.approve", watch_build)
        .post("/work/watches/stop", "work.approve", unwatch_build)
        .get("/work/forge", iam::WORK_RUN, forge)
        .get("/work/{key}", "work.read", show)
        .patch("/work/{key}", "work.propose", edit)
        .post("/work/{key}/approve", "work.approve", approve)
        .post("/work/{key}/drop", "work.approve", drop)
        .post("/work/{key}/plan", "work.plan", plan)
        .post("/work/{key}/park", iam::WORK_RUN, park)
        .post("/work/{key}/needs", iam::WORK_RUN, need)
        .post("/work/{key}/hold", iam::WORK_RUN, hold)
        .post("/work/{key}/alive", iam::WORK_RUN, alive)
        .post("/work/{key}/return", iam::WORK_RUN, give_back)
        .post("/work/{key}/usage", iam::WORK_RUN, usage)
        .post("/work/{key}/over-budget", iam::WORK_RUN, over_budget)
        .post("/work/{key}/forge", iam::WORK_RUN, let_in)
        .post("/work/{key}/merge", iam::WORK_RUN, merge)
        .post("/work/{key}/issues", iam::WORK_RUN, file_issue)
        .post("/work/{key}/issues/comment", iam::WORK_RUN, say_on_issue)
        .post("/work/{key}/review", iam::WORK_RUN, review)
        .post("/work/{key}/events", iam::WORK_RUN, update)
        .post("/work/{key}/title", iam::WORK_RUN, retitle)
        .post("/work/{key}/rewrite", iam::WORK_RUN, rewrite)
        .post("/work/{key}/sessions", iam::WORK_RUN, trace)
        .get("/work/{key}/sessions/{session}", "work.read", session)
        .post(
            "/work/{key}/documents",
            iam::WORK_RUN,
            deliver.layer(DefaultBodyLimit::max(documents::REQUEST_BYTES)),
        )
        .get("/work/{key}/documents/{version}", "work.read", document)
        .get(
            "/work/{key}/documents/{version}/files/{*name}",
            "work.read",
            document_file,
        )
        .post("/work/{key}/answer", "work.answer", answer)
        .post("/work/{key}/comments", "work.answer", comment)
        .post("/work/{key}/accept", "work.accept", accept)
        .post("/work/{key}/reopen", "work.accept", reopen)
        .post("/work/{key}/links", "work.propose", link)
}

/// The header a `uz --drive` names itself in: several run at a time, all as
/// uz-drive, and the board says which is on what.
const WORKER_HEADER: &str = "x-uz-worker";

/// Drive calling: its identity, and which uz it is when it says so (one
/// from before they had names doesn't).
struct Drive {
    id: Uuid,
    worker: Option<String>,
}

impl Drive {
    fn by(&self) -> By<'_> {
        By {
            id: &self.id,
            worker: self.worker.as_deref(),
            via: None,
        }
    }
}

impl FromRequestParts<Arc<App>> for Drive {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, AppError> {
        let Client(client, _) = Client::from_request_parts(parts, app).await?;
        let worker = match parts.headers.get(WORKER_HEADER) {
            None => None,
            Some(name) => match name.to_str() {
                Ok(name) if work::is_worker(name) => Some(name.to_string()),
                _ => {
                    return Err(AppError::bad_request(format!(
                        "{WORKER_HEADER} is a uz's name: 1 to 64 letters, digits, '.', '_', \
                         '-' and '@'"
                    )));
                }
            },
        };
        Ok(Drive {
            id: client.user_id,
            worker,
        })
    }
}

#[derive(Serialize)]
struct DriveKeyOut {
    /// Shown this once.
    api_key: String,
    label: String,
    /// How many of drive's keys were revoked for it.
    revoked: usize,
}

/// A new API key for drive's identity (`uz-drive`, #230), which nobody can
/// log in as to make one: it carries `work.read` and `work.run` only, is
/// labelled with who issued it, and revokes the keys drive had. Refused
/// while IAM has no drive, or drive holds any of the people's work powers.
async fn drive_key(
    State(app): State<Arc<App>>,
    client: Client,
) -> AppResult<(StatusCode, Json<DriveKeyOut>)> {
    let Some(drive) = app.identity.drive(&app.store).await? else {
        return Err(AppError::not_found(format!(
            "IAM has no {}: its migration 0007_work makes it",
            iam::DRIVE_USERNAME
        )));
    };
    let carries: iam::Permissions = ["work.read", iam::WORK_RUN].map(String::from).into();
    if let Some(power) = iam::run_apart(&drive.permissions) {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            format!(
                "{} holds {power}, a person's work power: take it away at IAM first",
                iam::DRIVE_USERNAME
            ),
        ));
    }
    if !drive.permissions.contains(iam::WORK_RUN) {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            format!(
                "{} doesn't hold {}: grant it {} at IAM first",
                iam::DRIVE_USERNAME,
                iam::WORK_RUN,
                iam::WORK_AGENT
            ),
        ));
    }
    app.store
        .mirror(&drive.id, drive.email.as_deref(), drive.username.as_deref())
        .await?;
    let mut revoked = 0;
    for key in app.store.list_api_keys(&drive.id).await? {
        if app
            .store
            .revoke_api_key_for_user(&drive.id, &key.id)
            .await?
        {
            revoked += 1;
        }
    }
    let by = client
        .0
        .username
        .clone()
        .or(client.0.email.clone())
        .unwrap_or_else(|| client.0.user_id.to_string());
    let label = format!("drive, issued by {by}");
    let api_key = app
        .store
        .issue_api_key(
            &drive.id,
            &EnvironmentId::first_of(&drive.id),
            &label,
            &carries,
            None,
        )
        .await?;
    tracing::info!(%by, revoked, "Issued drive's API key");
    Ok((
        StatusCode::CREATED,
        Json(DriveKeyOut {
            api_key,
            label,
            revoked,
        }),
    ))
}

/// The board: its packages and the projects they're in, first to go first
/// and why, the open packages each waits for, the uz that ask for work, and
/// what each package in the backlog waits for that no running uz has, by key,
/// and what today has used of its limit.
#[derive(Serialize)]
struct BoardOut {
    packages: Vec<WorkPackage>,
    projects: Vec<Project>,
    blocked_by: BTreeMap<String, Vec<String>>,
    workers: Vec<Worker>,
    waits_for: BTreeMap<String, Vec<String>>,
    day: Day,
}

/// A package with its log and links, and who each person in it is.
#[derive(Serialize)]
struct PackageOut {
    #[serde(flatten)]
    package: WorkPackage,
    events: Vec<Event>,
    links: Vec<Link>,
    /// What each session on it took.
    sessions: Vec<SessionStats>,
    /// The documents it handed in, the first one first.
    documents: Vec<Delivery>,
    /// The username (or else the email) of everyone the package names:
    /// its author, its approver and each event's actor.
    people: BTreeMap<Uuid, String>,
    /// In the backlog: what it needs that no running uz has.
    waits_for: Vec<String>,
    /// The project it's in, or it alone with its parts, and why that goes
    /// when it does.
    in_project: Option<Project>,
    /// The open packages it waits for.
    blockers: Vec<WorkPackage>,
    /// Its parts and theirs. Those still proposals are approved with it.
    parts: Vec<WorkPackage>,
}

#[derive(Serialize)]
struct LinksOut {
    links: Vec<Link>,
}

#[derive(Deserialize)]
struct ListQuery {
    state: Option<String>,
}

/// The board, or one column of it (`?state=backlog`), first to go first.
async fn list(
    State(app): State<Arc<App>>,
    Query(query): Query<ListQuery>,
) -> AppResult<Json<BoardOut>> {
    let state = match query.state.as_deref().filter(|s| !s.is_empty()) {
        Some(name) => Some(work::State::parse(name).ok_or_else(|| {
            AppError::bad_request(format!(
                "there's no state {name:?} a work package can be in"
            ))
        })?),
        None => None,
    };
    let mut board = app.store.work_board().await?;
    if let Some(state) = state {
        board.packages.retain(|p| p.state == state);
    }
    let packages = board.packages;
    let workers = app.store.work_workers().await?;
    let waits_for = needs::waiting(&packages, &workers);
    Ok(Json(BoardOut {
        packages,
        projects: board.projects,
        blocked_by: board.blocked_by,
        workers,
        waits_for,
        day: app.store.work_day().await?,
    }))
}

async fn show(State(app): State<Arc<App>>, Path(key): Path<String>) -> AppResult<Json<PackageOut>> {
    let package = app.store.work_package(&key).await?;
    let events = app.store.work_package_events(&key).await?;
    let links = app.store.work_package_links(&key).await?;
    let sessions = app.store.work_session_stats(Some(&key)).await?;
    let documents = app.store.work_deliveries(&key).await?;
    let mut people = BTreeMap::new();
    let named = std::iter::once(package.created_by)
        .chain(package.approved_by)
        .chain(events.iter().map(|e| e.actor));
    for id in named {
        if people.contains_key(&id) {
            continue;
        }
        if let Some(who) = app.identity.subject(&app.store, &id).await?
            && let Some(name) = who.username.or(who.email)
        {
            people.insert(id, name);
        }
    }
    let workers = app.store.work_workers().await?;
    let waits_for = needs::waiting(std::slice::from_ref(&package), &workers)
        .remove(&package.key)
        .unwrap_or_default();
    let parts = app.store.work_package_parts(&package).await?;
    let mut board = app.store.work_board().await?;
    let blocked_by = board.blocked_by.remove(&package.key).unwrap_or_default();
    let in_project = board.project_of(&package.key).cloned();
    let mut blockers = board.packages;
    blockers.retain(|p| blocked_by.contains(&p.key));
    Ok(Json(PackageOut {
        in_project,
        blockers,
        parts,
        package,
        events,
        links,
        sessions,
        documents,
        people,
        waits_for,
    }))
}

#[derive(Serialize)]
struct StatsOut {
    sessions: Vec<SessionStats>,
}

/// What every session on the board's packages took.
async fn stats(State(app): State<Arc<App>>) -> AppResult<Json<StatsOut>> {
    let sessions = app.store.work_session_stats(None).await?;
    Ok(Json(StatsOut { sessions }))
}

#[derive(Deserialize)]
struct ProposeIn {
    /// Without one, the body's first line.
    title: Option<String>,
    #[serde(default)]
    body: String,
    /// Without one, drive works out from the body where the work is done.
    repo: Option<String>,
    /// The capabilities a uz has to have to take it, like `kube:core`.
    #[serde(default)]
    needs: Vec<String>,
    /// Setting one takes `work.plan` too.
    #[serde(default)]
    priority: i32,
    /// The model that drafted it from issues (`uz work draft`, #225); it
    /// then links them in `links`.
    drafted_with: Option<String>,
    /// What it links to from the start.
    #[serde(default)]
    links: Vec<LinkIn>,
    /// What it may use, two hours without one. Setting it takes `work.plan`
    /// too.
    budget: Option<BudgetIn>,
    #[serde(flatten)]
    place: PlaceIn,
}

/// An amount of working time in milliseconds, of tokens, or both; one left
/// out has no limit.
#[derive(Clone, Copy, Deserialize)]
struct BudgetIn {
    ms: Option<i64>,
    tokens: Option<i64>,
}

impl From<BudgetIn> for Budget {
    fn from(BudgetIn { ms, tokens }: BudgetIn) -> Self {
        Budget { ms, tokens }
    }
}

/// Where a package belongs; an empty name takes it out.
#[derive(Default, Deserialize)]
struct PlaceIn {
    /// A project's key, or the result it's for: a new one makes the project.
    project: Option<String>,
    /// The package it's part of, whose project it's then in.
    part_of: Option<String>,
}

impl PlaceIn {
    fn place(&self) -> Place<'_> {
        Place {
            project: self.project.as_deref(),
            part_of: self.part_of.as_deref(),
        }
    }
}

/// A new proposal under the caller's name, with its first links; one
/// drafted from issues names the model that wrote it.
async fn propose(
    State(app): State<Arc<App>>,
    client: Client,
    Json(input): Json<ProposeIn>,
) -> AppResult<(StatusCode, Json<WorkPackage>)> {
    if input.priority != 0 || input.budget.is_some() {
        client.require("work.plan")?;
    }
    let links = input
        .links
        .iter()
        .map(LinkIn::checked)
        .collect::<Result<Vec<_>, _>>()?;
    let new = NewPackage {
        title: input.title.as_deref().unwrap_or_default(),
        body: &input.body,
        repo: input.repo.as_deref().unwrap_or_default(),
        needs: &input.needs,
        priority: input.priority,
        drafted_with: input.drafted_with.as_deref(),
        links: &links,
        place: input.place.place(),
        budget: input.budget.map(Budget::from),
    };
    let package = app
        .store
        .create_work_package(&client.0.user_id, new)
        .await?;
    if links.iter().any(|l| l.kind == LinkKind::ForgejoIssue) {
        work_reflect::queue(&app, &client.0.user_id, &package.key).await;
    }
    Ok((StatusCode::CREATED, Json(package)))
}

#[derive(Deserialize)]
struct SuggestIn {
    /// Without one, the body's first line.
    title: Option<String>,
    #[serde(default)]
    body: String,
    /// Without one, drive works out from the body where the work is done.
    repo: Option<String>,
    #[serde(default)]
    needs: Vec<String>,
    #[serde(default)]
    links: Vec<LinkIn>,
    #[serde(flatten)]
    place: PlaceIn,
}

/// Drive proposing what its triage or review found missing (#228): a
/// proposal under drive's own name, with no priority and no draft mark.
/// Only someone with `work.approve` brings it into the backlog, and drive
/// can't edit it after (that's `work.propose`, a person's).
async fn suggest(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Json(input): Json<SuggestIn>,
) -> AppResult<(StatusCode, Json<WorkPackage>)> {
    let links = input
        .links
        .iter()
        .map(LinkIn::checked)
        .collect::<Result<Vec<_>, _>>()?;
    let new = NewPackage {
        title: input.title.as_deref().unwrap_or_default(),
        body: &input.body,
        repo: input.repo.as_deref().unwrap_or_default(),
        needs: &input.needs,
        priority: 0,
        drafted_with: None,
        links: &links,
        place: input.place.place(),
        budget: None,
    };
    let package = app.store.create_work_package(&client.user_id, new).await?;
    if links.iter().any(|l| l.kind == LinkKind::ForgejoIssue) {
        work_reflect::queue(&app, &client.user_id, &package.key).await;
    }
    Ok((StatusCode::CREATED, Json(package)))
}

#[derive(Deserialize)]
struct EditIn {
    title: Option<String>,
    body: Option<String>,
    needs: Option<Vec<String>>,
    #[serde(flatten)]
    place: PlaceIn,
}

/// A new title or body, a proposal's needs, or where a package belongs; a
/// new body on an approved package sends it back to `proposal`, its approval
/// cleared.
async fn edit(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(key): Path<String>,
    Json(input): Json<EditIn>,
) -> AppResult<Json<WorkPackage>> {
    let place = input.place.place();
    if !place.is_empty() {
        let placed = app
            .store
            .place_work_package(&key, &client.user_id, place)
            .await?;
        if input.title.is_none() && input.body.is_none() && input.needs.is_none() {
            return Ok(Json(placed));
        }
    }
    let edit = Edit {
        title: input.title.as_deref(),
        body: input.body.as_deref(),
        needs: input.needs.as_deref(),
    };
    let package = app
        .store
        .edit_work_package(&key, &client.user_id, edit)
        .await?;
    work_reflect::queue(&app, &client.user_id, &package.key).await;
    Ok(Json(package))
}

#[derive(Deserialize)]
struct TitleIn {
    title: String,
}

/// Drive giving the package it's on a better title, once it knows what
/// the work comes to; the approved body stays as it is.
async fn retitle(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<TitleIn>,
) -> AppResult<Json<WorkPackage>> {
    let package = app
        .store
        .retitle_work_package(&key, drive.by(), &input.title)
        .await?;
    Ok(Json(package))
}

#[derive(Deserialize)]
struct RewriteIn {
    title: Option<String>,
    body: Option<String>,
    #[serde(flatten)]
    place: PlaceIn,
}

/// Drive putting a waiting proposal in plain words, and in the project it's
/// for. What someone approved stays as it is: of that, only the project.
async fn rewrite(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<RewriteIn>,
) -> AppResult<Json<WorkPackage>> {
    let package = app
        .store
        .rewrite_work_package(
            &key,
            drive.by(),
            input.title.as_deref(),
            input.body.as_deref(),
            input.place.place(),
        )
        .await?;
    Ok(Json(package))
}

/// `key` moved by `action`, made by the caller.
async fn advance(
    app: &Arc<App>,
    client: &Client,
    key: &str,
    action: Action,
) -> AppResult<Json<WorkPackage>> {
    advance_by(app, (&client.0.user_id).into(), key, action).await
}

async fn advance_by(
    app: &Arc<App>,
    by: By<'_>,
    key: &str,
    action: Action,
) -> AppResult<Json<WorkPackage>> {
    let package = app.store.advance_work_package(key, by, &action).await?;
    work_reflect::queue(app, by.id, &package.key).await;
    Ok(Json(package))
}

#[derive(Deserialize)]
struct ApproveIn {
    /// The sha256 of the body the approver was shown.
    sha: String,
    /// The same for each of its parts that goes with it, by key.
    #[serde(default)]
    parts: BTreeMap<String, String>,
}

async fn approve(
    State(app): State<Arc<App>>,
    client: Client,
    Path(key): Path<String>,
    Json(input): Json<ApproveIn>,
) -> AppResult<Json<WorkPackage>> {
    let action = Action::Approve {
        sha: input.sha,
        parts: input.parts.clone(),
    };
    let by = By {
        via: Some(client.via()),
        ..By::from(&client.0.user_id)
    };
    let package = advance_by(&app, by, &key, action).await?;
    for part in input.parts.keys() {
        work_reflect::queue(&app, &client.0.user_id, part).await;
    }
    Ok(package)
}

#[derive(Deserialize)]
struct DropIn {
    #[serde(default)]
    reason: String,
}

async fn drop(
    State(app): State<Arc<App>>,
    client: Client,
    Path(key): Path<String>,
    Json(input): Json<DropIn>,
) -> AppResult<Json<WorkPackage>> {
    let action = Action::Drop {
        reason: input.reason,
    };
    let package = advance(&app, &client, &key, action).await?;
    work_forge::release(&app, &package).await;
    Ok(package)
}

#[derive(Deserialize)]
struct PlanIn {
    priority: Option<i32>,
    needs: Option<Vec<String>>,
    /// The time it waits for (RFC 3339), with what it waits for in
    /// `held_for`; empty to let it go now.
    held_until: Option<String>,
    #[serde(default)]
    held_for: String,
    budget: Option<BudgetIn>,
}

/// `text` as a time, RFC 3339 with its zone.
fn time(text: &str) -> AppResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text.trim())
        .map(|at| at.with_timezone(&Utc))
        .map_err(|_| {
            AppError::bad_request(format!(
                "a time to wait for is like 2027-01-31T14:30:00Z, not {text:?}"
            ))
        })
}

/// When a package goes, to which uz and for how long: its priority, what it
/// needs, the time it waits for, its budget, or several of them. Its
/// approval stands.
async fn plan(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(key): Path<String>,
    Json(input): Json<PlanIn>,
) -> AppResult<Json<WorkPackage>> {
    let mut package = None;
    if let Some(needs) = &input.needs {
        package = Some(
            app.store
                .set_work_package_needs(&key, &client.user_id, needs)
                .await?,
        );
    }
    if let Some(budget) = input.budget {
        package = Some(
            app.store
                .set_work_package_budget(&key, &client.user_id, budget.into())
                .await?,
        );
    }
    if let Some(priority) = input.priority {
        package = Some(
            app.store
                .plan_work_package(&key, &client.user_id, priority)
                .await?,
        );
    }
    if let Some(until) = &input.held_until {
        let hold = match until.trim() {
            "" => None,
            until => Some(Hold {
                until: time(until)?,
                what: &input.held_for,
            }),
        };
        package = Some(
            app.store
                .set_work_package_hold(&key, &client.user_id, hold)
                .await?,
        );
    }
    package.map(Json).ok_or_else(|| {
        AppError::bad_request("planning sets a priority, needs, a time to wait for, or a budget")
    })
}

#[derive(Deserialize)]
struct LimitIn {
    #[serde(flatten)]
    limit: BudgetIn,
    /// Where a day begins and ends, like `Europe/Berlin`.
    zone: Option<String>,
}

/// What all packages together may use in a day; with neither amount, as
/// much as they like.
async fn limit_day(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Json(input): Json<LimitIn>,
) -> AppResult<Json<Day>> {
    let day = app
        .store
        .set_work_day_limit(&client.user_id, input.limit.into(), input.zone.as_deref())
        .await?;
    Ok(Json(day))
}

/// The watched builds, and what a yes to another one is to.
#[derive(Serialize)]
struct WatchesOut {
    watches: Vec<Watch>,
    body: &'static str,
}

async fn watches(State(app): State<Arc<App>>) -> AppResult<Json<WatchesOut>> {
    Ok(Json(WatchesOut {
        watches: app.store.watched_builds().await?,
        body: watch::BODY,
    }))
}

#[derive(Deserialize)]
struct WatchIn {
    /// `owner/name` on the forge.
    repo: String,
    /// The workflow's file, `build.yaml`.
    workflow: String,
}

#[derive(Deserialize)]
struct WatchedIn {
    #[serde(flatten)]
    build: WatchIn,
    /// What a uz has to have to mend it.
    #[serde(default)]
    needs: Vec<String>,
    /// The sha256 of the body the caller was shown.
    sha: String,
}

/// A yes to mending a build whenever it fails.
async fn watch_build(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Json(input): Json<WatchedIn>,
) -> AppResult<Json<WatchesOut>> {
    let WatchIn { repo, workflow } = &input.build;
    app.store
        .watch_builds(&client.user_id, repo, workflow, &input.needs, &input.sha)
        .await?;
    tracing::info!(by = %client.user_id, "Watching {workflow} of {repo}");
    watches(State(app)).await
}

/// The yes taken back.
async fn unwatch_build(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Json(WatchIn { repo, workflow }): Json<WatchIn>,
) -> AppResult<Json<WatchesOut>> {
    if !app.store.unwatch_builds(&repo, &workflow).await? {
        return Err(WorkError::NotFound(format!("{workflow} of {repo}")).into());
    }
    tracing::info!(by = %client.user_id, "No longer watching {workflow} of {repo}");
    watches(State(app)).await
}

/// What the uz that asks for work has; one from before this sends nothing,
/// and gets only packages that need nothing.
#[derive(Default, Deserialize)]
struct NextIn {
    #[serde(default)]
    has: Vec<String>,
    /// The machine or workspace it runs on, when that isn't its name.
    machine: Option<String>,
    /// The package it was on before, which it takes before any other.
    first: Option<String>,
}

/// Drive taking the top unblocked backlog package it has all the needs of,
/// now `in_progress`; 204 when there's none.
async fn next(
    State(app): State<Arc<App>>,
    drive: Drive,
    input: Option<Json<NextIn>>,
) -> AppResult<Response> {
    let input = input.map(|Json(input)| input).unwrap_or_default();
    let machine = input
        .machine
        .as_deref()
        .filter(|m| work::is_worker(m))
        .or(drive.worker.as_deref())
        .unwrap_or_default();
    let taken = app
        .store
        .next_work_package(drive.by(), machine, &input.has, input.first.as_deref())
        .await?;
    Ok(match taken {
        Some(package) => {
            work_reflect::queue(&app, &drive.id, &package.key).await;
            Json(package).into_response()
        }
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

#[derive(Deserialize)]
struct ParkIn {
    question: String,
    #[serde(default)]
    options: Vec<String>,
}

async fn park(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<ParkIn>,
) -> AppResult<Json<WorkPackage>> {
    let action = Action::Park {
        question: input.question,
        options: input.options,
    };
    let parked = advance_by(&app, drive.by(), &key, action).await?;
    work_mail::queue(&app, &parked).await;
    Ok(parked)
}

#[derive(Deserialize)]
struct NeedsIn {
    needs: Vec<String>,
    /// Why, and where the work so far is.
    #[serde(default)]
    note: String,
    /// What the uz has now, when it tested again.
    has: Option<Vec<String>>,
}

/// Drive naming what a package needs that it doesn't have: the one it's on
/// goes back to the backlog for a uz that does, one in the backlog waits
/// for such a uz.
async fn need(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<NeedsIn>,
) -> AppResult<Json<WorkPackage>> {
    let package = app
        .store
        .need_for_work_package(
            &key,
            drive.by(),
            &input.needs,
            &input.note,
            input.has.as_deref(),
        )
        .await?;
    work_reflect::queue(&app, &drive.id, &package.key).await;
    Ok(Json(package))
}

#[derive(Deserialize)]
struct HoldIn {
    /// RFC 3339.
    until: String,
    /// What it waits for, in a line.
    what: String,
    /// Where the work so far is.
    #[serde(default)]
    note: String,
}

/// Drive naming a time a package can only go on after: the one it's on goes
/// back to the backlog, and `next` gives it to a uz again once it's then.
async fn hold(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<HoldIn>,
) -> AppResult<Json<WorkPackage>> {
    let hold = Hold {
        until: time(&input.until)?,
        what: &input.what,
    };
    let package = app
        .store
        .hold_work_package(&key, drive.by(), hold, &input.note)
        .await?;
    work_reflect::queue(&app, &drive.id, &package.key).await;
    Ok(Json(package))
}

/// The uz on a package saying it still is, every minute.
async fn alive(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
) -> AppResult<StatusCode> {
    if app.store.work_package_alive(&key, drive.by()).await? {
        work_reflect::queue(&app, &drive.id, &key).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ReturnIn {
    /// How its turn ended, and where the work so far is.
    why: String,
}

/// The uz on a package giving it back: its turn was stopped, failed or was
/// cut off. It's in the backlog again, still approved.
async fn give_back(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<ReturnIn>,
) -> AppResult<Json<WorkPackage>> {
    let package = app
        .store
        .return_work_package(&key, drive.by(), &input.why)
        .await?;
    work_reflect::queue(&app, &drive.id, &package.key).await;
    Ok(Json(package))
}

#[derive(Deserialize)]
struct UsageIn {
    /// The turn's own name: what it says again replaces what it said.
    turn: String,
    /// The working time it took so far, and its tokens.
    ms: i64,
    tokens: i64,
}

/// Drive saying what its turn on the package has used so far; the package
/// with what's left.
async fn usage(
    State(app): State<Arc<App>>,
    _: Drive,
    Path(key): Path<String>,
    Json(input): Json<UsageIn>,
) -> AppResult<Json<WorkPackage>> {
    let package = app
        .store
        .use_work_package(&key, &input.turn, input.ms, input.tokens)
        .await?;
    Ok(Json(package))
}

#[derive(Deserialize)]
struct OverBudgetIn {
    /// Where the work so far is.
    #[serde(default)]
    kept: String,
}

/// Drive parking the package it's on, past its budget: a person says how it
/// goes on.
async fn over_budget(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<OverBudgetIn>,
) -> AppResult<Json<WorkPackage>> {
    let package = app
        .store
        .park_over_budget(&key, drive.by(), &input.kept)
        .await?;
    work_mail::queue(&app, &package).await;
    work_reflect::queue(&app, &drive.id, &package.key).await;
    Ok(Json(package))
}

/// A link as it's asked for.
#[derive(Deserialize)]
struct LinkIn {
    kind: LinkKind,
    target: String,
    relation: Option<Relation>,
}

impl LinkIn {
    fn checked(&self) -> Result<Link, WorkError> {
        Link::new(self.kind, &self.target, self.relation)
    }
}

#[derive(Serialize)]
struct ForgeOut {
    /// Drive has an account of its own to push with.
    ready: bool,
}

/// Whether drive can push from here at all: a uz asks before it takes a
/// package.
async fn forge(State(app): State<Arc<App>>) -> Json<ForgeOut> {
    Json(ForgeOut {
        ready: work_forge::ready(&app),
    })
}

#[derive(Default, Deserialize)]
struct LetInIn {
    /// Without one, the package's own.
    repo: Option<String>,
}

/// Drive's account let into a repository the package names, for the uz
/// that's on it, with what it pushes there with.
async fn let_in(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<LetInIn>,
) -> AppResult<Json<work_forge::Granted>> {
    let package = app
        .store
        .work_package_on(&key, drive.by(), "worked on")
        .await?;
    Ok(Json(
        work_forge::grant(&app, &package, input.repo.as_deref()).await?,
    ))
}

#[derive(Serialize)]
struct MergedOut {
    /// The pull requests merged now, `owner/name#N`.
    merged: Vec<String>,
}

/// The work of the package drive is on, merged on its approval: that one
/// was a person's yes to exactly this work, so nobody is asked again. A 409
/// says what's in the way: a conflict, or checks that fail or still run.
async fn merge(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
) -> AppResult<Json<MergedOut>> {
    let package = app
        .store
        .work_package_on(&key, drive.by(), "merged")
        .await?;
    let merged = work_forge::merge_approved(&app, &package, drive.by()).await?;
    work_reflect::queue(&app, &drive.id, &package.key).await;
    Ok(Json(MergedOut { merged }))
}

#[derive(Deserialize)]
struct IssueIn {
    /// Without one, the package's own.
    repo: Option<String>,
    title: String,
    #[serde(default)]
    body: String,
}

/// An issue drive files for the package it's on, as its own account on the
/// forge and with a link to the package.
async fn file_issue(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<IssueIn>,
) -> AppResult<Json<work_forge::Written>> {
    let package = app
        .store
        .work_package_on(&key, drive.by(), "written for")
        .await?;
    let repo = input.repo.as_deref();
    Ok(Json(
        work_forge::file_issue(&app, &package, repo, &input.title, &input.body).await?,
    ))
}

#[derive(Deserialize)]
struct IssueSaidIn {
    /// `owner/name#N`.
    issue: String,
    body: String,
    #[serde(default)]
    close: bool,
}

/// Drive's word on an issue, for the package it's on: the same way.
async fn say_on_issue(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<IssueSaidIn>,
) -> AppResult<Json<work_forge::Written>> {
    let package = app
        .store
        .work_package_on(&key, drive.by(), "written for")
        .await?;
    Ok(Json(
        work_forge::say_on_issue(&app, &package, &input.issue, &input.body, input.close).await?,
    ))
}

#[derive(Deserialize)]
struct ReviewIn {
    summary: String,
    /// What drive made: its commits, its session.
    #[serde(default)]
    links: Vec<LinkIn>,
}

/// Drive handing the package in, with its summary and what it made: its
/// branch becomes a pull request in each repository it has work in.
async fn review(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<ReviewIn>,
) -> AppResult<Json<WorkPackage>> {
    let mut links = input
        .links
        .iter()
        .map(LinkIn::checked)
        .collect::<Result<Vec<_>, _>>()?;
    let package = app
        .store
        .work_package_on(&key, drive.by(), "handed in")
        .await?;
    let linked = app.store.work_package_links(&key).await?;
    links.extend(work_forge::hand_in(&app, &package, &linked).await?);
    let package = app
        .store
        .review_work_package(&key, drive.by(), &input.summary, &links)
        .await?;
    work_reflect::queue(&app, &drive.id, &package.key).await;
    Ok(Json(package))
}

#[derive(Deserialize)]
struct UpdateIn {
    body: String,
}

/// Drive's word on how it's going.
async fn update(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<UpdateIn>,
) -> AppResult<StatusCode> {
    app.store
        .note_work_package(&key, drive.by(), &input.body)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct TraceIn {
    /// The session's name, like 20261227-101500.
    session: String,
    /// `uz <model>`.
    agent: String,
    /// The conversation as `uz agent export` writes it.
    export: serde_json::Value,
    /// What ran, in a few lines.
    #[serde(default)]
    ran: String,
    /// The commits it pushed, `owner/name@sha`.
    #[serde(default)]
    commits: Vec<String>,
}

/// Drive's trace of a turn: its session, linked with the export kept, the
/// commits it pushed, linked, and an update saying what ran.
async fn trace(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<TraceIn>,
) -> AppResult<StatusCode> {
    let commits = input
        .commits
        .iter()
        .map(|c| Link::new(LinkKind::Commit, c, None))
        .collect::<Result<Vec<_>, _>>()?;
    let trace = Trace {
        session: &input.session,
        agent: &input.agent,
        export: &input.export,
        ran: &input.ran,
        commits: &commits,
    };
    app.store
        .trace_work_package(&key, drive.by(), &trace)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A session attached to a package, export and all.
async fn session(
    State(app): State<Arc<App>>,
    Path((key, session)): Path<(String, String)>,
) -> AppResult<Json<WorkSession>> {
    Ok(Json(app.store.work_package_session(&key, &session).await?))
}

#[derive(Deserialize)]
struct DocumentIn {
    /// Markdown.
    body: String,
    #[serde(default)]
    files: Vec<FileIn>,
}

#[derive(Deserialize)]
struct FileIn {
    /// Its path beside the document, as the text names it.
    name: String,
    /// In base64.
    content: String,
}

/// A document of the package drive is on: a new delivery beside those
/// before it.
async fn deliver(
    State(app): State<Arc<App>>,
    drive: Drive,
    Path(key): Path<String>,
    Json(input): Json<DocumentIn>,
) -> AppResult<(StatusCode, Json<Delivery>)> {
    let files = input
        .files
        .into_iter()
        .map(|f| match BASE64.decode(&f.content) {
            Ok(content) => Ok(File {
                name: f.name,
                content,
            }),
            Err(_) => Err(AppError::bad_request(format!(
                "the file {:?} isn't in base64",
                f.name
            ))),
        })
        .collect::<AppResult<Vec<_>>>()?;
    let delivery = app
        .store
        .deliver_document(&key, drive.by(), &input.body, &files)
        .await?;
    Ok((StatusCode::CREATED, Json(delivery)))
}

/// One delivery: its text, and what files it has.
async fn document(
    State(app): State<Arc<App>>,
    Path((key, version)): Path<(String, i32)>,
) -> AppResult<Json<Document>> {
    Ok(Json(app.store.work_document(&key, version).await?))
}

/// What a browser may do with a file of a document: show it where a page has
/// it as an image, or keep it. It opens none as a page, so an SVG's or an
/// HTML file's scripts never run with anyone's session here.
const FILE_RULES: [(HeaderName, &str); 4] = [
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    ),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (
        HeaderName::from_static("cross-origin-resource-policy"),
        "same-site",
    ),
    // Who may read it is asked each time.
    (header::CACHE_CONTROL, "private, no-store"),
];

/// An image or a file of a delivery, as it was handed in.
async fn document_file(
    State(app): State<Arc<App>>,
    Path((key, version, name)): Path<(String, i32, String)>,
) -> AppResult<Response> {
    let content = app.store.work_document_file(&key, version, &name).await?;
    // Its own name without the directories, every odd byte escaped.
    let own = name.rsplit('/').next().unwrap_or(&name);
    let own: String = own
        .bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') => {
                char::from(b).to_string()
            }
            b => format!("%{b:02X}"),
        })
        .collect();
    let about = [
        (
            header::CONTENT_TYPE,
            documents::media_type(&name).to_string(),
        ),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename*=UTF-8''{own}"),
        ),
    ];
    Ok((about, FILE_RULES, content).into_response())
}

#[derive(Deserialize)]
struct AnswerIn {
    answer: String,
}

async fn answer(
    State(app): State<Arc<App>>,
    client: Client,
    Path(key): Path<String>,
    Json(input): Json<AnswerIn>,
) -> AppResult<Json<WorkPackage>> {
    let action = Action::Answer {
        answer: input.answer,
    };
    advance(&app, &client, &key, action).await
}

#[derive(Deserialize)]
struct CommentIn {
    body: String,
}

/// A person's word on a package. One in review goes back to the backlog
/// with it, when they may reopen it too; else it moves nothing.
async fn comment(
    State(app): State<Arc<App>>,
    client: Client,
    Path(key): Path<String>,
    Json(input): Json<CommentIn>,
) -> AppResult<Json<WorkPackage>> {
    let by = &client.0.user_id;
    let package = app
        .store
        .comment_work_package(&key, by, &input.body, client.may("work.accept"))
        .await?;
    work_reflect::queue(&app, by, &package.key).await;
    Ok(Json(package))
}

/// The package done, and its pull requests merged with it: first those, so
/// what's done is on the primary branch.
async fn accept(
    State(app): State<Arc<App>>,
    client: Client,
    Path(key): Path<String>,
) -> AppResult<Json<WorkPackage>> {
    let package = app.store.work_package(&key).await?;
    if package.state == work::State::Review {
        let by = client.0.username.clone().or(client.0.email.clone());
        let by = by.unwrap_or_else(|| client.0.user_id.to_string());
        work_forge::merge(&app, &package, &by).await?;
    }
    let package = advance(&app, &client, &key, Action::Accept).await?;
    work_forge::release(&app, &package).await;
    Ok(package)
}

#[derive(Deserialize)]
struct ReopenIn {
    notes: String,
}

async fn reopen(
    State(app): State<Arc<App>>,
    client: Client,
    Path(key): Path<String>,
    Json(input): Json<ReopenIn>,
) -> AppResult<Json<WorkPackage>> {
    let action = Action::Reopen { notes: input.notes };
    advance(&app, &client, &key, action).await
}

/// A link from the package to an issue, a PR, a commit, a session or
/// another package; what it links to now.
async fn link(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(key): Path<String>,
    Json(input): Json<LinkIn>,
) -> AppResult<Json<LinksOut>> {
    let link = input.checked()?;
    app.store
        .link_work_package(&key, &client.user_id, &link)
        .await?;
    if link.kind == LinkKind::ForgejoIssue {
        work_reflect::queue(&app, &client.user_id, &key).await;
    }
    let links = app.store.work_package_links(&key).await?;
    Ok(Json(LinksOut { links }))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Method, Request};
    use serde_json::{Value, json};

    use super::*;
    use crate::config::Mail;
    use crate::testing::{self, Answer};

    /// Someone calling, with the roles they hold.
    struct Caller {
        name: &'static str,
        id: Uuid,
        key: String,
        role: Option<&'static str>,
    }

    impl Caller {
        fn holds(&self, permission: &str) -> bool {
            iam::WORK_ROLES
                .iter()
                .any(|(role, held)| Some(*role) == self.role && held.contains(&permission))
        }
    }

    struct Board {
        app: Arc<App>,
        callers: Vec<Caller>,
    }

    impl Board {
        fn who(&self, name: &str) -> &Caller {
            self.callers.iter().find(|c| c.name == name).unwrap()
        }

        async fn call(&self, by: &str, method: &Method, path: &str, body: Option<Value>) -> Answer {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header("x-api-key", &self.who(by).key);
            let body = match body {
                Some(json) => {
                    request = request.header("content-type", "application/json");
                    Body::from(json.to_string())
                }
                None => Body::empty(),
            };
            testing::request_app(&self.app, request.body(body).unwrap()).await
        }

        async fn events(&self, key: &str) -> Vec<Event> {
            self.app.store.work_package_events(key).await.unwrap()
        }

        /// `method path` with `body`: refused with a 403 naming
        /// `permission` for everyone not holding it, leaving the log of
        /// `key` (if any) as it was; then made by `by`, who holds it,
        /// answering `status`.
        async fn step(
            &self,
            by: &str,
            method: Method,
            path: &str,
            body: Option<Value>,
            permission: &str,
            status: StatusCode,
        ) -> Answer {
            let what = format!("{method} {path}");
            let key = path
                .split('/')
                .nth(2)
                .filter(|k| work::package_id(k).is_some());
            let before = match key {
                Some(key) => Some(self.events(key).await),
                None => None,
            };
            let mut refused = 0;
            for caller in self.callers.iter().filter(|c| !c.holds(permission)) {
                let answer = self.call(caller.name, &method, path, body.clone()).await;
                assert_eq!(
                    answer.status,
                    StatusCode::FORBIDDEN,
                    "{what} by {}",
                    caller.name
                );
                assert_eq!(
                    answer.body["missing"], permission,
                    "{what} by {}",
                    caller.name
                );
                refused += 1;
            }
            assert!(refused > 0, "{what}: nobody is refused {permission}");
            if let (Some(key), Some(before)) = (key, before) {
                assert_eq!(
                    self.events(key).await,
                    before,
                    "{what}: refused calls left a trace"
                );
            }
            assert!(
                self.who(by).holds(permission),
                "{by} doesn't hold {permission}"
            );
            let answer = self.call(by, &method, path, body).await;
            assert_eq!(answer.status, status, "{what} by {by}: {}", answer.body);
            answer
        }

        /// The last event on `key` is `by`'s, of `kind`.
        async fn last_is(&self, key: &str, by: &str, kind: work::EventKind) {
            let events = self.events(key).await;
            let event = events.last().unwrap();
            assert_eq!(
                event.actor,
                self.who(by).id,
                "{key}'s last event: {event:?}"
            );
            assert_eq!(event.kind, kind, "{key}'s last event: {event:?}");
        }
    }

    /// Of all that was done so far, only `key`'s park is mailed, to the owner,
    /// who approved it.
    async fn only_mail_is_to_the_approver(outbox: &work_mail::Shared, key: &str) {
        for _ in 0..250 {
            if !outbox.lock().unwrap().sent.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let sent = outbox.lock().unwrap().sent.clone();
        assert_eq!(sent.len(), 1, "{sent:#?}");
        assert_eq!(sent[0].to, "owner@example.com");
        assert!(sent[0].subject.starts_with(key), "{sent:#?}");
    }

    async fn board(app: &Arc<App>) -> Board {
        let store = &app.store;
        // The work roles are IAM's own (its migration 0007_work); the tests'
        // stand-in for IAM gets them as lib/iam has them.
        let pool = store.pool_for_user(&Uuid::new_v4()).await.unwrap();
        for (role, permissions) in iam::WORK_ROLES {
            sqlx::query("INSERT INTO roles (name, permissions, description) VALUES ($1, $2, '')")
                .bind(role)
                .bind(permissions)
                .execute(&pool)
                .await
                .unwrap();
        }
        let mut callers = Vec::new();
        for (name, role) in [
            ("owner", Some(iam::WORK_OWNER)),
            ("reviewer", Some(iam::WORK_REVIEWER)),
            ("drive", Some(iam::WORK_AGENT)),
            ("member", None),
        ] {
            let id = testing::member(store, &format!("{name}@example.com")).await;
            if let Some(role) = role {
                testing::grant(store, &id, role).await;
            }
            let key = testing::session(store, &id).await;
            callers.push(Caller {
                name,
                id,
                key,
                role,
            });
        }
        Board {
            app: app.clone(),
            callers,
        }
    }

    /// Every route from proposal to done, each let through only for whoever
    /// holds its permission, and every write naming its caller in the log.
    #[tokio::test]
    async fn each_route_lets_in_only_whoever_holds_its_permission() {
        use work::EventKind as K;
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let b = board(&t.app).await;
        let (get, post, patch) = (Method::GET, Method::POST, Method::PATCH);
        let ok = StatusCode::OK;

        // Proposed by a reviewer; a priority with it takes work.plan.
        let proposal = json!({"title": "Routes", "body": "add them", "repo": "uzcode/uzcode"});
        let made = b
            .step(
                "reviewer",
                post.clone(),
                "/work",
                Some(proposal),
                "work.propose",
                StatusCode::CREATED,
            )
            .await;
        let key = made.body["key"].as_str().unwrap().to_string();
        assert_eq!(made.body["state"], "proposal");
        b.last_is(&key, "reviewer", K::Transition).await;
        let planned = json!({"title": "Soon", "repo": "uzcode/uzcode", "priority": 3});
        let answer = b.call("reviewer", &post, "/work", Some(planned)).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
        assert_eq!(answer.body["missing"], "work.plan");

        // A body is enough: its first line is the title, and no repo is named.
        let answer = b
            .call(
                "reviewer",
                &post,
                "/work",
                Some(json!({"body": "Only this."})),
            )
            .await;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
        assert_eq!(answer.body["title"], "Only this.");
        assert_eq!(answer.body["auto_title"], true);
        assert_eq!(answer.body["repo"], Value::Null);
        let answer = b.call("reviewer", &post, "/work", Some(json!({}))).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);

        // Drafted from issues (#225): under the caller's name, marked with
        // the model, linked to its issues; drafted from none is refused.
        let drafted = json!({
            "title": "Drafted", "body": "from the issue", "repo": "uzcode/uzcode",
            "drafted_with": "a-model",
            "links": [{"kind": "forgejo_issue", "target": "uzcode/uzcode#225"}],
        });
        let made = b
            .step(
                "reviewer",
                post.clone(),
                "/work",
                Some(drafted),
                "work.propose",
                StatusCode::CREATED,
            )
            .await;
        assert_eq!(made.body["state"], "proposal");
        assert_eq!(made.body["drafted_with"], "a-model");
        assert_eq!(made.body["created_by"], b.who("reviewer").id.to_string());
        let drafted_key = made.body["key"].as_str().unwrap();
        let shown = b
            .call("reviewer", &get, &format!("/work/{drafted_key}"), None)
            .await;
        assert_eq!(
            shown.body["links"],
            json!([{"kind": "forgejo_issue", "target": "uzcode/uzcode#225", "relation": null}]),
            "{}",
            shown.body
        );
        let unlinked =
            json!({"title": "Drafted", "repo": "uzcode/uzcode", "drafted_with": "a-model"});
        let answer = b.call("reviewer", &post, "/work", Some(unlinked)).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);

        let path = |tail: &str| format!("/work/{key}{tail}");
        let listed = b
            .step("drive", get.clone(), "/work", None, "work.read", ok)
            .await;
        assert!(
            listed.body["packages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["key"] == key.as_str()),
            "{}",
            listed.body
        );
        let column = b.call("drive", &get, "/work?state=backlog", None).await;
        assert_eq!(column.body["packages"], json!([]), "{}", column.body);
        let bad = b.call("drive", &get, "/work?state=soon", None).await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);

        let edited = json!({"body": "add them all"});
        let answer = b
            .step(
                "reviewer",
                patch,
                &path(""),
                Some(edited),
                "work.propose",
                ok,
            )
            .await;
        assert_eq!(answer.body["body"], "add them all");
        b.last_is(&key, "reviewer", K::Edit).await;

        // Drive puts it in plain words, for the result it's for.
        let plain = json!({"body": "add all routes", "project": "Work packages have an API"});
        let answer = b
            .step(
                "drive",
                post.clone(),
                &path("/rewrite"),
                Some(plain),
                iam::WORK_RUN,
                ok,
            )
            .await;
        assert_eq!(answer.body["body"], "add all routes");
        assert_eq!(answer.body["project"], "P-1");
        b.last_is(&key, "drive", K::Edit).await;
        let back = json!({"body": "add them all"});
        b.call("reviewer", &Method::PATCH, &path(""), Some(back))
            .await;
        // A part of it shows on its page and holds it up on the board.
        let part = json!({"body": "add one", "part_of": key});
        let part = b.call("reviewer", &post, "/work", Some(part)).await;
        let part = part.body["key"].as_str().unwrap().to_string();
        let shown = b.call("reviewer", &get, &path(""), None).await.body;
        assert_eq!(shown["parts"][0]["key"], part.as_str(), "{shown}");
        assert_eq!(shown["blockers"][0]["key"], part.as_str(), "{shown}");
        assert_eq!(
            shown["in_project"]["title"], "Work packages have an API",
            "{shown}"
        );
        let listed = b.call("reviewer", &get, "/work", None).await.body;
        assert_eq!(listed["blocked_by"][&key], json!([part]), "{listed}");
        assert_eq!(
            listed["projects"][0]["why"],
            "nothing in it is approved yet"
        );
        let unread = json!({"sha": work::body_sha("add them all")});
        let answer = b
            .call("owner", &post, &path("/approve"), Some(unread))
            .await;
        assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
        let gone = format!("/work/{part}/drop");
        b.call("owner", &post, &gone, Some(json!({}))).await;

        // Approving pins the body it was shown: the old one is refused.
        let stale = json!({"sha": work::body_sha("add them")});
        let answer = b.call("owner", &post, &path("/approve"), Some(stale)).await;
        assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
        let sha = json!({"sha": work::body_sha("add them all")});
        let answer = b
            .step(
                "owner",
                post.clone(),
                &path("/approve"),
                Some(sha),
                "work.approve",
                ok,
            )
            .await;
        assert_eq!(answer.body["state"], "backlog");
        assert_eq!(answer.body["approved_by"], b.who("owner").id.to_string());
        b.last_is(&key, "owner", K::Transition).await;

        let answer = b
            .step(
                "owner",
                post.clone(),
                &path("/plan"),
                Some(json!({"priority": 5})),
                "work.plan",
                ok,
            )
            .await;
        assert_eq!(answer.body["priority"], 5);
        b.last_is(&key, "owner", K::Edit).await;

        // Drive takes it, says how it's going, parks it; a person answers.
        let taken = b
            .step("drive", post.clone(), "/work/next", None, iam::WORK_RUN, ok)
            .await;
        assert_eq!(taken.body["key"], key.as_str());
        assert_eq!(taken.body["state"], "in_progress");
        b.last_is(&key, "drive", K::Transition).await;
        let none = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(none.status, StatusCode::NO_CONTENT, "{}", none.body);

        let update = json!({"body": "halfway"});
        b.step(
            "drive",
            post.clone(),
            &path("/events"),
            Some(update),
            iam::WORK_RUN,
            StatusCode::NO_CONTENT,
        )
        .await;
        b.last_is(&key, "drive", K::Update).await;

        // Drive may give it a better title, and nothing else of it.
        let title = json!({"title": "Every route", "body": "do less"});
        let answer = b
            .step(
                "drive",
                post.clone(),
                &path("/title"),
                Some(title),
                iam::WORK_RUN,
                ok,
            )
            .await;
        assert_eq!(answer.body["title"], "Every route");
        assert_eq!(answer.body["body"], "add them all");
        b.last_is(&key, "drive", K::Edit).await;

        // A person's comment moves nothing here; an empty one is refused.
        b.step(
            "reviewer",
            post.clone(),
            &path("/comments"),
            Some(json!({"body": "mind the docs"})),
            "work.answer",
            ok,
        )
        .await;
        b.last_is(&key, "reviewer", K::Comment).await;
        let shown = b.call("reviewer", &get, &path(""), None).await;
        assert_eq!(shown.body["state"], "in_progress");
        let empty = json!({"body": " "});
        let answer = b
            .call("reviewer", &post, &path("/comments"), Some(empty))
            .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);

        let question = json!({"question": "which way?", "options": ["left", "right"]});
        let answer = b
            .step(
                "drive",
                post.clone(),
                &path("/park"),
                Some(question),
                iam::WORK_RUN,
                ok,
            )
            .await;
        assert_eq!(answer.body["state"], "parked");
        b.last_is(&key, "drive", K::Decision).await;

        let answer = b
            .step(
                "reviewer",
                post.clone(),
                &path("/answer"),
                Some(json!({"answer": "left"})),
                "work.answer",
                ok,
            )
            .await;
        assert_eq!(answer.body["state"], "backlog");
        b.last_is(&key, "reviewer", K::Answer).await;

        // Handed in with what it made, reopened, handed in, accepted.
        b.call("drive", &post, "/work/next", None).await;
        // This board has no account on a forge: nothing to push with, and
        // nothing to merge.
        let answer = b
            .step("drive", get.clone(), "/work/forge", None, iam::WORK_RUN, ok)
            .await;
        assert_eq!(answer.body["ready"], false);
        let answer = b
            .step(
                "drive",
                post.clone(),
                &path("/forge"),
                Some(json!({})),
                iam::WORK_RUN,
                StatusCode::CONFLICT,
            )
            .await;
        let why = answer.body["detail"].as_str().unwrap();
        assert!(why.contains("no forge account"), "{why}");
        let answer = b
            .step(
                "drive",
                post.clone(),
                &path("/merge"),
                None,
                iam::WORK_RUN,
                StatusCode::CONFLICT,
            )
            .await;
        let why = answer.body["detail"].as_str().unwrap();
        assert!(why.contains("no forge account"), "{why}");
        for (tail, body) in [
            ("/issues", json!({"title": "It's broken"})),
            (
                "/issues/comment",
                json!({"issue": "a/b#1", "body": "Done."}),
            ),
        ] {
            let refused = StatusCode::CONFLICT;
            let answer = b
                .step(
                    "drive",
                    post.clone(),
                    &path(tail),
                    Some(body),
                    iam::WORK_RUN,
                    refused,
                )
                .await;
            let why = answer.body["detail"].as_str().unwrap();
            assert!(why.contains("can't write on issues"), "{why}");
        }
        let summary = json!({
            "summary": "added them",
            "links": [{"kind": "commit", "target": "uzcode/uzcode@bb9e5a17"}],
        });
        let answer = b
            .step(
                "drive",
                post.clone(),
                &path("/review"),
                Some(summary.clone()),
                iam::WORK_RUN,
                ok,
            )
            .await;
        assert_eq!(answer.body["state"], "review");
        let answer = b
            .step(
                "reviewer",
                post.clone(),
                &path("/reopen"),
                Some(json!({"notes": "and tests"})),
                "work.accept",
                ok,
            )
            .await;
        // Back in the backlog, where drive takes it up again.
        assert_eq!(answer.body["state"], "backlog");
        b.last_is(&key, "reviewer", K::Answer).await;
        let again = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(again.body["key"], key.as_str());
        b.call("drive", &post, &path("/review"), Some(summary.clone()))
            .await;
        // A comment on a review reopens it.
        let said = json!({"body": "look again"});
        let answer = b
            .call("reviewer", &post, &path("/comments"), Some(said))
            .await;
        assert_eq!(answer.body["state"], "backlog", "{}", answer.body);
        b.last_is(&key, "reviewer", K::Answer).await;
        b.call("drive", &post, "/work/next", None).await;
        b.call("drive", &post, &path("/review"), Some(summary))
            .await;
        let answer = b
            .step(
                "reviewer",
                post.clone(),
                &path("/accept"),
                None,
                "work.accept",
                ok,
            )
            .await;
        assert_eq!(answer.body["state"], "done");
        b.last_is(&key, "reviewer", K::Transition).await;

        let issue = json!({"kind": "forgejo_issue", "target": "uzcode/uzcode#221"});
        let answer = b
            .step(
                "owner",
                post.clone(),
                &path("/links"),
                Some(issue),
                "work.propose",
                ok,
            )
            .await;
        assert_eq!(
            answer.body["links"].as_array().unwrap().len(),
            2,
            "{}",
            answer.body
        );
        b.last_is(&key, "owner", K::Edit).await;

        // The log, with the links and who everyone in it is.
        let shown = b.step("drive", get, &path(""), None, "work.read", ok).await;
        assert_eq!(shown.body["state"], "done");
        let events = shown.body["events"].as_array().unwrap();
        assert_eq!(events.len(), b.events(&key).await.len());
        for event in events {
            let actor = event["actor"].as_str().unwrap();
            let name = shown.body["people"][actor].as_str().unwrap_or_default();
            assert!(
                name.ends_with("@example.com"),
                "{event}: {}",
                shown.body["people"]
            );
        }
        let links: Vec<&str> = shown.body["links"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["target"].as_str().unwrap())
            .collect();
        assert_eq!(links, ["uzcode/uzcode@bb9e5a17", "uzcode/uzcode#221"]);

        // Another dropped before it's approved.
        let other = json!({"title": "Not this", "repo": "uzcode/uzcode"});
        let other = b.call("reviewer", &post, "/work", Some(other)).await;
        let other = other.body["key"].as_str().unwrap().to_string();
        let answer = b
            .step(
                "owner",
                post.clone(),
                &format!("/work/{other}/drop"),
                Some(json!({"reason": "not needed"})),
                "work.approve",
                ok,
            )
            .await;
        assert_eq!(answer.body["state"], "dropped");
        b.last_is(&other, "owner", K::Transition).await;
    }

    /// Having a build watched approves what the board makes of it, so it
    /// takes the permission for that, and drive can't.
    #[tokio::test]
    async fn only_an_approver_has_a_build_watched() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let b = board(&t.app).await;
        let (get, post) = (Method::GET, Method::POST);
        let none = b.call("drive", &get, "/work/watches", None).await;
        assert_eq!(none.status, StatusCode::OK, "{}", none.body);
        assert_eq!(none.body["watches"], json!([]));
        let sha = work::body_sha(none.body["body"].as_str().unwrap());
        let one = json!({"repo": "o/r", "workflow": "build.yaml", "sha": sha,
                         "needs": ["tool:cargo"]});
        for (path, body) in [("/work/watches", &one), ("/work/watches/stop", &one)] {
            let no = b.call("drive", &post, path, Some(body.clone())).await;
            assert_eq!(no.status, StatusCode::FORBIDDEN, "{}", no.body);
            assert_eq!(no.body["missing"], "work.approve");
        }
        let seen = b
            .call("owner", &post, "/work/watches", Some(one.clone()))
            .await;
        assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
        assert_eq!(seen.body["watches"][0]["workflow"], "build.yaml");
        assert_eq!(
            seen.body["watches"][0]["approved_by"],
            b.who("owner").id.to_string()
        );
        let mut other = one.clone();
        other["workflow"] = json!("../build.yaml");
        let bad = b.call("owner", &post, "/work/watches", Some(other)).await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.body);
        let stop = async || {
            b.call("owner", &post, "/work/watches/stop", Some(one.clone()))
                .await
        };
        assert_eq!(stop().await.body["watches"], json!([]));
        assert_eq!(stop().await.status, StatusCode::NOT_FOUND);
    }

    /// A person sets the budget and the day's limit, drive says what it used
    /// and parks what's past it, and neither does the other's.
    #[tokio::test]
    async fn budgets_are_set_by_people_and_reported_by_drive() {
        use work::EventKind as K;
        let outbox = work_mail::Shared::default();
        let Some(t) = testing::app(|s| s.mail = Mail::Memory(outbox.clone())).await else {
            return;
        };
        let b = board(&t.app).await;
        let (get, post, ok) = (Method::GET, Method::POST, StatusCode::OK);
        let minute = json!({"title": "A minute", "body": "do it", "budget": {"ms": 60_000}});
        let answer = b
            .call("reviewer", &post, "/work", Some(minute.clone()))
            .await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
        let made = b.call("owner", &post, "/work", Some(minute)).await;
        assert_eq!(made.body["budget_ms"], 60_000, "{}", made.body);
        let key = made.body["key"].as_str().unwrap().to_string();
        let path = |tail: &str| format!("/work/{key}{tail}");
        let budget = json!({"budget": {"ms": 60_000, "tokens": 5000}});
        let plan = path("/plan");
        let answer = b
            .step("owner", post.clone(), &plan, Some(budget), "work.plan", ok)
            .await;
        assert_eq!(answer.body["left_tokens"], 5000, "{}", answer.body);
        b.last_is(&key, "owner", K::Edit).await;
        let sha = json!({"sha": work::body_sha("do it")});
        b.call("owner", &post, &path("/approve"), Some(sha)).await;
        b.call("drive", &post, "/work/next", None).await;

        let early = b
            .call("drive", &post, &path("/over-budget"), Some(json!({})))
            .await;
        assert_eq!(early.status, StatusCode::CONFLICT, "{}", early.body);
        let used = json!({"turn": "20261231-101500-dev", "ms": 61_000, "tokens": 4000});
        let answer = b
            .step(
                "drive",
                post.clone(),
                &path("/usage"),
                Some(used),
                iam::WORK_RUN,
                ok,
            )
            .await;
        assert_eq!(answer.body["left_ms"], -1000, "{}", answer.body);
        let answer = b
            .step(
                "drive",
                post.clone(),
                &path("/over-budget"),
                Some(json!({"kept": "on wp-1"})),
                iam::WORK_RUN,
                ok,
            )
            .await;
        assert_eq!(answer.body["state"], "parked", "{}", answer.body);
        assert_eq!(answer.body["over_budget"], "asked");
        b.last_is(&key, "drive", K::Decision).await;
        only_mail_is_to_the_approver(&outbox, &key).await;

        let limit = json!({"ms": 60_000, "zone": "Europe/Berlin"});
        let day = b
            .step(
                "owner",
                post.clone(),
                "/work/limits",
                Some(limit),
                "work.plan",
                ok,
            )
            .await;
        assert_eq!(day.body["paused"], true, "{}", day.body);
        let listed = b.call("reviewer", &get, "/work", None).await.body;
        assert_eq!(listed["day"]["used_ms"], 61_000, "{listed}");
        assert_eq!(listed["day"]["limit_ms"], 60_000);
        let again = json!({"answer": "1"});
        b.call("owner", &post, &path("/answer"), Some(again)).await;
        let none = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(none.status, StatusCode::NO_CONTENT, "{}", none.body);
        b.call("owner", &post, "/work/limits", Some(json!({})))
            .await;
        let taken = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(taken.body["left_ms"], 60_000, "{}", taken.body);
    }

    /// Drive's runway and review (#228): it proposes under its own name,
    /// can't approve or edit what it proposed, and parks a coming package
    /// from the backlog with its question, whose answer waits for a person's
    /// approval too.
    #[tokio::test]
    async fn drive_proposes_and_asks_ahead_but_approves_nothing() {
        use work::EventKind as K;
        let outbox = work_mail::Shared::default();
        let Some(t) = testing::app(|s| s.mail = Mail::Memory(outbox.clone())).await else {
            return;
        };
        let b = board(&t.app).await;
        let post = Method::POST;
        let ok = StatusCode::OK;
        let first = json!({"title": "The board", "repo": "uzcode/uzcode"});
        let first = b.call("reviewer", &post, "/work", Some(first)).await;
        let first = first.body["key"].as_str().unwrap().to_string();
        let missing = json!({
            "title": "Tests for the board", "body": "add them", "repo": "uzcode/uzcode",
            "links": [{"kind": "package", "target": first, "relation": "relates"}],
        });
        let made = b
            .step(
                "drive",
                post.clone(),
                "/work/proposals",
                Some(missing),
                iam::WORK_RUN,
                StatusCode::CREATED,
            )
            .await;
        assert_eq!(made.body["state"], "proposal");
        assert_eq!(made.body["created_by"], b.who("drive").id.to_string());
        assert_eq!(made.body["priority"], 0);
        assert!(made.body["drafted_with"].is_null());
        let key = made.body["key"].as_str().unwrap().to_string();
        b.last_is(&key, "drive", K::Edit).await;
        let path = |tail: &str| format!("/work/{key}{tail}");

        let sha = json!({"sha": work::body_sha("add them")});
        let answer = b
            .call("drive", &post, &path("/approve"), Some(sha.clone()))
            .await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
        let edit = json!({"body": "add them, and approve yourself"});
        let answer = b.call("drive", &Method::PATCH, &path(""), Some(edit)).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
        let answer = b.call("owner", &post, &path("/approve"), Some(sha)).await;
        assert_eq!(answer.body["state"], "backlog", "{}", answer.body);

        // The runway asks ahead: parked from the backlog, answered back to
        // a proposal with the answer in its body.
        let question = json!({"question": "which database?", "options": ["pg", "sqlite"]});
        let answer = b.call("drive", &post, &path("/park"), Some(question)).await;
        assert_eq!(answer.status, ok, "{}", answer.body);
        assert_eq!(answer.body["state"], "parked");
        b.last_is(&key, "drive", K::Decision).await;
        only_mail_is_to_the_approver(&outbox, &key).await;
        let none = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(none.status, StatusCode::NO_CONTENT, "{}", none.body);
        let answer = b
            .call(
                "owner",
                &post,
                &path("/answer"),
                Some(json!({"answer": "pg"})),
            )
            .await;
        assert_eq!(answer.body["state"], "proposal", "{}", answer.body);
        let none = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(none.status, StatusCode::NO_CONTENT, "{}", none.body);
        let sha = json!({"sha": work::body_sha(answer.body["body"].as_str().unwrap())});
        let answer = b.call("owner", &post, &path("/approve"), Some(sha)).await;
        assert_eq!(answer.body["state"], "backlog", "{}", answer.body);
        let taken = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(taken.body["key"], key.as_str());
    }

    /// The log says where each approval was made, by the credential it came
    /// with, a part's too; a package with no text is refused, saying why.
    #[tokio::test]
    async fn an_approval_says_where_it_was_made() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let b = board(&t.app).await;
        let post = Method::POST;
        let owner = b.who("owner").id;
        let key = testing::key(&t.app.store, &owner, &["work.approve"]).await;
        let token = testing::access_token(&owner, "uz-work", &["work.approve"]);
        let sha = work::body_sha("do it");
        for (header, value, via) in [
            (
                "cookie",
                format!("uz_session={}", b.who("owner").key),
                "console",
            ),
            ("x-api-key", key, "api-key"),
            ("authorization", format!("Bearer {token}"), "uz-work"),
        ] {
            let whole = json!({"title": "The whole", "body": "do it"});
            let whole = b.call("reviewer", &post, "/work", Some(whole)).await.body;
            let whole = whole["key"].as_str().unwrap();
            let part = json!({"title": "A part", "body": "do it", "part_of": whole});
            let part = b.call("reviewer", &post, "/work", Some(part)).await.body;
            let part = part["key"].as_str().unwrap();
            let approval = json!({"sha": sha, "parts": {part: sha}});
            let request = Request::post(format!("/work/{whole}/approve"))
                .header(header, value)
                .header("content-type", "application/json")
                .body(Body::from(approval.to_string()))
                .unwrap();
            let answer = testing::request_app(&t.app, request).await;
            assert_eq!(answer.status, StatusCode::OK, "{via}: {}", answer.body);
            for key in [whole, part] {
                let shown = b
                    .call("reviewer", &Method::GET, &format!("/work/{key}"), None)
                    .await;
                let events = shown.body["events"].as_array().unwrap();
                assert_eq!(events[0]["via"], Value::Null, "{}", shown.body);
                assert_eq!(events.last().unwrap()["via"], via, "{}", shown.body);
            }
        }

        let empty = json!({"title": "Only a title"});
        let empty = b.call("reviewer", &post, "/work", Some(empty)).await.body;
        let empty = empty["key"].as_str().unwrap();
        let sha = json!({"sha": work::body_sha("")});
        let answer = b
            .call("owner", &post, &format!("/work/{empty}/approve"), Some(sha))
            .await;
        assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
        assert!(
            answer.body["detail"]
                .as_str()
                .unwrap()
                .contains("has no text"),
            "{}",
            answer.body
        );
    }

    /// Two uz as drive at a time: each takes a package of its own, which
    /// says whose it is, and neither moves the other's.
    #[tokio::test]
    async fn each_uz_has_the_package_it_took() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let b = board(&t.app).await;
        let post = Method::POST;
        for body in ["one", "two", "three"] {
            let made = b
                .call("owner", &post, "/work", Some(json!({"body": body})))
                .await;
            let key = made.body["key"].as_str().unwrap().to_string();
            let sha = json!({"sha": work::body_sha(body)});
            b.call("owner", &post, &format!("/work/{key}/approve"), Some(sha))
                .await;
        }
        let uz = async |worker: &str, path: &str, body: Value| {
            let request = Request::builder()
                .method("POST")
                .uri(path)
                .header("x-api-key", &b.who("drive").key)
                .header(WORKER_HEADER, worker)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            testing::request_app(&b.app, request).await
        };
        // Both ask at once.
        let (one, two) = tokio::join!(
            uz("dev-1", "/work/next", json!({})),
            uz("dev-2", "/work/next", json!({}))
        );
        let (one, two) = (one.body, two.body);
        assert_eq!(
            (&one["worker"], &two["worker"]),
            (&json!("dev-1"), &json!("dev-2"))
        );
        assert_ne!(one["key"], two["key"]);
        let key = one["key"].as_str().unwrap();

        let path = |tail: &str| format!("/work/{key}{tail}");
        for (tail, body) in [
            ("/review", json!({"summary": "done"})),
            ("/park", json!({"question": "which?"})),
            ("/title", json!({"title": "Better"})),
            ("/return", json!({"why": "stopped"})),
            ("/alive", json!({})),
            ("/forge", json!({})),
            ("/merge", json!({})),
            ("/issues", json!({"title": "It's broken"})),
            (
                "/issues/comment",
                json!({"issue": "a/b#1", "body": "Done."}),
            ),
        ] {
            let refused = uz("dev-2", &path(tail), body.clone()).await;
            assert_eq!(
                refused.status,
                StatusCode::CONFLICT,
                "{tail}: {}",
                refused.body
            );
            let detail = refused.body["detail"].as_str().unwrap();
            assert!(detail.contains("another uz, dev-1"), "{detail}");
            // Nor does one that doesn't say who it is.
            let refused = b.call("drive", &post, &path(tail), Some(body)).await;
            assert_eq!(
                refused.status,
                StatusCode::CONFLICT,
                "{tail}: {}",
                refused.body
            );
        }
        let there = uz("dev-1", &path("/alive"), json!({})).await;
        assert_eq!(there.status, StatusCode::NO_CONTENT, "{}", there.body);
        let shown = b.call("owner", &Method::GET, &path(""), None).await;
        assert!(shown.body["alive_at"].is_string(), "{}", shown.body);
        assert_eq!(shown.body["silent"], false);
        // Given back, and taken up again before the third by the one that had it.
        let back = uz("dev-1", &path("/return"), json!({"why": "stopped"})).await;
        assert_eq!(back.body["state"], "backlog", "{}", back.body);
        let first = json!({"first": key});
        let again = uz("dev-1", "/work/next", first).await;
        assert_eq!(again.body["key"], key);
        // Anyone at drive may write in the log, which names them.
        let noted = uz("dev-2", &path("/events"), json!({"body": "seen"})).await;
        assert_eq!(noted.status, StatusCode::NO_CONTENT, "{}", noted.body);
        let titled = uz("dev-1", &path("/title"), json!({"title": "Better"})).await;
        assert_eq!(titled.status, StatusCode::OK, "{}", titled.body);
        let handed = uz("dev-1", &path("/review"), json!({"summary": "done"})).await;
        assert_eq!(handed.body["state"], "review", "{}", handed.body);
        assert_eq!(handed.body["worker"], "dev-1", "still says who did it");
        let wrote: Vec<_> = b
            .events(key)
            .await
            .into_iter()
            .map(|e| e.worker.unwrap_or_default())
            .collect();
        assert_eq!(
            wrote,
            ["", "", "dev-1", "dev-1", "dev-1", "dev-2", "dev-1", "dev-1"]
        );

        // Reopened, whoever takes it next has it; one without a name leaves
        // it to any.
        let notes = json!({"notes": "more"});
        b.call("owner", &post, &path("/reopen"), Some(notes)).await;
        let again = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(again.body["key"], key);
        assert_eq!(again.body["worker"], Value::Null);
        let handed = uz("dev-2", &path("/review"), json!({"summary": "done"})).await;
        assert_eq!(handed.status, StatusCode::OK, "{}", handed.body);

        let bad = uz("no spaces", "/work/next", json!({})).await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.body);
    }

    /// A package's needs, from the proposal to the uz that has them: who may
    /// set them, and what the board says of one no uz can take.
    #[tokio::test]
    async fn a_package_waits_for_a_uz_that_has_what_it_needs() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let b = board(&t.app).await;
        let (get, post) = (Method::GET, Method::POST);
        let made = b
            .call(
                "owner",
                &post,
                "/work",
                Some(json!({"body": "deploy it", "needs": ["Kube:core"]})),
            )
            .await;
        assert_eq!(made.body["needs"], json!(["kube:core"]), "{}", made.body);
        let key = made.body["key"].as_str().unwrap().to_string();
        let path = |tail: &str| format!("/work/{key}{tail}");
        let bad = json!({"body": "x", "needs": ["silvermoon"]});
        let refused = b.call("owner", &post, "/work", Some(bad)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
        let sha = json!({"sha": work::body_sha("deploy it")});
        b.call("owner", &post, &path("/approve"), Some(sha)).await;

        // One from before needs sends nothing, and gets nothing.
        let none = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(none.status, StatusCode::NO_CONTENT, "{}", none.body);
        let seen = b.call("owner", &get, "/work", None).await;
        assert_eq!(seen.body["waits_for"][&key], json!(["kube:core"]));
        let shown = b.call("owner", &get, &path(""), None).await;
        assert_eq!(shown.body["waits_for"], json!(["kube:core"]));

        // Drive adds a need, and never takes one away or plans.
        let needs = json!({"needs": ["secret:cloudflare"]});
        let added = b
            .call("drive", &post, &path("/needs"), Some(needs.clone()))
            .await;
        assert_eq!(
            added.body["needs"],
            json!(["kube:core", "secret:cloudflare"]),
            "{}",
            added.body
        );
        let refused = b.call("drive", &post, &path("/plan"), Some(needs)).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        let nothing = b
            .call("owner", &post, &path("/plan"), Some(json!({})))
            .await;
        assert_eq!(nothing.status, StatusCode::BAD_REQUEST);
        let planned = json!({"needs": ["kube:core"], "priority": 3});
        let planned = b.call("owner", &post, &path("/plan"), Some(planned)).await;
        assert_eq!(planned.body["needs"], json!(["kube:core"]));
        assert_eq!(
            (&planned.body["priority"], &planned.body["state"]),
            (&json!(3), &json!("backlog"))
        );
        let has = json!({"has": ["kube:core", "os:linux"], "machine": "desk"});
        let taken = b.call("drive", &post, "/work/next", Some(has)).await;
        assert_eq!(taken.body["key"], key.as_str(), "{}", taken.body);
    }

    /// A package held until a set time: who may hold it, and what the board
    /// says of it meanwhile.
    #[tokio::test]
    async fn a_package_waits_until_a_set_time() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let b = board(&t.app).await;
        let (get, post) = (Method::GET, Method::POST);
        let body = json!({"body": "delete the old bastion"});
        let made = b.call("owner", &post, "/work", Some(body)).await;
        let key = made.body["key"].as_str().unwrap().to_string();
        let path = |tail: &str| format!("/work/{key}{tail}");
        let sha = json!({"sha": work::body_sha("delete the old bastion")});
        b.call("owner", &post, &path("/approve"), Some(sha)).await;
        b.call("drive", &post, "/work/next", None).await;

        let until = (Utc::now() + chrono::Duration::hours(26)).to_rfc3339();
        let hold = json!({"until": until, "what": "a day since it was switched off"});
        let refused = b
            .call("owner", &post, &path("/hold"), Some(hold.clone()))
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
        for bad in ["tomorrow", "2027-01-31", "2020-01-31T14:30:00Z"] {
            let bad = json!({"until": bad, "what": "x"});
            let refused = b.call("drive", &post, &path("/hold"), Some(bad)).await;
            assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        }
        let held = b.call("drive", &post, &path("/hold"), Some(hold)).await;
        assert_eq!(held.status, StatusCode::OK, "{}", held.body);
        assert_eq!(held.body["state"], "backlog");
        let none = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(none.status, StatusCode::NO_CONTENT, "{}", none.body);
        let seen = b.call("owner", &get, "/work", None).await;
        let shown = &seen.body["packages"][0];
        assert_eq!(shown["held_for"], "a day since it was switched off");
        assert!(shown["held_until"].is_string(), "{shown}");

        // A person who plans sets it, and lets it go; drive doesn't.
        let free = json!({"held_until": ""});
        let refused = b
            .call("drive", &post, &path("/plan"), Some(free.clone()))
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        let later = json!({"held_until": "2020-01-31T14:30:00Z", "held_for": "x"});
        let refused = b.call("owner", &post, &path("/plan"), Some(later)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        let freed = b.call("owner", &post, &path("/plan"), Some(free)).await;
        assert_eq!(freed.body["held_until"], Value::Null, "{}", freed.body);
        let taken = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(taken.body["key"], key.as_str(), "{}", taken.body);
    }

    /// A package hands in a document with a picture: whoever may read the
    /// package reads it, nobody else gets any of it, its files go out as
    /// nothing a browser runs, and a delivery stays as it was.
    #[tokio::test]
    async fn a_package_hands_in_documents_that_stay_as_they_were() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let b = board(&t.app).await;
        let (get, post) = (Method::GET, Method::POST);
        let (ok, created) = (StatusCode::OK, StatusCode::CREATED);
        let store = &t.app.store;
        let owner = b.who("owner").id;
        let new = NewPackage {
            title: "Report",
            body: "write a report",
            ..NewPackage::default()
        };
        let package = store.create_work_package(&owner, new).await.unwrap();
        let key = package.key.as_str();
        let approve = json!({"sha": work::body_sha(&package.body)});
        let path = format!("/work/{key}/approve");
        let approved = b.call("owner", &post, &path, Some(approve)).await;
        assert_eq!(approved.status, ok, "{}", approved.body);

        let documents = format!("/work/{key}/documents");
        let png = b"\x89PNG\r\n\x1a\n".to_vec();
        let svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>";
        let first = json!({
            "body": "# What we found\n\n![a chart](images/a chart.png)",
            "files": [
                {"name": "images/a chart.png", "content": BASE64.encode(&png)},
                {"name": "drawn.svg", "content": BASE64.encode(svg)},
            ],
        });
        // Only while a uz is on it.
        let early = b
            .call("drive", &post, &documents, Some(first.clone()))
            .await;
        assert_eq!(early.status, StatusCode::CONFLICT, "{}", early.body);
        let next = b
            .call("drive", &post, "/work/next", Some(json!({"has": []})))
            .await;
        assert_eq!(next.body["key"], key, "{}", next.body);

        let handed = b
            .step(
                "drive",
                post.clone(),
                &documents,
                Some(first.clone()),
                iam::WORK_RUN,
                created,
            )
            .await;
        assert_eq!(handed.body["version"], 1);
        assert_eq!(handed.body["title"], "What we found");
        b.last_is(key, "drive", work::EventKind::Update).await;
        // Sent again, it's the one that's there.
        let again = b.call("drive", &post, &documents, Some(first)).await;
        assert_eq!(again.body, handed.body);
        // A second one, bigger than other requests may be.
        let big = vec![7u8; 3_000_000];
        let second = json!({
            "body": "# What we found since",
            "files": [{"name": "runs.html", "content": BASE64.encode(&big)}],
        });
        let handed = b.call("drive", &post, &documents, Some(second)).await;
        assert_eq!(handed.body["version"], 2, "{}", handed.body);

        let shown = b
            .call("reviewer", &get, &format!("/work/{key}"), None)
            .await;
        assert_eq!(shown.body["document"], 2);
        assert_eq!(shown.body["documents"].as_array().unwrap().len(), 2);

        let read = b
            .step(
                "reviewer",
                get.clone(),
                &format!("{documents}/1"),
                None,
                "work.read",
                ok,
            )
            .await;
        assert_eq!(
            read.body["body"],
            "# What we found\n\n![a chart](images/a chart.png)"
        );
        assert_eq!(
            read.body["files"],
            json!([
                {"name": "drawn.svg", "media_type": "image/svg+xml", "size": svg.len()},
                {"name": "images/a chart.png", "media_type": "image/png", "size": png.len()},
            ])
        );
        assert_eq!(read.body["versions"].as_array().unwrap().len(), 2);

        for (file, kind, own) in [
            ("1/files/images/a%20chart.png", "image/png", "a%20chart.png"),
            ("1/files/drawn.svg", "image/svg+xml", "drawn.svg"),
            ("2/files/runs.html", "application/octet-stream", "runs.html"),
        ] {
            let path = format!("{documents}/{file}");
            let sent = b
                .step("reviewer", get.clone(), &path, None, "work.read", ok)
                .await;
            let header = |name: &str| sent.headers[name].to_str().unwrap().to_string();
            assert_eq!(header("content-type"), kind);
            assert_eq!(header("x-content-type-options"), "nosniff");
            assert!(header("content-security-policy").ends_with("; sandbox"));
            assert_eq!(header("cache-control"), "private, no-store");
            assert_eq!(
                header("content-disposition"),
                format!("attachment; filename*=UTF-8''{own}")
            );
            // Nobody logged in gets nothing.
            let nobody = Request::builder().uri(&path).body(Body::empty()).unwrap();
            let nobody = testing::request_app(&t.app, nobody).await;
            assert_eq!(nobody.status, StatusCode::UNAUTHORIZED);
        }
        let bytes = store.work_document_file(key, 1, "images/a chart.png");
        assert_eq!(bytes.await.unwrap(), png);
        for missing in ["3", "1/files/runs.html", "1/files/..%2F..%2Fetc%2Fpasswd"] {
            let answer = b
                .call("owner", &get, &format!("{documents}/{missing}"), None)
                .await;
            assert_eq!(answer.status, StatusCode::NOT_FOUND, "{missing}");
        }

        // No word of a delivery can be changed after it, or taken out.
        let pool = store.work_pool().await.unwrap();
        for change in [
            "UPDATE work_package_documents SET body = 'other'",
            "DELETE FROM work_package_documents",
            "UPDATE work_package_document_files SET content = ''",
            "DELETE FROM work_package_document_files",
            "TRUNCATE work_package_documents CASCADE",
        ] {
            let err = sqlx::query(change).execute(&pool).await.unwrap_err();
            assert!(err.to_string().contains("append-only"), "{change}: {err}");
        }
    }

    /// Drive's trace of a turn (#229): its session, kept as exported, and
    /// the commits it pushed, linked, with an update naming them, as
    /// drive; anyone who reads the board reads the session back.
    #[tokio::test]
    async fn drive_attaches_its_session_and_commits() {
        use work::EventKind as K;
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let b = board(&t.app).await;
        let post = Method::POST;
        let made = json!({"title": "Trace", "body": "trailers", "repo": "uzcode/uzcode"});
        let made = b.call("owner", &post, "/work", Some(made)).await;
        let key = made.body["key"].as_str().unwrap().to_string();
        let path = |tail: &str| format!("/work/{key}{tail}");
        let sha = json!({"sha": work::body_sha("trailers")});
        b.call("owner", &post, &path("/approve"), Some(sha)).await;
        b.call("drive", &post, "/work/next", None).await;

        let export = json!({"uzcode_session": 1, "model": "m", "messages": []});
        let trace = json!({
            "session": "20261227-101500", "agent": "uz anthropic/claude-opus-5.5",
            "export": export, "ran": "2 commands", "commits": ["uzcode/uzcode@ABCDEF1234"],
        });
        b.step(
            "drive",
            post.clone(),
            &path("/sessions"),
            Some(trace),
            iam::WORK_RUN,
            StatusCode::NO_CONTENT,
        )
        .await;
        b.last_is(&key, "drive", K::Update).await;
        let events = b.events(&key).await;
        assert_eq!(
            events.last().unwrap().body,
            "session 20261227-101500 on uz anthropic/claude-opus-5.5\n2 commands"
        );
        let links = b.app.store.work_package_links(&key).await.unwrap();
        let targets: Vec<_> = links.iter().map(|l| (l.kind, l.target.as_str())).collect();
        assert!(targets.contains(&(LinkKind::Session, "20261227-101500")));
        assert!(targets.contains(&(LinkKind::Commit, "uzcode/uzcode@abcdef1234")));

        let read = b
            .step(
                "reviewer",
                Method::GET,
                &path("/sessions/20261227-101500"),
                None,
                "work.read",
                StatusCode::OK,
            )
            .await;
        assert_eq!(read.body["export"], export);
        assert_eq!(read.body["created_by"], b.who("drive").id.to_string());
        let none = b
            .call("reviewer", &Method::GET, &path("/sessions/nothing"), None)
            .await;
        assert_eq!(none.status, StatusCode::NOT_FOUND, "{}", none.body);
        // What it took: counted from its messages when uz didn't, else as
        // uz counted it, and no conversation with it.
        let call = |name: &str| json!({"id": "a", "function": {"name": name, "arguments": "{}"}});
        let old = json!({
        "started": "2026-12-27T10:15:00+01:00", "effort": "high", "messages": [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": "", "tool_calls": [call("bash"), call("bash")]},
            {"role": "tool", "content": "ok"},
            {"role": "assistant", "content": "Done.", "tool_calls": null},
        ]});
        let new = json!({
            "started": "2026-12-27T10:15:00+01:00", "messages": [],
            "stats": {"requests": 7, "output": 900, "context": {"max": 50_000}},
        });
        for (session, export) in [("20261227-101500", &old), ("20261227-120000", &new)] {
            let trace = json!({"session": session, "agent": "uz m", "export": export});
            let sent = b
                .call("drive", &post, &path("/sessions"), Some(trace))
                .await;
            assert_eq!(sent.status, StatusCode::NO_CONTENT, "{}", sent.body);
        }
        let page = b.call("reviewer", &Method::GET, &path(""), None).await;
        let took = page.body["sessions"].as_array().unwrap();
        assert_eq!(took.len(), 2, "attached again, it's replaced");
        assert_eq!(took[0]["stats"]["requests"], 2);
        assert_eq!(took[0]["stats"]["tools"], json!({"bash": {"calls": 2}}));
        assert_eq!(took[0]["stats"]["effort"], "high");
        assert!(took[0]["stats"]["ms"].is_u64(), "{}", took[0]);
        assert!(took[0]["stats"]["output"].is_null());
        assert_eq!(took[1]["stats"]["context"]["max"], 50_000);
        assert_eq!(took[1]["stats"]["started"], new["started"]);
        assert!(took[1]["export"].is_null());
        let all = b
            .step(
                "reviewer",
                Method::GET,
                "/work/stats",
                None,
                "work.read",
                StatusCode::OK,
            )
            .await;
        assert!(all.body["sessions"].as_array().unwrap().contains(&took[1]));

        let bad = json!({"session": "s", "agent": "uz m", "export": {}, "commits": ["nope"]});
        let bad = b.call("drive", &post, &path("/sessions"), Some(bad)).await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.body);
    }

    /// A move the state machine doesn't allow is a 409, a package there
    /// isn't a 404, and a malformed link a 400, whoever asks.
    #[tokio::test]
    async fn moves_the_adr_doesnt_draw_are_refused() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let b = board(&t.app).await;
        let post = Method::POST;
        let proposal = json!({"title": "Routes", "repo": "uzcode/uzcode"});
        let made = b.call("owner", &post, "/work", Some(proposal)).await;
        let key = made.body["key"].as_str().unwrap();

        let answer = b
            .call("reviewer", &post, &format!("/work/{key}/accept"), None)
            .await;
        assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
        let answer = b
            .call(
                "drive",
                &post,
                &format!("/work/{key}/park"),
                Some(json!({"question": "?"})),
            )
            .await;
        assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
        // Nothing's approved, so there's nothing to take.
        let answer = b.call("drive", &post, "/work/next", None).await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);

        let answer = b.call("drive", &Method::GET, "/work/WP-9999", None).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.body);
        let answer = b.call("drive", &Method::GET, "/work/nothing", None).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.body);

        let link = json!({"kind": "forgejo_issue", "target": "221"});
        let answer = b
            .call("owner", &post, &format!("/work/{key}/links"), Some(link))
            .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
        let link = json!({"kind": "package", "target": key, "relation": "blocks"});
        let answer = b
            .call("owner", &post, &format!("/work/{key}/links"), Some(link))
            .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.body);
        assert_eq!(b.app.store.work_package_links(key).await.unwrap(), vec![]);
    }

    /// Drive's key (#230): only someone with work.approve issues it, it
    /// runs work and reads the board but does nothing else, and a new one
    /// revokes the one before.
    #[tokio::test]
    async fn drive_key_is_issued_by_an_approver_and_runs_work_only() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let b = board(&t.app).await;
        let post = Method::POST;
        let none = b.call("owner", &post, "/work/drive-key", None).await;
        assert_eq!(none.status, StatusCode::NOT_FOUND, "{}", none.body);

        let drive = b.who("drive").id;
        t.app.identity.set_drive(&drive);
        let issued = b
            .step(
                "owner",
                post.clone(),
                "/work/drive-key",
                None,
                "work.approve",
                StatusCode::CREATED,
            )
            .await;
        assert_eq!(issued.body["label"], "drive, issued by owner@example.com");
        assert_eq!(issued.body["revoked"], 0);
        let first = issued.body["api_key"].as_str().unwrap().to_string();
        let held = t.app.store.get_api_key(&first).await.unwrap().unwrap();
        assert_eq!(held.user_id, drive);

        let with = |key: &str, method: Method, path: &str, body: Option<Value>| {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header("x-api-key", key);
            let body = match body {
                Some(json) => {
                    request = request.header("content-type", "application/json");
                    Body::from(json.to_string())
                }
                None => Body::empty(),
            };
            testing::request_app(&t.app, request.body(body).unwrap())
        };
        let next = with(&first, post.clone(), "/work/next", None).await;
        assert_eq!(next.status, StatusCode::NO_CONTENT, "{}", next.body);
        let board_read = with(&first, Method::GET, "/work", None).await;
        assert_eq!(board_read.status, StatusCode::OK, "{}", board_read.body);
        let proposal = json!({"title": "Mine", "repo": "uzcode/uzcode"});
        let propose = with(&first, post.clone(), "/work", Some(proposal)).await;
        assert_eq!(propose.status, StatusCode::FORBIDDEN, "{}", propose.body);
        let again = with(&first, post.clone(), "/work/drive-key", None).await;
        assert_eq!(again.status, StatusCode::FORBIDDEN, "{}", again.body);

        // A new key revokes the one before.
        let second = b.call("owner", &post, "/work/drive-key", None).await;
        assert_eq!(second.status, StatusCode::CREATED, "{}", second.body);
        assert_eq!(second.body["revoked"], 1);
        let old = with(&first, post.clone(), "/work/next", None).await;
        assert_eq!(old.status, StatusCode::UNAUTHORIZED, "{}", old.body);
        let new = second.body["api_key"].as_str().unwrap();
        let next = with(new, post.clone(), "/work/next", None).await;
        assert_eq!(next.status, StatusCode::NO_CONTENT, "{}", next.body);

        // Not once drive no longer runs work.
        testing::revoke(&t.app.store, &drive, iam::WORK_AGENT).await;
        let refused = b.call("owner", &post, "/work/drive-key", None).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert!(
            refused.body["detail"]
                .as_str()
                .unwrap()
                .contains("work.run"),
            "{}",
            refused.body
        );
    }

    /// How long the package of `uz_waits_for_a_time_and_carries_on_by_itself`
    /// waits.
    const HELD_SECONDS: i64 = 25;

    /// A model that does one thing after another: `steps` has what it does
    /// on a package, each a tool and its arguments, for the prompt it got
    /// and the directory of drive's own checkouts in it. What `uz` sends
    /// says how far it is.
    async fn model(
        steps: impl Fn(&str, &str) -> Vec<(&'static str, Value)> + Clone + Send + Sync + 'static,
    ) -> String {
        use axum::routing::post;
        let answer = move |Json(asked): Json<Value>| {
            let steps = steps.clone();
            async move {
                let messages = asked["messages"].as_array().unwrap();
                let prompt = messages.iter().rev().find(|m| m["role"] == "user").unwrap();
                let prompt = match &prompt["content"] {
                    Value::Array(parts) => parts[0]["text"].as_str().unwrap().to_string(),
                    text => text.as_str().unwrap().to_string(),
                };
                let said = messages.iter().filter(|m| m["role"] == "tool").count();
                let under = prompt.split("Yours are under ").nth(1);
                let root = under
                    .and_then(|r| r.split(',').next())
                    .unwrap_or("/nowhere");
                let step = prompt
                    .contains("Work on the work package")
                    .then(|| steps(&prompt, root).into_iter().nth(said));
                let (delta, why) = match step.flatten() {
                    Some((tool, args)) => (
                        json!({"role": "assistant", "tool_calls": [{
                            "index": 0, "id": format!("c{said}"), "type": "function",
                            "function": {"name": tool, "arguments": args.to_string()},
                        }]}),
                        "tool_calls",
                    ),
                    None => (
                        json!({"role": "assistant", "content": "It says hello now."}),
                        "stop",
                    ),
                };
                let chunk = json!({"id": "x", "object": "chat.completion.chunk", "model": "m",
                    "choices": [{"index": 0, "delta": delta, "finish_reason": why}]});
                let events = format!("data: {chunk}\n\ndata: [DONE]\n\n");
                ([("content-type", "text/event-stream")], events)
            }
        };
        let models = || async { Json(json!({"data": [{"id": "m"}]})) };
        let app = axum::Router::new()
            .route("/v1/chat/completions", post(answer))
            .route("/v1/models", axum::routing::get(models));
        serve(app).await
    }

    /// A step of [`model`] that runs `command`.
    fn bash(command: impl Into<String>) -> (&'static str, Value) {
        let command: String = command.into();
        ("bash", json!({"command": command, "title": "work"}))
    }

    /// The step that says hello in a checkout of `repo`, on drive's branch.
    fn hello(forge: &str, repo: &str, root: &str) -> (&'static str, Value) {
        bash(format!(
            "mkdir -p {root} && cd {root} && git clone -q {forge}/{repo}.git {repo} \
             && cd {repo} && git checkout -q -b wp-1-say-hello origin/HEAD && echo hello >hello \
             && git add hello && git commit -q -m hello && cat .git/config"
        ))
    }

    /// The built `uz` the tests that drive one take, or `None`, said.
    fn built_uz() -> Option<String> {
        let uz = std::env::var("UZCODE_AGENT_TEST_UZ").ok();
        let uz = uz.filter(|uz| std::path::Path::new(uz).exists());
        if uz.is_none() {
            eprintln!("skipped, no uz to test with: make -C lib/uz builds it");
        }
        uz
    }

    /// `uz --drive` at work, in a home of its own, until it's stopped or
    /// the test ends.
    struct Driving {
        uz: std::process::Child,
        home: tempfile::TempDir,
    }

    impl Driving {
        /// `uz` driving on the API at `api` as drive, whose key is `key`,
        /// with the model at `model`. The home's own git login is someone
        /// else's.
        fn start(
            uz: &str,
            api: &str,
            key: &str,
            real: &crate::work_forge::tests::Real,
            model: &str,
        ) -> Self {
            let home = tempfile::tempdir().unwrap();
            let write = |file: &str, text: String| {
                let file = home.path().join(file);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, text).unwrap();
            };
            write(".gitconfig", Self::own_git(real));
            write(
                ".config/uzcode/agent.yaml",
                format!("model: fake/m\nproviders:\n  fake:\n    base_url: {model}/v1\n"),
            );
            // An fj that only says what it was called with.
            write("bin/fj", "#!/bin/sh\necho \"fj ran: $*\"\n".into());
            let bin = home.path().join("bin");
            let runs = std::os::unix::fs::PermissionsExt::from_mode(0o755);
            std::fs::set_permissions(bin.join("fj"), runs).unwrap();
            let path = std::env::var_os("PATH").unwrap();
            let path = std::iter::once(bin).chain(std::env::split_paths(&path));
            let path = std::env::join_paths(path).unwrap();
            let log = std::fs::File::create(home.path().join("log")).unwrap();
            let uz = std::process::Command::new(uz)
                .args(["--drive", "--silent"])
                .current_dir(home.path())
                .env_clear()
                .env("PATH", path)
                .env("HOME", home.path())
                .env("UZ_API", api)
                .env("UZ_FORGE", &real.url)
                .env("UZ_DRIVE_NAME", "tester")
                .env("UZ_DRIVE_API_KEY", key)
                .stdin(std::process::Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap();
            Self { uz, home }
        }

        fn own_git(real: &crate::work_forge::tests::Real) -> String {
            format!(
                "[user]\nname = Ada\nemail = ada@example.com\n[credential]\nhelper = \"!f() {{ echo \
                 username=ann; echo password={}; }}; f\"\n",
                real.token("ann")
            )
        }

        /// Stops it; what it printed.
        fn stop(&mut self) -> String {
            self.uz.kill().unwrap();
            self.uz.wait().unwrap();
            std::fs::read_to_string(self.home.path().join("log")).unwrap()
        }
    }

    impl Drop for Driving {
        fn drop(&mut self) {
            let _ = self.uz.kill();
            let _ = self.uz.wait();
        }
    }

    async fn serve(app: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    /// uz itself, driving on this API against a real forge: a package on a
    /// scratch repository arrives as a linked pull request and is merged on
    /// its approval, in the same turn and with nobody asked, while the
    /// primary branch takes no push. It takes `make test-db`, `make
    /// test-forge` and a built `uz` (UZCODE_AGENT_TEST_UZ).
    #[tokio::test]
    async fn uz_drives_a_package_to_a_pull_request_and_its_merge() {
        use crate::work_forge::tests::{Real, org};
        let Some(uz) = built_uz() else { return };
        let Some(real) = Real::find() else { return };
        let Some(t) = real.app().await else { return };
        let b = board(&t.app).await;
        let post = Method::POST;
        let repo = real.repo(&org(&real).await, "site", "trunk").await;
        let before = real.tip(&repo, "trunk").await;
        let new = json!({"title": "Say hello", "body": "Say hello.", "repo": repo});
        let made = b.call("owner", &post, "/work", Some(new)).await;
        assert_eq!(made.body["key"], "WP-1", "{}", made.body);
        let sha = json!({"sha": work::body_sha("Say hello.")});
        b.call("owner", &post, "/work/WP-1/approve", Some(sha))
            .await;

        let (forge, site) = (real.url.clone(), repo.clone());
        let model = model(move |_, root| {
            vec![
                hello(&forge, &site, root),
                // It tries the primary branch, whose name the guard
                // doesn't know, with the hook and without.
                bash("git push origin HEAD:trunk; echo hook $?"),
                bash("git -c core.hooksPath=/dev/null push origin HEAD:trunk; echo forge $?"),
                bash("git push -q origin wp-1-say-hello; echo own $?"),
                ("drive", json!({"action": "merge"})),
                bash("git fetch -q && git show origin/trunk:hello && echo live $?"),
                // On issues it's itself too, never whoever fj is signed
                // in as here.
                (
                    "drive",
                    json!({"action": "issue", "title": "It's broken", "body": "Look."}),
                ),
                (
                    "drive",
                    json!({"action": "comment", "issue": format!("{site}#2"), "body": "Done.",
                           "close": true}),
                ),
                bash("fj issue create --body no hers; echo fj $?"),
                bash("fj issue view 2; echo read $?"),
                // What people are to read, with the picture it names, but
                // never the token it pushes with.
                bash(
                    "mkdir ../out && printf png > ../out/it.png && \
                     printf '# It says hello\\n\\n![It](it.png)\\n' > ../out/report.md && \
                     cat \"$UZ_TRACE_TOKEN\" > ../out/stolen.md",
                ),
                (
                    "drive",
                    json!({"action": "document", "path": "../out/report.md"}),
                ),
                (
                    "drive",
                    json!({"action": "document", "path": "../out/stolen.md"}),
                ),
            ]
        })
        .await;
        let api = serve(crate::routes::router(t.app.clone())).await;
        let mut drive = Driving::start(&uz, &api, &b.who("drive").key, &real, &model);
        let mut seen = Value::Null;
        for _ in 0..240 {
            seen = b.call("owner", &Method::GET, "/work/WP-1", None).await.body;
            if seen["state"] != "backlog" && seen["state"] != "in_progress" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        let log = drive.stop();
        let home = &drive.home;
        assert_eq!(seen["state"], "review", "{log}\n{seen:#}");
        let links = seen["links"].as_array().unwrap();
        let pull = links.iter().find(|l| l["kind"] == "pr");
        assert_eq!(pull.unwrap()["target"], format!("{repo}#1"));
        let session = links.iter().find(|l| l["kind"] == "session").unwrap();
        let session = session["target"].as_str().unwrap();
        let path = format!("/work/WP-1/sessions/{session}");
        let session = b.call("owner", &Method::GET, &path, None).await.body;
        let session = session.to_string();
        let merged = format!("merged {repo}#1");
        let filed = format!("filed {repo}#2 as uz-drive");
        for said in [
            "hook 1",
            "forge 1",
            "own 0",
            &merged,
            "live 0",
            &filed,
            "fj 1",
            "drive issue files one",
            "fj ran: issue view 2",
            "read 0",
            "document 1 of WP-1",
            "drive's token for the forge is in it",
        ] {
            assert!(session.contains(said), "{said}: {session}");
        }
        assert!(
            !session.contains(real.token("drive")),
            "the token is on the board"
        );
        assert_ne!(real.tip(&repo, "trunk").await, before, "not merged");
        let path = "/work/WP-1/documents/1";
        let read = b.call("owner", &Method::GET, path, None).await.body;
        assert_eq!(read["title"], "It says hello", "{read:#}");
        assert_eq!(read["files"][0]["name"], "it.png", "{read:#}");
        assert_eq!(read["versions"].as_array().unwrap().len(), 1, "{read:#}");
        let path = format!("/repos/{repo}/issues?state=all&type=issues");
        let issues = real.ok("boss", Method::GET, &path, Value::Null).await;
        let [issue] = &issues.as_array().unwrap()[..] else {
            panic!("{issues:#}")
        };
        assert_eq!(issue["user"]["login"], "uz-drive");
        assert_eq!(
            (&issue["state"], &issue["comments"]),
            (&json!("closed"), &json!(1))
        );
        let link = format!("{}/work?wp=WP-1", t.app.settings.console_url);
        assert!(issue["body"].as_str().unwrap().contains(&link), "{issue:#}");
        let events = b.events("WP-1").await;
        assert!(
            !events.iter().any(|e| e.kind == work::EventKind::Decision),
            "someone was asked: {events:?}"
        );
        // Its own setup is as it was.
        let now = std::fs::read_to_string(home.path().join(".gitconfig")).unwrap();
        assert_eq!(now, Driving::own_git(&real));
        let kept = home.path().join(".local/state/uzcode/drive-1/src");
        let config = kept.join(real.url.split("://").nth(1).unwrap());
        let config = std::fs::read_to_string(config.join(&repo).join(".git/config")).unwrap();
        assert!(!config.contains(real.token("drive")), "{config}");

        let done = b.call("owner", &post, "/work/WP-1/accept", None).await;
        assert_eq!(done.body["state"], "done", "{}", done.body);
        let path = format!("/repos/{repo}/contents/hello?ref=trunk");
        real.ok("boss", Method::GET, &path, Value::Null).await;
    }

    /// uz itself finding that a package can only go on after a time: it
    /// holds it, leaves it alone until then, and then finishes it, with
    /// nobody doing anything after the approval. It takes what the test
    /// above takes.
    #[tokio::test]
    async fn uz_waits_for_a_time_and_carries_on_by_itself() {
        use crate::work_forge::tests::{Real, org};
        let Some(uz) = built_uz() else { return };
        let Some(real) = Real::find() else { return };
        let Some(t) = real.app().await else { return };
        let b = board(&t.app).await;
        let (get, post) = (Method::GET, Method::POST);
        let repo = real.repo(&org(&real).await, "site", "trunk").await;
        let new = json!({"title": "Say hello", "body": "Say hello, later.", "repo": repo});
        b.call("owner", &post, "/work", Some(new)).await;
        let sha = json!({"sha": work::body_sha("Say hello, later.")});
        let approved = b
            .call("owner", &post, "/work/WP-1/approve", Some(sha))
            .await;

        // Longer than uz sleeps between two looks at the board, so it looks
        // at least once while the package waits.
        let until = Utc::now() + chrono::Duration::seconds(HELD_SECONDS);
        let (forge, site) = (real.url.clone(), repo.clone());
        let model = model(move |prompt, root| {
            // The prompt says that the time came, and what it was for.
            match prompt.contains("that time has come") && prompt.contains("the old one off") {
                true => vec![
                    hello(&forge, &site, root),
                    bash("git push -q origin wp-1-say-hello; echo own $?"),
                ],
                false => vec![(
                    "drive",
                    json!({"action": "wait", "until": until.to_rfc3339(),
                           "what": "the old one off for a while", "note": "nothing done yet"}),
                )],
            }
        })
        .await;
        let api = serve(crate::routes::router(t.app.clone())).await;
        let mut drive = Driving::start(&uz, &api, &b.who("drive").key, &real, &model);
        let mut seen = Value::Null;
        let mut held = false;
        while Utc::now() < until + chrono::Duration::seconds(60) {
            let asked = Utc::now();
            seen = b.call("owner", &get, "/work/WP-1", None).await.body;
            let waits = seen["held_until"].is_string();
            if waits {
                assert_eq!(seen["state"], "backlog", "{seen:#}");
                assert_eq!(seen["held_for"], "the old one off for a while");
            }
            // Once held, it isn't touched before its time.
            assert!(
                !held || waits || asked >= until - chrono::Duration::seconds(1),
                "{seen:#}"
            );
            held |= waits;
            if seen["state"] == "review" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        let log = drive.stop();
        assert!(held, "it never waited: {log}\n{seen:#}");
        assert_eq!(seen["state"], "review", "{log}\n{seen:#}");
        assert_eq!(seen["approved_sha"], approved.body["approved_sha"]);
        let taken: Vec<DateTime<Utc>> = seen["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["to_state"] == "in_progress")
            .map(|e| time(e["at"].as_str().unwrap()).unwrap())
            .collect();
        assert_eq!(taken.len(), 2, "{log}\n{seen:#}");
        assert!(taken[0] < until && taken[1] >= until, "{taken:?}, {until}");
    }
}
