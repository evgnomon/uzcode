// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! /workspaces: the workspaces (`uz ws`) of your clusters, and a shell in
//! one from the browser.
//!
//! The uzcode daemon on a Kubernetes controller reports its cluster's
//! workspaces, and keeps a WebSocket open here (`GET /hosts/connect`) that
//! the shells ride; see [`crate::relay`] for what goes over it.
//!
//! - `GET /workspaces`: every workspace, once per cluster, with the host
//!   that carries its shells; and each cluster's controller that makes one.
//! - `POST /workspaces/{host}/{name}` with `{"user": "ada"}`: make it on
//!   the controller's cluster, as `uz ws up` does.
//! - `POST /workspaces/{host}/{name}/stop` and `.../start`: as `uz ws stop`
//!   and `uz ws start` do; its home stays.
//! - `POST /workspaces/{host}/{name}/shell`: a ticket for one shell.
//! - `GET /workspaces/shell?ticket=...`: the shell, a WebSocket speaking
//!   restty's PTY protocol.
//! - `DELETE /workspaces/{host}/{name}`: close it, as `uz ws down` does;
//!   `?purge=true` deletes its home too.
//! - `POST /hosts/{host}/shell`: a ticket for an admin shell on a bastion
//!   (a host whose daemon's `shell` module is on), served by the same
//!   `GET /workspaces/shell`. `GET /workspaces` lists the bastions too.
//! - `POST /workspaces/act?do=...&ticket=...`: what the instance a host's
//!   relay socket isn't on hands on to the one it is on.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use futures::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_tungstenite::tungstenite;
use uuid::Uuid;

use crate::App;
use crate::environment::EnvironmentId;
use crate::error::{AppError, AppResult};
use crate::extract::{Client, JsonBody, Path};
use crate::models::{
    BastionOut, ShellTicketOut, WorkspaceClusterOut, WorkspaceIn, WorkspaceListOut, WorkspaceOut,
};
use crate::oidc::KUBE_PERMISSION;
use crate::relay::{ACT_SECONDS, ADMIN_SHELL, Act, Down, HostLink, Ticket};
use crate::routes::access::{Api, Need};
use crate::routes::hosts::{bearer, clip, online_window, takes_admin_shells};
use crate::store::{ApiKeyRecord, HostRow, ts};

/// The most workspaces one host may report.
const MAX_WORKSPACES: usize = 256;

/// How often each side of a relay socket is pinged, so proxies keep it
/// open and a dead one is noticed.
const PING: Duration = Duration::from_secs(30);

/// Output frames a shell may have waiting for a slow browser before it is
/// cut off, so one stuck page can't hold up the others on its host.
const BACKLOG: usize = 1024;

/// How long a page has to say its size before the shell opens at 80x24.
const FIRST_SIZE: Duration = Duration::from_secs(3);

/// Set on a shell one instance hands to another, so it is handed on once.
const RELAYED: &str = "x-uz-relayed";

pub fn routes(api: Api) -> Api {
    const MANAGE: &str = "workspaces.manage";
    api.get("/workspaces", "workspaces.list", list)
        .get("/workspaces/shell", Need::Public, shell)
        .post(
            "/workspaces/{host_id}/{name}/shell",
            "workspaces.shell",
            ticket,
        )
        .post("/workspaces/{host_id}/{name}", MANAGE, make)
        .delete("/workspaces/{host_id}/{name}", MANAGE, close)
        .post("/workspaces/{host_id}/{name}/stop", MANAGE, stop)
        .post("/workspaces/{host_id}/{name}/start", MANAGE, start)
        .post("/workspaces/act", Need::Public, act_relayed)
        .get("/hosts/connect", Need::Public, connect)
        .post("/hosts/{host_id}/shell", "shell.admin", admin_ticket)
        .post("/hosts/signer", Need::Public, crate::signer::relayed)
        .post("/kube/login", "shell.admin", crate::signer::login)
}

/// A workspace name `uz ws` takes: a DNS label once `ws-` is in front.
fn valid_name(name: &str) -> bool {
    (1..=60).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// What a host reported, cleaned up as it is kept: sane fields, sorted by
/// name, the ones with a name `uz ws` couldn't have made left out.
pub fn reported(list: Vec<WorkspaceIn>) -> AppResult<Value> {
    let mut kept: Vec<WorkspaceIn> = list
        .into_iter()
        .take(MAX_WORKSPACES)
        .filter_map(|w| {
            let name = clip(&w.name, 60);
            valid_name(&name).then(|| WorkspaceIn {
                name,
                state: match w.state.as_str() {
                    s @ ("running" | "starting" | "stopped") => s.to_string(),
                    _ => "unknown".to_string(),
                },
                user: clip(&w.user, 32),
                image: clip(&w.image, 256),
            })
        })
        .collect();
    kept.sort_by(|a, b| a.name.cmp(&b.name));
    kept.dedup_by(|a, b| a.name == b.name);
    Ok(serde_json::to_value(kept).map_err(anyhow::Error::from)?)
}

fn workspaces_of(row: &HostRow) -> Vec<WorkspaceIn> {
    serde_json::from_value(row.workspaces.0.clone()).unwrap_or_default()
}

fn online(row: &HostRow, now: DateTime<Utc>) -> bool {
    now - row.last_seen_at < online_window()
}

async fn list(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
) -> AppResult<Json<WorkspaceListOut>> {
    let rows = app.store.hosts_with_workspaces(&client.environment).await?;
    let now = Utc::now();
    Ok(Json(WorkspaceListOut {
        clusters: clusters(&rows, now),
        bastions: bastions(&rows, now),
        workspaces: listed(rows, now),
    }))
}

/// The hosts that take admin shells: your bastions.
fn bastions(rows: &[HostRow], now: DateTime<Utc>) -> Vec<BastionOut> {
    rows.iter()
        .filter(|r| takes_admin_shells(&r.modules.0))
        .map(|row| {
            let online = online(row, now);
            BastionOut {
                host_id: row.id.to_string(),
                host_name: row.name.clone(),
                online,
                connected: online && row.relay_url.is_some(),
                last_seen_at: ts(row.last_seen_at),
            }
        })
        .collect()
}

/// Each cluster once, with the controller best placed to make a workspace
/// on it: connected, then online, then the one heard from last.
fn clusters(rows: &[HostRow], now: DateTime<Utc>) -> Vec<WorkspaceClusterOut> {
    let mut best: BTreeMap<&str, WorkspaceClusterOut> = BTreeMap::new();
    for row in rows.iter().filter(|r| !r.cluster_id.is_empty()) {
        let online = online(row, now);
        let out = WorkspaceClusterOut {
            cluster_id: row.cluster_id.clone(),
            host_id: row.id.to_string(),
            host_name: row.name.clone(),
            online,
            connected: online && row.relay_url.is_some(),
            last_seen_at: ts(row.last_seen_at),
        };
        let rank = |c: &WorkspaceClusterOut| (c.connected, c.online, c.last_seen_at);
        if best
            .get(row.cluster_id.as_str())
            .is_none_or(|have| rank(&out) > rank(have))
        {
            best.insert(&row.cluster_id, out);
        }
    }
    let mut all: Vec<WorkspaceClusterOut> = best.into_values().collect();
    all.sort_by(|a, b| a.host_name.cmp(&b.host_name));
    all
}

/// Each workspace once per cluster: every controller of a cluster reports
/// all of its workspaces, so a cluster's come from its best placed host
/// only (connected, then online, then the one heard from last), the one
/// [`clusters`] picks. A replaced controller, gone but still on the books,
/// then never shows a workspace closed since, or one nothing can reach.
fn listed(rows: Vec<HostRow>, now: DateTime<Utc>) -> Vec<WorkspaceOut> {
    let best: BTreeSet<String> = clusters(&rows, now)
        .into_iter()
        .map(|c| c.host_id)
        .collect();
    let mut all = Vec::new();
    for row in rows {
        if !row.cluster_id.is_empty() && !best.contains(&row.id.to_string()) {
            continue;
        }
        let online = online(&row, now);
        let connected = online && row.relay_url.is_some();
        for w in workspaces_of(&row) {
            all.push(WorkspaceOut {
                name: w.name,
                state: w.state,
                user: w.user,
                image: w.image,
                host_id: row.id.to_string(),
                host_name: row.name.clone(),
                cluster_id: row.cluster_id.clone(),
                online,
                connected,
                last_seen_at: ts(row.last_seen_at),
            });
        }
    }
    all.sort_by(|a, b| (&a.name, &a.host_name).cmp(&(&b.name, &b.host_name)));
    all
}

/// Your host `host_id` and its workspace `name`, as it last reported it.
async fn host_and_workspace(
    app: &App,
    environment: &EnvironmentId,
    host_id: &str,
    name: &str,
) -> AppResult<(HostRow, WorkspaceIn)> {
    let not_found = || AppError::not_found("No such workspace on that host.");
    let host_id = Uuid::parse_str(host_id).map_err(|_| not_found())?;
    let host = app
        .store
        .get_host(environment, &host_id)
        .await?
        .ok_or_else(not_found)?;
    let workspace = workspaces_of(&host)
        .into_iter()
        .find(|w| w.name == name)
        .ok_or_else(not_found)?;
    Ok((host, workspace))
}

/// A 409 unless `host` is heard from and its relay socket is open.
pub(crate) fn connected(host: &HostRow) -> AppResult<()> {
    if online(host, Utc::now()) && host.relay_url.is_some() {
        return Ok(());
    }
    Err(AppError::new(
        StatusCode::CONFLICT,
        format!(
            "{} isn't connected just now. It connects by itself while \
             its uzcode daemon runs and is new enough to; the command on the \
             console's Hosts page, pasted on it, brings it up to date.",
            host.name
        ),
    ))
}

async fn ticket(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path((host_id, name)): Path<(String, String)>,
) -> AppResult<Json<ShellTicketOut>> {
    let (host, workspace) = host_and_workspace(&app, &client.environment, &host_id, &name).await?;
    if workspace.state == "stopped" {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            format!("{name} is stopped; start it first."),
        ));
    }
    connected(&host)?;
    let ticket = Ticket::new(client.user_id, client.environment, host.id, &name);
    Ok(Json(ShellTicketOut {
        ticket: ticket.encode(&app.settings.secret_key),
        expires_at: ticket.expires_at as f64,
        passkey: None,
        no_kubectl: None,
    }))
}

/// A ticket for an admin shell on your bastion `host_id`.
async fn admin_ticket(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(host_id): Path<String>,
) -> AppResult<Json<ShellTicketOut>> {
    let not_found = || AppError::not_found("No such host.");
    let host_id = Uuid::parse_str(&host_id).map_err(|_| not_found())?;
    let host = app
        .store
        .get_host(&client.environment, &host_id)
        .await?
        .ok_or_else(not_found)?;
    if !takes_admin_shells(&host.modules.0) {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            format!(
                "{} takes no admin shells: a bastion does, once its uzcode daemon is new enough.",
                host.name
            ),
        ));
    }
    connected(&host)?;
    let who = client
        .email
        .clone()
        .or(client.username.clone())
        .unwrap_or_else(|| client.user_id.to_string());
    // Its kubectl's tokens come from the cluster's controllers, for a
    // touch of an admin's passkey on their challenge (#152); without
    // them, the shell opens without kubectl.
    let challenge = json!({"do": "challenge"});
    let (passkey, no_kubectl) =
        match crate::signer::ask(&app, client.user_id, &host, challenge).await {
            Ok(passkey) => (Some(passkey), None),
            Err(err) => (
                None,
                Some(err.detail.as_str().unwrap_or_default().to_string()),
            ),
        };
    let ticket = Ticket::admin(client.user_id, client.environment, host.id, &who);
    Ok(Json(ShellTicketOut {
        ticket: ticket.encode_for(ADMIN_SHELL, &app.settings.secret_key),
        expires_at: ticket.expires_at as f64,
        passkey,
        no_kubectl,
    }))
}

#[derive(Deserialize)]
struct CloseQuery {
    /// Delete its home, too.
    #[serde(default)]
    purge: bool,
}

/// Close a workspace: its host's daemon removes it, as `uz ws down` would,
/// and says so before this answers.
async fn close(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path((host_id, name)): Path<(String, String)>,
    Query(query): Query<CloseQuery>,
) -> AppResult<StatusCode> {
    let (host, _) = host_and_workspace(&app, &client.environment, &host_id, &name).await?;
    connected(&host)?;
    let act = if query.purge { Act::Purge } else { Act::Close };
    act_on(
        &app,
        &host,
        Ticket::new(client.user_id, client.environment, host.id, &name),
        &act,
    )
    .await?;
    app.store
        .drop_workspace(&client.environment, &host.id, &host.cluster_id, &name)
        .await?;
    tracing::info!(host = %host.id, workspace = %name, act = act.name(), "workspace closed");
    Ok(StatusCode::NO_CONTENT)
}

/// Stop a workspace, as `uz ws stop` would: its home stays.
async fn stop(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path((host_id, name)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    power(&app, &client, &host_id, &name, Act::Stop).await
}

/// Start a stopped workspace, as `uz ws start` would. It answers once the
/// host scaled it up; the list says `starting` until it takes shells.
async fn start(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path((host_id, name)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    power(&app, &client, &host_id, &name, Act::Start).await
}

async fn power(
    app: &App,
    client: &ApiKeyRecord,
    host_id: &str,
    name: &str,
    act: Act,
) -> AppResult<StatusCode> {
    let (host, _) = host_and_workspace(app, &client.environment, host_id, name).await?;
    connected(&host)?;
    let ticket = Ticket::new(client.user_id, client.environment, host.id, name);
    act_on(app, &host, ticket, &act).await?;
    tracing::info!(host = %host.id, workspace = %name, act = act.name(), "workspace");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct MakeIn {
    /// Who you are in it: a login name, not root.
    #[serde(default)]
    user: String,
}

/// Make workspace `name` on controller `host_id`'s cluster, as `uz ws up`
/// would, with `user` in it. It answers once the host made it; the list
/// says `starting` until it takes shells.
async fn make(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path((host_id, name)): Path<(String, String)>,
    JsonBody(body): JsonBody<MakeIn>,
) -> AppResult<StatusCode> {
    if !workspace_spec::valid_name(&name) {
        return Err(AppError::bad_request(
            "A workspace's name is up to 50 lowercase letters, digits and dashes, \
             not starting or ending with a dash.",
        ));
    }
    if !workspace_spec::valid_user(&body.user) {
        return Err(AppError::bad_request(
            "Who you are in it is a login name: up to 32 lowercase letters, digits, _ and -, \
             starting with a letter, and not root.",
        ));
    }
    let not_found = || AppError::not_found("No such host.");
    let host_id = Uuid::parse_str(&host_id).map_err(|_| not_found())?;
    let host = app
        .store
        .get_host(&client.environment, &host_id)
        .await?
        .ok_or_else(not_found)?;
    if host.cluster_id.is_empty() {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            format!(
                "{} isn't a Kubernetes controller, and workspaces are made on one.",
                host.name
            ),
        ));
    }
    if workspaces_of(&host).iter().any(|w| w.name == name) {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            format!("There's a workspace {name} on that cluster already."),
        ));
    }
    connected(&host)?;
    let act = Act::Make { user: body.user };
    act_on(
        &app,
        &host,
        Ticket::new(client.user_id, client.environment, host.id, &name),
        &act,
    )
    .await?;
    tracing::info!(host = %host.id, workspace = %name, "workspace made");
    Ok(StatusCode::CREATED)
}

/// The host isn't connected to any instance just now.
fn host_gone() -> AppError {
    AppError::bad_gateway(
        "The host isn't connected just now; it connects again by itself within a minute \
         while its uzcode daemon runs.",
    )
}

/// Have `host` do `act` to the workspace `ticket` names: here when its
/// relay socket is here, else on the instance it is on.
pub(crate) async fn act_on(app: &App, host: &HostRow, ticket: Ticket, act: &Act) -> AppResult<()> {
    if let Some(link) = app.relay.link(&host.id) {
        return act_here(app, &host.name, &link, &ticket, act).await;
    }
    let Some(url) = host
        .relay_url
        .as_ref()
        .filter(|url| **url != app.relay.internal_url)
    else {
        return Err(host_gone());
    };
    let raw = ticket.encode_for(&act.purpose(), &app.settings.secret_key);
    let answer = app
        .http
        .post(format!("{url}/workspaces/act"))
        .query(&[
            ("do", act.name()),
            ("user", act.user()),
            ("ticket", raw.as_str()),
        ])
        .header(RELAYED, "1")
        .timeout(Duration::from_secs(ACT_SECONDS + 10))
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(%url, "handing a workspace's {} on: {err}", act.name());
            host_gone()
        })?;
    let status = answer.status().as_u16();
    if (200..300).contains(&status) {
        return Ok(());
    }
    let body: Value = answer.json().await.unwrap_or_default();
    Err(AppError {
        status: StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
        detail: match &body["detail"] {
            Value::Null => Value::String(format!("{} didn't do it.", host.name)),
            detail => detail.clone(),
        },
        missing: None,
        touch: false,
    })
}

/// Ask the host on `link`, here, to do `act`, and wait for how it went.
async fn act_here(
    app: &App,
    host_name: &str,
    link: &HostLink,
    ticket: &Ticket,
    act: &Act,
) -> AppResult<()> {
    if link.environment != ticket.environment {
        return Err(AppError::not_found("No such workspace on that host."));
    }
    if !app.relay.use_ticket(ticket) {
        return Err(AppError::unauthorized("That ticket was used; try again."));
    }
    let request = app.relay.next_session();
    let asked = link.ask(request, act, &ticket.workspace);
    match tokio::time::timeout(Duration::from_secs(ACT_SECONDS), asked).await {
        Ok(Ok(Ok(_))) => Ok(()),
        Ok(Ok(Err(why))) => Err(AppError::bad_gateway(why)),
        Ok(Err(_)) => Err(AppError::bad_gateway(format!(
            "{host_name} went away before it said whether it was done; look again in a minute."
        ))),
        Err(_) => {
            link.forget(request);
            Err(AppError::new(
                StatusCode::GATEWAY_TIMEOUT,
                format!(
                    "{host_name} didn't say it was done within {ACT_SECONDS} seconds. Its uzcode \
                     daemon may be older than doing that from here; look again in a minute."
                ),
            ))
        }
    }
}

#[derive(Deserialize)]
struct ActQuery {
    #[serde(default, rename = "do")]
    act: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    ticket: String,
}

/// An act another instance hands on, here where the host's relay socket is.
async fn act_relayed(
    State(app): State<Arc<App>>,
    Query(query): Query<ActQuery>,
) -> AppResult<StatusCode> {
    let act =
        Act::parse(&query.act, &query.user).ok_or_else(|| AppError::bad_request("No such act."))?;
    let ticket = Ticket::decode_for(&query.ticket, &act.purpose(), &app.settings.secret_key)
        .ok_or_else(|| AppError::unauthorized("That ticket is unknown or ran out; try again."))?;
    let link = app.relay.link(&ticket.host_id).ok_or_else(host_gone)?;
    let host = app
        .store
        .get_host(&ticket.environment, &ticket.host_id)
        .await?;
    let name = match host {
        Some(host) => host.name,
        None => return Err(AppError::not_found("No such workspace on that host.")),
    };
    act_here(&app, &name, &link, &ticket, &act).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ShellQuery {
    #[serde(default)]
    ticket: String,
    /// An admin shell's: the passkey's assertion on the signer's
    /// challenge, JSON in base64url.
    #[serde(default)]
    assertion: String,
}

/// The browser's shell: served here when the host's relay socket is here,
/// else handed to the instance it is on.
async fn shell(
    State(app): State<Arc<App>>,
    Query(query): Query<ShellQuery>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let key = &app.settings.secret_key;
    let (ticket, admin) = match Ticket::decode(&query.ticket, key) {
        Some(ticket) => (ticket, false),
        None => match Ticket::decode_for(&query.ticket, ADMIN_SHELL, key) {
            Some(ticket) => (ticket, true),
            None => {
                return AppError::unauthorized(
                    "That shell ticket is unknown or ran out; open the shell again.",
                )
                .into_response();
            }
        },
    };
    if let Some(link) = app.relay.link(&ticket.host_id) {
        if link.environment != ticket.environment {
            return AppError::not_found("No such workspace on that host.").into_response();
        }
        if !app.relay.use_ticket(&ticket) {
            return AppError::unauthorized("That shell ticket was used; open the shell again.")
                .into_response();
        }
        // An admin shell needs shell.admin, now and not only when its
        // ticket was made: its ID tokens are for the cluster's admins.
        let mut signer = None;
        if admin {
            match app
                .store
                .user_permissions(&app.identity, &ticket.user_id)
                .await
            {
                Ok(held) if held.contains(KUBE_PERMISSION) => {}
                Ok(_) => return AppError::missing(KUBE_PERMISSION).into_response(),
                Err(err) => return AppError::from(err).into_response(),
            }
            // With a passkey's assertion, which the cluster's token signer
            // takes for the shell's kubectl tokens (#152); without, the
            // shell has no kubectl.
            if !query.assertion.is_empty() {
                let assertion = URL_SAFE_NO_PAD
                    .decode(query.assertion.trim_end_matches('='))
                    .ok()
                    .and_then(|j| serde_json::from_slice::<Value>(&j).ok())
                    .filter(Value::is_object);
                let Some(assertion) = assertion else {
                    return AppError::bad_request(
                        "That passkey assertion isn't one; open the shell again.",
                    )
                    .into_response();
                };
                let bastion = match app
                    .store
                    .get_host(&ticket.environment, &ticket.host_id)
                    .await
                {
                    Ok(Some(host)) => host,
                    Ok(None) => return AppError::not_found("No such host.").into_response(),
                    Err(err) => return AppError::from(err).into_response(),
                };
                signer = Some(AdminShell { bastion, assertion });
            }
        }
        let session = app.relay.next_session();
        if admin {
            tracing::info!(host = %ticket.host_id, who = %ticket.who(), session, "admin shell");
        }
        let app = app.clone();
        return upgrade
            .on_upgrade(move |ws| serve_shell(app, link, session, ticket, admin, signer, ws));
    }

    let gone = || host_gone().into_response();
    if headers.contains_key(RELAYED) {
        return gone();
    }
    let host = match app
        .store
        .get_host(&ticket.environment, &ticket.host_id)
        .await
    {
        Ok(Some(host)) => host,
        Ok(None) => return AppError::not_found("No such workspace on that host.").into_response(),
        Err(err) => return AppError::from(err).into_response(),
    };
    let Some(url) = host.relay_url.filter(|url| *url != app.relay.internal_url) else {
        return gone();
    };
    match hand_on(&url, &query.ticket, &query.assertion).await {
        Ok(upstream) => upgrade.on_upgrade(move |ws| pipe(ws, upstream)),
        Err(tungstenite::Error::Http(answer)) => {
            let status =
                StatusCode::from_u16(answer.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let body = answer.into_body().unwrap_or_default();
            (
                status,
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                body,
            )
                .into_response()
        }
        Err(err) => {
            tracing::warn!(%url, "handing a shell on: {err}");
            gone()
        }
    }
}

type Upstream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// The same shell, opened on the instance at `url`.
async fn hand_on(url: &str, ticket: &str, assertion: &str) -> Result<Upstream, tungstenite::Error> {
    use tungstenite::client::IntoClientRequest;
    let ws_url = match url.split_once("://") {
        Some(("https", rest)) => format!("wss://{rest}"),
        Some((_, rest)) => format!("ws://{rest}"),
        None => format!("ws://{url}"),
    };
    let mut url = format!("{ws_url}/workspaces/shell?ticket={ticket}");
    if !assertion.is_empty() {
        // base64url: nothing in it to escape.
        url.push_str(&format!("&assertion={assertion}"));
    }
    let mut request = url.into_client_request()?;
    request
        .headers_mut()
        .insert(RELAYED, axum::http::HeaderValue::from_static("1"));
    let connecting = tokio_tungstenite::connect_async(request);
    let (upstream, _) = tokio::time::timeout(Duration::from_secs(10), connecting)
        .await
        .map_err(|_| tungstenite::Error::Io(std::io::ErrorKind::TimedOut.into()))??;
    Ok(upstream)
}

/// The browser's socket and another instance's, joined.
async fn pipe(ws: WebSocket, upstream: Upstream) {
    let (mut to_browser, mut from_browser) = ws.split();
    let (mut to_upstream, mut from_upstream) = upstream.split();
    let down = async {
        while let Some(Ok(message)) = from_upstream.next().await {
            let message = match message {
                tungstenite::Message::Text(text) => Message::Text(text.as_str().into()),
                tungstenite::Message::Binary(bytes) => Message::Binary(bytes),
                tungstenite::Message::Close(_) => break,
                _ => continue,
            };
            if to_browser.send(message).await.is_err() {
                break;
            }
        }
        let _ = to_browser.close().await;
    };
    let up = async {
        while let Some(Ok(message)) = from_browser.next().await {
            let message = match message {
                Message::Text(text) => tungstenite::Message::Text(text.as_str().into()),
                Message::Binary(bytes) => tungstenite::Message::Binary(bytes),
                Message::Close(_) => break,
                _ => continue,
            };
            if to_upstream.send(message).await.is_err() {
                break;
            }
        }
        let _ = to_upstream.close().await;
    };
    tokio::select! {
        () = down => {},
        () = up => {},
    }
}

/// What a page's frame asks of its shell, in restty's PTY protocol.
enum FromPage {
    Input(String),
    Resize(u16, u16),
}

fn from_page(message: Message) -> Option<FromPage> {
    let text = match message {
        Message::Text(text) => text,
        Message::Binary(bytes) => {
            return Some(FromPage::Input(
                String::from_utf8_lossy(&bytes).into_owned(),
            ));
        }
        _ => return None,
    };
    let value: Value = serde_json::from_str(text.as_str()).ok()?;
    match value["type"].as_str()? {
        "input" => Some(FromPage::Input(value["data"].as_str()?.to_string())),
        "resize" => {
            let dim = |k: &str| value[k].as_u64().map(|n| n.clamp(1, 1000) as u16);
            Some(FromPage::Resize(dim("cols")?, dim("rows")?))
        }
        _ => None,
    }
}

/// A server message restty shows: `{"type": "error", "message": ...}`.
/// What the page says when an admin shell's account hasn't (or no longer
/// has) shell.admin.
fn lost_admin() -> String {
    format!(
        "An admin shell needs the permission {KUBE_PERMISSION}, which your account hasn't got; \
         the shell is closed."
    )
}

fn page_error(message: &str) -> Message {
    Message::Text(
        json!({"type": "error", "message": message})
            .to_string()
            .into(),
    )
}

/// An admin shell's way to its kubectl's tokens: the bastion, and the
/// passkey's assertion the cluster's token signer takes (#152).
struct AdminShell {
    bastion: HostRow,
    assertion: Value,
}

/// One shell, between the page and the host's relay socket here: in the
/// ticket's workspace, or an admin shell on the host.
async fn serve_shell(
    app: Arc<App>,
    link: Arc<HostLink>,
    session: u32,
    ticket: Ticket,
    admin: bool,
    signer: Option<AdminShell>,
    ws: WebSocket,
) {
    let (mut sink, mut stream) = ws.split();

    // restty says the page's size as soon as it is connected.
    let (mut cols, mut rows) = (80, 24);
    let first = tokio::time::timeout(FIRST_SIZE, async {
        while let Some(Ok(message)) = stream.next().await {
            if let Some(FromPage::Resize(c, r)) = from_page(message) {
                return Some((c, r));
            }
        }
        None
    });
    match first.await {
        Ok(Some(size)) => (cols, rows) = size,
        Ok(None) => return,
        Err(_) => {}
    }

    let (tx, mut rx) = mpsc::channel::<Down>(BACKLOG);
    if !link.add_session(session, tx) {
        let why = format!(
            "This host carries {} shells already; close one first.",
            crate::relay::MAX_SESSIONS
        );
        let _ = sink.send(page_error(&why)).await;
        return;
    }
    // Whether the account holds shell.admin still: the shell ends once
    // it doesn't.
    let holds = async || -> bool {
        match app
            .store
            .user_permissions(&app.identity, &ticket.user_id)
            .await
        {
            Ok(held) => held.contains(KUBE_PERMISSION),
            Err(err) => {
                tracing::warn!(user = %ticket.user_id, "reading permissions for an admin shell: {err:#}");
                false
            }
        }
    };
    // The kubectl token the cluster's signer gives for the passkey's
    // assertion, and the session that trades for fresh ones.
    let mut admin_session = String::new();
    if admin && !holds().await {
        let _ = sink.send(page_error(&lost_admin())).await;
        link.end_session(session);
        return;
    }
    let token = match &signer {
        Some(signer) => {
            let sign = json!({"do": "sign", "assertion": signer.assertion});
            match crate::signer::ask(&app, ticket.user_id, &signer.bastion, sign).await {
                Ok(signed) => {
                    admin_session = signed["session"].as_str().unwrap_or_default().to_string();
                    signed["token"].as_str().map(str::to_string)
                }
                Err(err) => {
                    let why = err.detail.as_str().unwrap_or("The cluster didn't sign.");
                    let _ = sink.send(page_error(why)).await;
                    link.end_session(session);
                    return;
                }
            }
        }
        None => None,
    };
    link.send(if admin {
        let mut open = json!({
            "type": "open", "session": session, "host": true, "who": ticket.who(),
            "cols": cols, "rows": rows,
        });
        if let Some(token) = token {
            open["kube_token"] = json!(token);
        }
        open
    } else {
        json!({
            "type": "open", "session": session, "workspace": ticket.workspace,
            "cols": cols, "rows": rows,
        })
    });

    let every = Duration::from_secs(crate::signer::REFRESH_SECONDS);
    let mut refresh = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    let mut page_left = false;
    loop {
        tokio::select! {
            _ = refresh.tick(), if admin => {
                if let Some(signer) = &signer {
                    if !holds().await {
                        let _ = sink.send(page_error(&lost_admin())).await;
                        break;
                    }
                    let fresh = json!({"do": "refresh", "session": admin_session});
                    match crate::signer::ask(&app, ticket.user_id, &signer.bastion, fresh).await {
                        Ok(refreshed) => {
                            let token = refreshed["token"].as_str().unwrap_or_default();
                            link.send(json!({
                                "type": "token", "session": session, "kube_token": token,
                            }));
                        }
                        // A controller away for a moment: the token the
                        // shell has lasts past the next try.
                        Err(err) => tracing::warn!(
                            session, "refreshing an admin shell's token: {}", err.detail
                        ),
                    }
                }
            }
            down = rx.recv() => match down {
                Some(Down::Output(bytes)) => {
                    if sink.send(Message::Binary(bytes)).await.is_err() {
                        page_left = true;
                        break;
                    }
                }
                Some(Down::Exited(code)) => {
                    let exit = json!({"type": "exit", "code": code}).to_string();
                    let _ = sink.send(Message::Text(exit.into())).await;
                    break;
                }
                Some(Down::Closed(why)) => {
                    let _ = sink.send(page_error(&why)).await;
                    break;
                }
                // Cut off: the page didn't keep up.
                None => {
                    let _ = sink.send(page_error("The page fell too far behind the shell.")).await;
                    page_left = true;
                    break;
                }
            },
            message = stream.next() => match message {
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                    page_left = true;
                    break;
                }
                Some(Ok(message)) => match from_page(message) {
                    Some(FromPage::Input(data)) => {
                        link.send(json!({"type": "input", "session": session, "data": data}));
                    }
                    Some(FromPage::Resize(c, r)) if (c, r) != (cols, rows) => {
                        (cols, rows) = (c, r);
                        link.send(json!({
                            "type": "resize", "session": session, "cols": cols, "rows": rows,
                        }));
                    }
                    _ => {}
                },
            },
        }
    }
    if link.end_session(session).is_some() || page_left {
        link.send(json!({"type": "close", "session": session}));
    }
    let _ = sink.close().await;
}

/// The daemon's relay socket: `Authorization: Bearer <host secret>`.
async fn connect(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let Some(secret) = bearer(&headers) else {
        return AppError::unauthorized("Missing host secret").into_response();
    };
    let host = match app.store.host_by_secret(&secret).await {
        Ok(Some(host)) => host,
        Ok(None) => return AppError::unauthorized("This host is not registered").into_response(),
        Err(err) => return AppError::from(err).into_response(),
    };
    upgrade.on_upgrade(move |ws| relay_host(app, host, ws))
}

async fn relay_host(app: Arc<App>, host: HostRow, ws: WebSocket) {
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let link = app.relay.attach(host.id, host.environment_id, tx);
    let here = app.relay.internal_url.clone();
    if let Err(err) = app
        .store
        .set_host_relay(&host.environment_id, &host.id, Some(&here), None)
        .await
    {
        tracing::error!(host = %host.id, "saying where the relay is: {err:#}");
    }
    tracing::info!(host = %host.id, name = %host.name, "relay connected");

    let (mut sink, mut stream) = ws.split();
    let mut ping = tokio::time::interval(PING);
    ping.tick().await;
    let mut heard = Instant::now();
    loop {
        tokio::select! {
            out = rx.recv() => {
                let Some(text) = out else { break };
                if sink.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
            _ = ping.tick() => {
                if heard.elapsed() > PING * 3 {
                    tracing::info!(host = %host.id, "relay went quiet");
                    break;
                }
                if sink.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }
            message = stream.next() => {
                heard = Instant::now();
                match message {
                    Some(Ok(Message::Binary(frame))) => output(&link, frame),
                    Some(Ok(Message::Text(text))) => from_host(&app, &host, &link, text.as_str()).await,
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }

    if app.relay.detach(&host.id, &link)
        && let Err(err) = app
            .store
            .set_host_relay(&host.environment_id, &host.id, None, Some(&here))
            .await
    {
        tracing::error!(host = %host.id, "forgetting the relay: {err:#}");
    }
    tracing::info!(host = %host.id, name = %host.name, "relay disconnected");
}

/// A binary frame from the daemon: a session's output.
fn output(link: &HostLink, frame: Bytes) {
    if frame.len() < 4 {
        return;
    }
    let session = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let Some(tx) = link.session(session) else {
        return;
    };
    if tx.try_send(Down::Output(frame.slice(4..))).is_err() {
        // The page is that far behind, or gone: let go of it, which ends it.
        link.end_session(session);
        link.send(json!({"type": "close", "session": session}));
    }
}

/// A text frame from the daemon.
async fn from_host(app: &App, host: &HostRow, link: &HostLink, text: &str) {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return;
    };
    match value["type"].as_str() {
        Some("closed") => {
            let Some(session) = value["session"].as_u64().map(|n| n as u32) else {
                return;
            };
            if let Some(tx) = link.end_session(session) {
                let down = match value["reason"].as_str().filter(|r| !r.is_empty()) {
                    Some(reason) => Down::Closed(clip(reason, 512)),
                    None => Down::Exited(value["code"].as_i64().unwrap_or(0) as i32),
                };
                let _ = tx.try_send(down);
            }
        }
        Some("done") => {
            let Some(request) = value["request"]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
            else {
                return;
            };
            let done = match value["error"].as_str().filter(|e| !e.is_empty()) {
                Some(why) => Err(clip(why, 512)),
                None => Ok(value["result"].clone()),
            };
            link.answer(request, done);
        }
        Some("groups") => {
            let cluster_id = clip(value["cluster_id"].as_str().unwrap_or_default(), 64);
            let status = crate::routes::groups::reported(&value["status"]);
            if let Err(err) = app
                .store
                .set_host_groups(&host.environment_id, &host.id, status.as_ref(), &cluster_id)
                .await
            {
                tracing::error!(host = %host.id, "keeping the node groups: {err:#}");
            }
        }
        Some("workspaces") => {
            let list: Vec<WorkspaceIn> =
                serde_json::from_value(value["workspaces"].clone()).unwrap_or_default();
            let cluster_id = clip(value["cluster_id"].as_str().unwrap_or_default(), 64);
            let Ok(list) = reported(list) else { return };
            if let Err(err) = app
                .store
                .set_host_workspaces(&host.environment_id, &host.id, &list, &cluster_id)
                .await
            {
                tracing::error!(host = %host.id, "keeping the workspaces: {err:#}");
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::types::Json as SqlJson;

    #[test]
    fn workspace_names_are_dns_labels() {
        assert!(valid_name("dev"));
        assert!(valid_name("ada-2"));
        assert!(!valid_name(""));
        assert!(!valid_name("-dev"));
        assert!(!valid_name("Dev"));
        assert!(!valid_name("a.b"));
        assert!(!valid_name(&"a".repeat(61)));
    }

    #[test]
    fn what_a_host_reports_is_cleaned_up() {
        let w = |name: &str, state: &str| WorkspaceIn {
            name: name.into(),
            state: state.into(),
            user: "ada".into(),
            image: "base".into(),
        };
        let kept = reported(vec![
            w("web", "running"),
            w("dev", "sleepy"),
            w("../etc", "running"),
            w("web", "stopped"),
        ])
        .unwrap();
        assert_eq!(
            kept,
            json!([
                {"name": "dev", "state": "unknown", "user": "ada", "image": "base"},
                {"name": "web", "state": "running", "user": "ada", "image": "base"},
            ])
        );
    }

    fn row(name: &str, cluster: &str, relay: bool, seen: DateTime<Utc>) -> HostRow {
        HostRow {
            id: Uuid::new_v4(),
            environment_id: EnvironmentId::first_of(&Uuid::nil()),
            name: name.into(),
            version: String::new(),
            arch: String::new(),
            os: String::new(),
            modules: SqlJson(json!([])),
            uptime_seconds: None,
            last_ip: None,
            last_seen_at: seen,
            created_at: seen,
            workspaces: SqlJson(
                json!([{"name": "dev", "state": "running", "user": "ada", "image": "i"}]),
            ),
            cluster_id: cluster.into(),
            relay_url: relay.then(|| "http://10.0.0.1:8000".to_string()),
            provider: None,
            provider_server_id: None,
            cluster: None,
        }
    }

    /// Two instances: the daemon's relay socket on one, the page on the
    /// other, which hands the shell on.
    #[tokio::test]
    async fn a_shell_rides_the_hosts_relay_socket_from_any_instance() {
        use axum::http::{Request, header};
        use tokio_tungstenite::connect_async;
        use tungstenite::Message as W;
        use tungstenite::client::IntoClientRequest;

        use crate::store::{Heartbeat, NewHost};
        use crate::testing::{self, Answer};

        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let listen = || tokio::net::TcpListener::bind("127.0.0.1:0");
        let (la, lb) = (listen().await.unwrap(), listen().await.unwrap());
        let (a_addr, b_addr) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
        let a = t.sibling(&format!("http://{a_addr}"));
        let b = t.sibling(&format!("http://{b_addr}"));
        for (listener, app) in [(la, a.clone()), (lb, b.clone())] {
            let service = crate::routes::router(app);
            tokio::spawn(async move { axum::serve(listener, service).await });
        }

        let user = testing::member(&b.store, "u14155552673@example.com").await;
        let environment = EnvironmentId::first_of(&user);
        let key = testing::session(&b.store, &user).await;
        let token = b
            .store
            .issue_host_enrollment(&environment, Utc::now() + chrono::Duration::hours(1), None)
            .await
            .unwrap();
        let new = NewHost {
            name: "ctl-1",
            machine_id: "m1",
            version: "0.1.0",
            arch: "x86_64",
            os: "Debian",
            ip: None,
        };
        let (host, secret) = b.store.register_host(&token, new).await.unwrap().unwrap();
        let reported = json!([{"name": "dev", "state": "running", "user": "ada", "image": "base"}]);
        let beat = Heartbeat {
            version: "0.1.0",
            modules: &json!([]),
            uptime_seconds: None,
            ip: None,
            workspaces: Some((&reported, "k1")),
        };
        b.store.host_heartbeat(&secret, beat).await.unwrap();

        let call = |method: &str, path: String| {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header("x-api-key", &key)
                .body(axum::body::Body::empty())
                .unwrap();
            let b = b.clone();
            async move { testing::request_app(&b, request).await }
        };
        let ticket_path = format!("/workspaces/{}/dev/shell", host.id);

        // Not connected yet: no ticket.
        let early: Answer = call("POST", ticket_path.clone()).await;
        assert_eq!(early.status, StatusCode::CONFLICT, "{}", early.body);

        // The daemon connects to a, on its own secret: its owner holding
        // nothing doesn't keep it off.
        testing::revoke(&b.store, &user, "member").await;
        let mut request = format!("ws://{a_addr}/hosts/connect")
            .into_client_request()
            .unwrap();
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {secret}").parse().unwrap(),
        );
        let (mut daemon, _) = connect_async(request).await.unwrap();
        let row = async || b.store.get_host(&environment, &host.id).await;
        for _ in 0..50 {
            if row().await.unwrap().unwrap().relay_url.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let row = row().await.unwrap().unwrap();
        assert!(row.relay_url.is_some(), "the relay socket didn't take");
        testing::grant(&b.store, &user, "member").await;

        let listed = call("GET", "/workspaces".into()).await;
        assert_eq!(listed.body["workspaces"][0]["name"], "dev");
        assert_eq!(listed.body["workspaces"][0]["connected"], true);
        assert_eq!(listed.body["workspaces"][0]["host_name"], "ctl-1");

        let issued = call("POST", ticket_path.clone()).await;
        assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
        let ticket = issued.body["ticket"].as_str().unwrap().to_string();

        // Someone with a grant in this environment gets one too, by naming
        // it: the ticket is for a host there, not in their own.
        let guest = testing::member(&b.store, "guest@example.com").await;
        testing::let_in(&b.store, &guest, &environment, "admin", None).await;
        let guests = testing::session(&b.store, &guest).await;
        let ask = |path: String| {
            let request = Request::builder()
                .method("POST")
                .uri(path)
                .header("x-api-key", &guests)
                .body(axum::body::Body::empty())
                .unwrap();
            let b = b.clone();
            async move { testing::request_app(&b, request).await }
        };
        for own in [
            ticket_path.clone(),
            format!("/environments/{guest}{ticket_path}"),
        ] {
            let refused: Answer = ask(own).await;
            assert_eq!(refused.status, StatusCode::NOT_FOUND, "{}", refused.body);
        }
        let named: Answer = ask(format!("/environments/{environment}{ticket_path}")).await;
        assert_eq!(named.status, StatusCode::OK, "{}", named.body);
        let guests = named.body["ticket"].as_str().unwrap();
        let of = Ticket::decode(guests, &b.settings.secret_key).unwrap();
        assert_eq!((of.user_id, of.environment), (guest, environment));
        // It opens, and the page leaves before it says its size.
        let shell_url = format!("ws://{b_addr}/workspaces/shell?ticket={guests}");
        drop(connect_async(&shell_url).await.unwrap());

        // The page opens the shell on b, which hands it to a.
        let shell_url = format!("ws://{b_addr}/workspaces/shell?ticket={ticket}");
        let (mut page, _) = connect_async(&shell_url).await.unwrap();
        let resize = json!({"type": "resize", "cols": 100, "rows": 30}).to_string();
        page.send(W::Text(resize.into())).await.unwrap();

        let next_text = |m: Option<Result<W, tungstenite::Error>>| -> Value {
            match m {
                Some(Ok(W::Text(text))) => serde_json::from_str(text.as_str()).unwrap(),
                other => panic!("wanted text, got {other:?}"),
            }
        };
        let open = next_text(daemon.next().await);
        assert_eq!(open["type"], "open");
        assert_eq!(open["workspace"], "dev");
        assert_eq!(
            (open["cols"].as_u64(), open["rows"].as_u64()),
            (Some(100), Some(30))
        );
        let session = open["session"].as_u64().unwrap() as u32;

        let mut frame = session.to_be_bytes().to_vec();
        frame.extend_from_slice(b"hello\r\n");
        daemon.send(W::Binary(frame.into())).await.unwrap();
        match page.next().await {
            Some(Ok(W::Binary(bytes))) => assert_eq!(&bytes[..], b"hello\r\n"),
            other => panic!("wanted the output, got {other:?}"),
        }

        let input = json!({"type": "input", "data": "ls\r"}).to_string();
        page.send(W::Text(input.into())).await.unwrap();
        let typed = next_text(daemon.next().await);
        assert_eq!(
            typed,
            json!({"type": "input", "session": session, "data": "ls\r"})
        );

        let closed = json!({"type": "closed", "session": session, "code": 3}).to_string();
        daemon.send(W::Text(closed.into())).await.unwrap();
        assert_eq!(
            next_text(page.next().await),
            json!({"type": "exit", "code": 3})
        );

        // A ticket is good once, wherever it is used.
        match connect_async(&shell_url).await {
            Err(tungstenite::Error::Http(answer)) => {
                assert_eq!(answer.status(), StatusCode::UNAUTHORIZED)
            }
            other => panic!("a used ticket opened a shell: {:?}", other.map(|_| ())),
        }

        // Its cluster's controller is listed, to make workspaces on.
        let listed = call("GET", "/workspaces".into()).await;
        assert_eq!(listed.body["clusters"][0]["host_id"], host.id.to_string());
        assert_eq!(listed.body["clusters"][0]["connected"], true);

        // Stopping it from b: the daemon stops it, says so in its list, then
        // answers; the list says so before the API does.
        let stopping = tokio::spawn(call("POST", format!("/workspaces/{}/dev/stop", host.id)));
        let ask = next_text(daemon.next().await);
        assert_eq!(
            (&ask["do"], &ask["workspace"]),
            (&json!("stop"), &json!("dev"))
        );
        let stopped = json!({"type": "workspaces", "cluster_id": "k1", "workspaces":
            [{"name": "dev", "state": "stopped", "user": "ada", "image": "base"}]});
        daemon
            .send(W::Text(stopped.to_string().into()))
            .await
            .unwrap();
        let done = json!({"type": "done", "request": ask["request"]});
        daemon.send(W::Text(done.to_string().into())).await.unwrap();
        let answer = stopping.await.unwrap();
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);
        let listed = call("GET", "/workspaces".into()).await;
        assert_eq!(listed.body["workspaces"][0]["state"], "stopped");
        let no_shell = call("POST", ticket_path.clone()).await;
        assert_eq!(no_shell.status, StatusCode::CONFLICT, "{}", no_shell.body);

        // Starting it again.
        let starting = tokio::spawn(call("POST", format!("/workspaces/{}/dev/start", host.id)));
        let ask = next_text(daemon.next().await);
        assert_eq!(ask["do"], "start");
        let done = json!({"type": "done", "request": ask["request"]});
        daemon.send(W::Text(done.to_string().into())).await.unwrap();
        let answer = starting.await.unwrap();
        assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.body);

        // Making one: the name and the user are checked here first, and one
        // that's there already isn't made again.
        let make = |name: &str, body: Value| {
            let request = Request::builder()
                .method("POST")
                .uri(format!("/workspaces/{}/{name}", host.id))
                .header("x-api-key", &key)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap();
            let b = b.clone();
            async move { testing::request_app(&b, request).await }
        };
        let root = make("web", json!({"user": "root"})).await;
        assert_eq!(root.status, StatusCode::BAD_REQUEST, "{}", root.body);
        let odd = make("Web_1", json!({"user": "ada"})).await;
        assert_eq!(odd.status, StatusCode::BAD_REQUEST, "{}", odd.body);
        let twice = make("dev", json!({"user": "ada"})).await;
        assert_eq!(twice.status, StatusCode::CONFLICT, "{}", twice.body);
        let making = tokio::spawn(make("web", json!({"user": "ada"})));
        let ask = next_text(daemon.next().await);
        assert_eq!(
            (&ask["do"], &ask["workspace"], &ask["user"]),
            (&json!("make"), &json!("web"), &json!("ada"))
        );
        let done = json!({"type": "done", "request": ask["request"]});
        daemon.send(W::Text(done.to_string().into())).await.unwrap();
        let made = making.await.unwrap();
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);

        // Closing it from b: a's socket carries the ask, the daemon's answer
        // carries back. A failure comes back as the daemon says it...
        let close_path = format!("/workspaces/{}/dev", host.id);
        let purging = tokio::spawn(call("DELETE", format!("{close_path}?purge=true")));
        let ask = next_text(daemon.next().await);
        assert_eq!(ask["type"], "workspace");
        assert_eq!(ask["workspace"], "dev");
        assert_eq!(ask["do"], "purge");
        let failed = json!({"type": "done", "request": ask["request"], "error": "no can do"});
        daemon
            .send(W::Text(failed.to_string().into()))
            .await
            .unwrap();
        let purged = purging.await.unwrap();
        assert_eq!(purged.status, StatusCode::BAD_GATEWAY, "{}", purged.body);
        assert_eq!(purged.body["detail"], "no can do");

        // ...and once it's done, it's off the list.
        let closing = tokio::spawn(call("DELETE", close_path.clone()));
        let ask = next_text(daemon.next().await);
        assert_eq!(ask["do"], "close");
        let done = json!({"type": "done", "request": ask["request"]});
        daemon.send(W::Text(done.to_string().into())).await.unwrap();
        let closed = closing.await.unwrap();
        assert_eq!(closed.status, StatusCode::NO_CONTENT, "{}", closed.body);
        let listed = call("GET", "/workspaces".into()).await;
        assert_eq!(listed.body["workspaces"], json!([]));
        let again = call("DELETE", close_path).await;
        assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.body);

        // The daemon goes; the host isn't connected any more.
        b.store
            .set_host_workspaces(&environment, &host.id, &reported, "k1")
            .await
            .unwrap();
        daemon.close(None).await.unwrap();
        for _ in 0..50 {
            let row = b.store.get_host(&environment, &host.id).await;
            if row.unwrap().unwrap().relay_url.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let listed = call("GET", "/workspaces".into()).await;
        assert_eq!(listed.body["workspaces"][0]["connected"], false);
    }

    /// A bastion's admin shell: listed, paid for with a ticket of its own,
    /// handed from one instance to the other, and opened on the host with
    /// who it is for.
    #[tokio::test]
    async fn an_admin_shell_rides_a_bastions_relay_socket() {
        use axum::http::{Request, header};
        use tokio_tungstenite::connect_async;
        use tungstenite::Message as W;
        use tungstenite::client::IntoClientRequest;

        use crate::store::{Heartbeat, NewHost};
        use crate::testing::{self, Answer};

        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let listen = || tokio::net::TcpListener::bind("127.0.0.1:0");
        let (la, lb) = (listen().await.unwrap(), listen().await.unwrap());
        let (a_addr, b_addr) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
        let a = t.sibling(&format!("http://{a_addr}"));
        let b = t.sibling(&format!("http://{b_addr}"));
        for (listener, app) in [(la, a.clone()), (lb, b.clone())] {
            let service = crate::routes::router(app);
            tokio::spawn(async move { axum::serve(listener, service).await });
        }

        let user = testing::bare_user(&b.store).await;
        testing::grant(&b.store, &user, "member").await;
        let environment = EnvironmentId::first_of(&user);
        let key = testing::session(&b.store, &user).await;
        let register = |name: &'static str, machine: &'static str, modules: Value| {
            let b = b.clone();
            async move {
                let token = b
                    .store
                    .issue_host_enrollment(
                        &environment,
                        Utc::now() + chrono::Duration::hours(1),
                        None,
                    )
                    .await
                    .unwrap();
                let new = NewHost {
                    name,
                    machine_id: machine,
                    version: "0.1.0",
                    arch: "x86_64",
                    os: "Debian",
                    ip: None,
                };
                let (host, secret) = b.store.register_host(&token, new).await.unwrap().unwrap();
                let beat = Heartbeat {
                    version: "0.1.0",
                    modules: &modules,
                    uptime_seconds: None,
                    ip: None,
                    workspaces: None,
                };
                b.store.host_heartbeat(&secret, beat).await.unwrap();
                (host, secret)
            }
        };
        let (bastion, secret) = register(
            "bastion-1",
            "m-bastion",
            json!([{"name": "shell", "status": "ok"}, {"name": "relay", "status": "ok"}]),
        )
        .await;
        let (plain, _) = register(
            "web-1",
            "m-web",
            json!([{"name": "shell", "status": "off"}]),
        )
        .await;
        // The cluster's controller, whose token signer gives the shell's
        // kubectl its tokens (#152).
        let (controller, controller_secret) =
            register("cp-1", "m-cp", json!([{"name": "signer", "status": "ok"}])).await;
        b.store
            .set_host_groups(
                &environment,
                &controller.id,
                Some(&json!({"groups": []})),
                "k1",
            )
            .await
            .unwrap();

        let call = |path: String| {
            let request = Request::builder()
                .method("POST")
                .uri(path)
                .header("x-api-key", &key)
                .body(axum::body::Body::empty())
                .unwrap();
            let b = b.clone();
            async move { testing::request_app(&b, request).await }
        };
        let get = |path: &str| {
            let request = Request::builder()
                .uri(path)
                .header("x-api-key", &key)
                .body(axum::body::Body::empty())
                .unwrap();
            let b = b.clone();
            async move { testing::request_app(&b, request).await }
        };

        // A host that isn't a bastion takes none; the bastion not before it connects.
        let none: Answer = call(format!("/hosts/{}/shell", plain.id)).await;
        assert_eq!(none.status, StatusCode::CONFLICT, "{}", none.body);
        assert!(
            none.body["detail"]
                .as_str()
                .unwrap()
                .contains("a bastion does")
        );
        let early: Answer = call(format!("/hosts/{}/shell", bastion.id)).await;
        assert_eq!(early.status, StatusCode::CONFLICT, "{}", early.body);

        let mut request = format!("ws://{a_addr}/hosts/connect")
            .into_client_request()
            .unwrap();
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {secret}").parse().unwrap(),
        );
        let (mut daemon, _) = connect_async(request).await.unwrap();
        // The controller on the same instance: the ticket's instance hands
        // the challenge on to it.
        let mut request = format!("ws://{a_addr}/hosts/connect")
            .into_client_request()
            .unwrap();
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {controller_secret}").parse().unwrap(),
        );
        let (signer, _) = connect_async(request).await.unwrap();
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
        let heard = asked.clone();
        tokio::spawn(async move {
            let (mut tx, mut rx) = signer.split();
            while let Some(Ok(W::Text(text))) = rx.next().await {
                let ask: Value = serde_json::from_str(text.as_str()).unwrap();
                heard.lock().unwrap().push(ask.clone());
                let mut done = json!({"type": "done", "request": ask["request"]});
                match (ask["type"].as_str(), ask["do"].as_str()) {
                    (Some("signer"), Some("challenge")) => {
                        done["result"] =
                            json!({"challenge": "c1", "rp_id": "localhost", "allow": ["k"]});
                    }
                    (Some("signer"), Some("nonce")) => {
                        done["result"] = json!({"challenge": "n1", "expires_at": 1});
                    }
                    (Some("signer"), Some("login")) if ask["machine"] == "laptop" => {
                        done["result"] = json!({"sealed": {"box": "B"}, "expires_at": 2});
                    }
                    (Some("signer"), Some("sign")) if ask["assertion"]["id"] == "k" => {
                        done["result"] = json!({"token": "T1", "session": "S1"});
                    }
                    _ => done["error"] = json!("That passkey isn't one of this cluster's admins'."),
                }
                tx.send(W::Text(done.to_string().into())).await.unwrap();
            }
        });
        for _ in 0..50 {
            let row = |id| {
                let b = b.clone();
                async move {
                    let row = b.store.get_host(&environment, &id).await;
                    row.unwrap().unwrap()
                }
            };
            if row(bastion.id).await.relay_url.is_some()
                && row(controller.id).await.relay_url.is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let listed = get("/workspaces").await;
        assert_eq!(
            listed.body["bastions"].as_array().unwrap().len(),
            1,
            "{}",
            listed.body
        );
        assert_eq!(listed.body["bastions"][0]["host_name"], "bastion-1");
        assert_eq!(listed.body["bastions"][0]["connected"], true);
        assert_eq!(listed.body["workspaces"], json!([]));
        let hosts = get("/hosts").await;
        let shells: Vec<(&str, bool)> = hosts.body["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (h["name"].as_str().unwrap(), h["shell"].as_bool().unwrap()))
            .collect();
        assert_eq!(
            shells,
            [("bastion-1", true), ("cp-1", false), ("web-1", false)]
        );

        let issued = call(format!("/hosts/{}/shell", bastion.id)).await;
        assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
        let ticket = issued.body["ticket"].as_str().unwrap().to_string();
        // Not good for a workspace's actions.
        assert!(Ticket::decode(&ticket, &b.settings.secret_key).is_none());
        // With the signer's challenge for a passkey.
        assert_eq!(issued.body["passkey"]["challenge"], "c1");
        assert_eq!(issued.body["passkey"]["allow"], json!(["k"]));

        // No touch: the shell opens, its kubectl with no token.
        let bare = format!("ws://{b_addr}/workspaces/shell?ticket={ticket}");
        let (mut page, _) = connect_async(&bare).await.unwrap();
        let resize = json!({"type": "resize", "cols": 80, "rows": 24}).to_string();
        page.send(W::Text(resize.into())).await.unwrap();
        let open = match daemon.next().await {
            Some(Ok(W::Text(text))) => serde_json::from_str::<Value>(text.as_str()).unwrap(),
            other => panic!("wanted the open, got {other:?}"),
        };
        assert_eq!(
            (&open["type"], &open["host"]),
            (&json!("open"), &json!(true))
        );
        assert!(open.get("kube_token").is_none(), "{open}");
        drop(page);
        loop {
            match daemon.next().await {
                Some(Ok(W::Text(text))) if text.as_str().contains("\"close\"") => break,
                Some(Ok(_)) => {}
                other => panic!("wanted the close, got {other:?}"),
            }
        }
        let issued = call(format!("/hosts/{}/shell", bastion.id)).await;
        let ticket = issued.body["ticket"].as_str().unwrap().to_string();
        let assertion = URL_SAFE_NO_PAD.encode(json!({"id": "k", "signature": "s"}).to_string());
        let shell_url =
            format!("ws://{b_addr}/workspaces/shell?ticket={ticket}&assertion={assertion}");
        let (mut page, _) = connect_async(&shell_url).await.unwrap();
        let resize = json!({"type": "resize", "cols": 120, "rows": 40}).to_string();
        page.send(W::Text(resize.into())).await.unwrap();
        let open = match daemon.next().await {
            Some(Ok(W::Text(text))) => serde_json::from_str::<Value>(text.as_str()).unwrap(),
            other => panic!("wanted the open, got {other:?}"),
        };
        assert_eq!(open["type"], "open");
        assert_eq!(open["host"], true);
        assert_eq!(
            open["who"],
            user.to_string(),
            "no email or username: the account's id"
        );
        assert!(open.get("workspace").is_none());
        assert_eq!(open["cols"], 120);
        // With the token the cluster's signer gave for the assertion, which
        // kubectl there logs in with.
        assert_eq!(open["kube_token"], "T1");
        let signed = asked.lock().unwrap().clone();
        assert_eq!(signed.last().unwrap()["do"], "sign");
        assert_eq!(signed.last().unwrap()["assertion"]["signature"], "s");

        let session = open["session"].as_u64().unwrap() as u32;
        let mut frame = session.to_be_bytes().to_vec();
        frame.extend_from_slice(b"admin@bastion:~$ ");
        daemon.send(W::Binary(frame.into())).await.unwrap();
        match page.next().await {
            Some(Ok(W::Binary(bytes))) => assert_eq!(&bytes[..], b"admin@bastion:~$ "),
            other => panic!("wanted the output, got {other:?}"),
        }

        // `uz kube login` (#153): a challenge, then a token, both the
        // signer's; the API only carries them, and nothing else.
        let ask = |body: Value| {
            let request = Request::builder()
                .method("POST")
                .uri("/kube/login")
                .header("x-api-key", &key)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap();
            let b = b.clone();
            async move { testing::request_app(&b, request).await }
        };
        let nonce = ask(json!({})).await;
        assert_eq!(nonce.status, StatusCode::OK, "{}", nonce.body);
        assert_eq!(nonce.body["challenge"], "n1");
        let proof = |machine: &str| {
            json!({"login": {"challenge": "n1", "machine": machine, "signature": "s",
                             "seal_to": "k", "access_token": "t"}})
        };
        let login = ask(proof("laptop")).await;
        assert_eq!(login.status, StatusCode::OK, "{}", login.body);
        assert_eq!(login.body["sealed"]["box"], "B");
        let carried = asked.lock().unwrap().last().unwrap().clone();
        assert_eq!(
            (&carried["do"], &carried["challenge"], &carried["signature"]),
            (&json!("login"), &json!("n1"), &json!("s"))
        );
        assert_eq!(
            (&carried["access_token"], &carried["seal_to"]),
            (&json!("t"), &json!("k"))
        );
        let refused = ask(proof("phone")).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
        let other = ask(json!({"cluster": "k2"})).await;
        assert_eq!(other.status, StatusCode::CONFLICT, "{}", other.body);

        // Owning the bastion isn't enough: a ticket made while the account
        // held shell.admin opens nothing once it doesn't (#167).
        let issued = call(format!("/hosts/{}/shell", bastion.id)).await;
        assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
        let ticket = issued.body["ticket"].as_str().unwrap().to_string();
        testing::revoke(&b.store, &user, "member").await;
        let shell_url = format!("ws://{b_addr}/workspaces/shell?ticket={ticket}");
        match connect_async(&shell_url).await {
            Err(tungstenite::Error::Http(answer)) => {
                assert_eq!(answer.status().as_u16(), 403);
                let body: Value = serde_json::from_slice(&answer.into_body().unwrap()).unwrap();
                assert_eq!(body["missing"], KUBE_PERMISSION);
            }
            other => panic!("wanted a 403, got {:?}", other.map(|_| ())),
        }
        let refused = call(format!("/hosts/{}/shell", bastion.id)).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
        let refused = ask(json!({})).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
    }

    #[test]
    fn a_cluster_lists_each_workspace_once_from_its_best_host() {
        let now = Utc::now();
        let listed = listed(
            vec![
                row("c1", "k1", false, now),
                row("c2", "k1", true, now - chrono::Duration::seconds(60)),
                row("c3", "k1", true, now - chrono::Duration::hours(2)),
                row("solo", "", false, now),
            ],
            now,
        );
        let got: Vec<(&str, &str, bool)> = listed
            .iter()
            .map(|w| (w.name.as_str(), w.host_name.as_str(), w.connected))
            .collect();
        assert_eq!(got, [("dev", "c2", true), ("dev", "solo", false)]);
    }

    /// The controllers were replaced: the new one, connected, reports the
    /// cluster without `old`, which the gone ones still list.
    #[test]
    fn a_replaced_controllers_list_never_shows() {
        let now = Utc::now();
        let mut gone = row("c-old", "k1", false, now - chrono::Duration::hours(3));
        gone.workspaces = SqlJson(json!([
            {"name": "dev", "state": "running", "user": "ada", "image": "i"},
            {"name": "old", "state": "running", "user": "ada", "image": "i"},
        ]));
        let listed = listed(vec![gone, row("c-new", "k1", true, now)], now);
        let got: Vec<(&str, &str, bool)> = listed
            .iter()
            .map(|w| (w.name.as_str(), w.host_name.as_str(), w.connected))
            .collect();
        assert_eq!(got, [("dev", "c-new", true)]);
    }
}
