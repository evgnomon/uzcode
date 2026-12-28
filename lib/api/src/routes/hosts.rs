// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! /hosts: uzcoded calling home.
//!
//! The console (or `uz daemon register`) asks for a one-time enrollment
//! token and hands it to the host: the console inside one command the user
//! pastes there, which runs the script at `GET /hosts/install`
//! (install-host.sh) to put uzcoded on it. The daemon there registers
//! with it (`POST /hosts/register`) and gets a secret of its own, which it
//! sends with a heartbeat every few minutes (`POST /hosts/heartbeat`). The
//! user's key never goes on the host. Deleting a host here makes its secret
//! stop working, and the daemon then stops calling.
//!
//! An enrollment can ask for the host to run a single-node Kubernetes
//! cluster (`{"cluster": "single"}`), so it runs workspaces with nothing
//! else set up (#145). The host keeps what was asked for here, and the
//! register and heartbeat answers carry its kube settings
//! ([`kube_settings`]), which the daemon puts in place when the host has
//! none: the host never holds the only copy.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use chrono::{Duration, Utc};
use endpoints::Repo;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::App;
use crate::error::{AppError, AppResult};
use crate::extract::{Client, JsonBody, MaybeClient};
use crate::models::{
    HeartbeatIn, HeartbeatOut, HostCountsOut, HostEnrollmentIn, HostEnrollmentOut, HostListOut,
    HostOut, HostRegisterIn, HostRegisterOut, ServerOut,
};
use crate::routes::access::{Api, Need};
#[cfg(test)]
use crate::store::NewServer;
use crate::store::{Heartbeat, HostQuery, HostRow, HostSort, HostState, NewHost, ts};

/// How often a host is asked to call.
pub const HEARTBEAT_SECONDS: u64 = 300;

/// A host is online while it last called within this many heartbeats.
const MISSED_BEATS: u64 = 3;

/// How long an enrollment token is good for.
const ENROLLMENT_TTL: Duration = Duration::hours(1);

/// The most module statuses one heartbeat may carry.
const MAX_MODULES: usize = 64;

/// Hosts per page unless asked otherwise, and the most one page holds.
const PAGE: i64 = 50;
const MAX_PAGE: i64 = 200;

/// How long a host may be silent and still be online.
pub(crate) fn online_window() -> Duration {
    Duration::seconds((HEARTBEAT_SECONDS * MISSED_BEATS) as i64)
}

pub fn routes(api: Api) -> Api {
    api.get("/hosts", "hosts.list", list_hosts)
        .get("/hosts/install", Need::Public, install_script)
        .post(
            "/hosts/enrollments",
            Need::PermissionOrHost("hosts.enroll"),
            create_enrollment,
        )
        .post("/hosts/register", Need::Public, register)
        .post("/hosts/heartbeat", Need::Public, heartbeat)
        .delete("/hosts/{host_id}", "hosts.delete", delete_host)
}

/// The script that puts uzcoded on a host and leaves it the token it is
/// run with: `curl -fsSL <api>/hosts/install | sh -s TOKEN`. Plain text, so
/// it reads in a browser before anyone pipes it into a shell.
const INSTALL_SCRIPT: &str = include_str!("install-host.sh");

async fn install_script(State(app): State<Arc<App>>) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        render_install_script(
            &app.settings.public_url,
            &app.settings.console_url,
            &app.settings.repo,
        ),
    )
}

/// The install script calling home to `endpoint`, sending people to
/// `console` for a token, with uzcoded from the releases of `repo`.
fn render_install_script(endpoint: &str, console: &str, repo: &Repo) -> String {
    INSTALL_SCRIPT
        .replace("@ENDPOINT@", endpoint)
        .replace("@CONSOLE@", console)
        .replace("@RELEASES@", &repo.releases())
        .replace("@LATEST@", &repo.latest())
}

/// A one-time token for one more host: asked for with your API key (the
/// console, `uz daemon register`), or with a registered host's secret, so
/// a cluster whose controller calls home enrolls its new nodes by itself
/// (the autoscaler, `uz kube group add`). The token is the owner's either
/// way, and good for one host, for an hour. It may ask for the host to run
/// a cluster of its own ([`HostEnrollmentIn::cluster`]).
async fn create_enrollment(
    State(app): State<Arc<App>>,
    MaybeClient(client): MaybeClient,
    headers: HeaderMap,
    JsonBody(payload): JsonBody<HostEnrollmentIn>,
) -> AppResult<Json<HostEnrollmentOut>> {
    let cluster = cluster_asked(payload.cluster.as_deref())?;
    let user_id = match (client, bearer(&headers)) {
        (Some(client), _) => client.0.user_id,
        (None, Some(secret)) => {
            app.store
                .host_by_secret(&secret)
                .await?
                .ok_or_else(|| AppError::unauthorized("This host is not registered"))?
                .user_id
        }
        (None, None) => return Err(AppError::unauthorized("Missing X-API-Key header")),
    };
    let expires_at = Utc::now() + ENROLLMENT_TTL;
    let token = app
        .store
        .issue_host_enrollment(&user_id, expires_at, cluster)
        .await?;
    Ok(Json(HostEnrollmentOut {
        token,
        expires_at: ts(expires_at),
    }))
}

/// A one-time token for a cloud server the user is making to be a host,
/// running the `cluster` asked for ([`cluster_asked`]).
pub(crate) async fn enroll(
    app: &App,
    user_id: &uuid::Uuid,
    cluster: Option<&str>,
) -> AppResult<String> {
    Ok(app
        .store
        .issue_host_enrollment(user_id, Utc::now() + ENROLLMENT_TTL, cluster)
        .await?)
}

/// The one kind of cluster a host is enrolled to run so far: a
/// single-node one of its own.
pub const SINGLE: &str = "single";

/// The cluster an enrollment asks for, checked: `None` for none.
pub(crate) fn cluster_asked(cluster: Option<&str>) -> AppResult<Option<&'static str>> {
    match cluster.map(str::trim) {
        None | Some("" | "none") => Ok(None),
        Some(SINGLE) => Ok(Some(SINGLE)),
        Some(_) => Err(AppError::invalid(
            &["body", "cluster"],
            "cluster is single (the host runs a single-node Kubernetes cluster) or none",
        )),
    }
}

/// The kube settings (uzcoded's `/etc/uz/kube.toml`, `uz_daemon::kube::
/// Settings`) of a host enrolled to run `cluster`. For `single`, a lone
/// k3s server as `uz kube enable` makes of one host: its built-in SQLite,
/// k3s's local-path storage (the default class) for the workspaces, no
/// Traefik (nothing comes in but the relay, which the daemon carries), and
/// not hardened, since a hardened controller is tainted for the cluster's
/// own pods and would take no workspace. Its API takes the nodes alone
/// once a host firewall is on; with none (the default), only k3s's own
/// credentials get in.
pub(crate) fn kube_settings(cluster: Option<&str>) -> Option<Value> {
    match cluster? {
        SINGLE => Some(json!({"enabled": true, "no_traefik": true, "api_from": []})),
        _ => None,
    }
}

/// The cloud-init user data of a server made to be a host: on its first
/// boot it runs the install script with `token`, as someone pasting the
/// hosts page's command would, and registers as `name`.
pub(crate) fn host_user_data(endpoint: &str, token: &str, name: &str) -> String {
    let endpoint = endpoint.trim_end_matches('/');
    format!(
        "#!/bin/sh
# From uzcode.ai: put the uzcode daemon on this server and register it as
# one of your hosts with a one-time token. The script is {endpoint}/hosts/install.
command -v curl >/dev/null 2>&1 ||
  {{ apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl; }}
for i in 1 2 3 4 5 6 7 8 9 10; do
  curl -fsSL -o /run/uzcode-install.sh {endpoint}/hosts/install && break
  sleep 10
done
UZ_HOST_NAME={name} exec sh /run/uzcode-install.sh {token}
"
    )
}

/// Whether `name` does as a cloud server's name and its hostname: a DNS
/// label, lowercase.
pub(crate) fn is_host_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

async fn register(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    JsonBody(payload): JsonBody<HostRegisterIn>,
) -> AppResult<Json<HostRegisterOut>> {
    let name = clip(&payload.name, 253);
    let machine_id = clip(&payload.machine_id, 128);
    if name.is_empty() {
        return Err(AppError::invalid(&["body", "name"], "A host needs a name."));
    }
    if machine_id.is_empty() {
        return Err(AppError::invalid(
            &["body", "machine_id"],
            "A host needs a machine id.",
        ));
    }
    let ip = client_ip(&headers);
    let host = NewHost {
        name: &name,
        machine_id: &machine_id,
        version: &clip(&payload.version, 64),
        arch: &clip(&payload.arch, 32),
        os: &clip(&payload.os, 128),
        ip: ip.as_deref(),
    };
    let (row, secret) = app
        .store
        .register_host(&payload.token, host)
        .await?
        .ok_or_else(|| {
            AppError::unauthorized(
                "That enrollment token is unknown, used or ran out; \
                 the hosts page in the console gives you a new one.",
            )
        })?;
    tracing::info!(host = %row.id, name = %row.name, "host registered");
    Ok(Json(HostRegisterOut {
        id: row.id.to_string(),
        secret,
        heartbeat_seconds: HEARTBEAT_SECONDS,
        kube: kube_settings(row.cluster.as_deref()),
    }))
}

async fn heartbeat(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    JsonBody(payload): JsonBody<HeartbeatIn>,
) -> AppResult<Json<HeartbeatOut>> {
    let secret = bearer(&headers).ok_or_else(|| AppError::unauthorized("Missing host secret"))?;
    let mut modules = payload.modules;
    modules.truncate(MAX_MODULES);
    for m in &mut modules {
        m.name = clip(&m.name, 64);
        m.status = clip(&m.status, 32);
        m.detail = m.detail.as_deref().map(|d| clip(d, 512));
    }
    let modules = serde_json::to_value(modules).map_err(anyhow::Error::from)?;
    let ip = client_ip(&headers);
    let workspaces = payload
        .workspaces
        .map(super::workspaces::reported)
        .transpose()?;
    let cluster_id = clip(payload.cluster_id.as_deref().unwrap_or_default(), 64);
    let beat = Heartbeat {
        version: &clip(&payload.version, 64),
        modules: &modules,
        uptime_seconds: payload.uptime_seconds,
        ip: ip.as_deref(),
        workspaces: workspaces.as_ref().map(|w| (w, cluster_id.as_str())),
    };
    let row = app
        .store
        .host_heartbeat(&secret, beat)
        .await?
        .ok_or_else(|| AppError::unauthorized("This host is not registered"))?;
    Ok(Json(HeartbeatOut {
        id: row.id.to_string(),
        heartbeat_seconds: HEARTBEAT_SECONDS,
        kube: kube_settings(row.cluster.as_deref()),
    }))
}

/// `GET /hosts?q=web&state=offline&sort=quiet&limit=50&offset=0`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct ListQuery {
    q: String,
    state: Option<String>,
    sort: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list_hosts(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Query(query): Query<ListQuery>,
) -> AppResult<Json<HostListOut>> {
    let state = match query.state.as_deref().unwrap_or("all") {
        "all" => HostState::All,
        "online" => HostState::Online,
        "offline" => HostState::Offline,
        "failing" => HostState::Failing,
        _ => {
            return Err(AppError::invalid(
                &["query", "state"],
                "state is one of all, online, offline and failing",
            ));
        }
    };
    let sort = match query.sort.as_deref().unwrap_or("name") {
        "name" => HostSort::Name,
        "quiet" => HostSort::Quiet,
        _ => {
            return Err(AppError::invalid(
                &["query", "sort"],
                "sort is name or quiet",
            ));
        }
    };
    let limit = query.limit.unwrap_or(PAGE).clamp(1, MAX_PAGE);
    let offset = query.offset.unwrap_or(0).max(0);
    let search = clip(&query.q, 100);
    let servers = app
        .store
        .list_servers(&client.partition, &client.user_id)
        .await?;
    let coming = app
        .store
        .host_servers_coming(&client.partition, &client.user_id)
        .await?;
    let (rows, counts) = app
        .store
        .list_hosts(
            &client.partition,
            &client.user_id,
            &HostQuery {
                search: &search,
                state,
                sort,
                online_since: Utc::now() - online_window(),
                limit,
                offset,
            },
        )
        .await?;
    let server_of = |row: &HostRow| {
        servers
            .iter()
            .find(|s| {
                Some(&s.provider) == row.provider.as_ref()
                    && Some(&s.provider_server_id) == row.provider_server_id.as_ref()
            })
            .cloned()
            .map(super::servers::server_out)
    };
    Ok(Json(HostListOut {
        hosts: rows
            .into_iter()
            .map(|row| {
                let server = server_of(&row);
                host_out(row, server)
            })
            .collect(),
        coming: coming.into_iter().map(super::servers::server_out).collect(),
        total: counts.of(state),
        counts: HostCountsOut {
            all: counts.all,
            online: counts.online,
            offline: counts.offline,
            failing: counts.failing,
        },
        limit,
        offset,
    }))
}

async fn delete_host(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(host_id): Path<String>,
) -> AppResult<StatusCode> {
    if !app
        .store
        .delete_host(&client.partition, &client.user_id, &host_id)
        .await?
    {
        return Err(AppError::not_found("Host not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

fn host_out(row: HostRow, server: Option<ServerOut>) -> HostOut {
    let online = Utc::now() - row.last_seen_at < online_window();
    let modules = match row.modules.0 {
        Value::Array(items) => items,
        _ => Vec::new(),
    };
    let failing = online && modules.iter().any(|m| m["status"] == "error");
    let modules = Value::Array(modules);
    let shell = online && row.relay_url.is_some() && takes_admin_shells(&modules);
    HostOut {
        id: row.id.to_string(),
        name: row.name,
        version: row.version,
        arch: row.arch,
        os: row.os,
        modules,
        shell,
        uptime_seconds: row.uptime_seconds,
        last_ip: row.last_ip,
        online,
        failing,
        last_seen_at: ts(row.last_seen_at),
        created_at: ts(row.created_at),
        server,
        cluster: row.cluster,
    }
}

/// Whether a host with these module statuses takes admin shells: its
/// daemon's `shell` module is on, as on a bastion.
pub(crate) fn takes_admin_shells(modules: &Value) -> bool {
    modules.as_array().is_some_and(|all| {
        all.iter()
            .any(|m| m["name"] == "shell" && m["status"] == "ok")
    })
}

/// The token in `Authorization: Bearer ...`.
pub(crate) fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

/// Where the request came from, as the ingress in front of the API says:
/// the first address in `X-Forwarded-For`, else `X-Real-IP`.
fn client_ip(headers: &HeaderMap) -> Option<String> {
    let forwarded = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next());
    let real = || headers.get("x-real-ip").and_then(|v| v.to_str().ok());
    forwarded
        .or_else(real)
        .map(str::trim)
        .filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
        .map(str::to_string)
}

/// `value` trimmed and cut to at most `max` characters.
pub(crate) fn clip(value: &str, max: usize) -> String {
    value.trim().chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use serde_json::json;

    use super::*;
    use crate::testing::{self, Answer};

    async fn call(
        app: &Arc<App>,
        method: &str,
        path: &str,
        auth: (&str, &str),
        body: Option<Value>,
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(auth.0, auth.1);
        let body = match body {
            Some(json) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        testing::request_app(app, request.body(body).unwrap()).await
    }

    fn register_body(token: &str, machine: &str) -> Value {
        json!({
            "token": token, "name": "edge", "machine_id": machine,
            "version": "0.1.0", "arch": "x86_64", "os": "Debian GNU/Linux 13",
        })
    }

    /// A host keeps running on its own secret whatever its owner holds:
    /// registering with a token made earlier, calling home and enrolling
    /// its cluster's next node need no user permission.
    #[tokio::test]
    async fn a_hosts_routes_need_no_user_permission() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let user = testing::member(&app.store, "lapsed@example.com").await;
        let key = testing::session(&app.store, &user).await;
        let as_user = ("x-api-key", key.as_str());
        let enrolled = call(app, "POST", "/hosts/enrollments", as_user, None).await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
        let token = enrolled.body["token"].as_str().unwrap().to_string();

        testing::revoke(&app.store, &user, "member").await;
        let refused = call(app, "POST", "/hosts/enrollments", as_user, None).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.body["missing"], "hosts.enroll");
        let refused = call(app, "GET", "/hosts", as_user, None).await;
        assert_eq!(refused.body["missing"], "hosts.list");

        let registered = call(
            app,
            "POST",
            "/hosts/register",
            ("x-real-ip", "203.0.113.7"),
            Some(register_body(&token, "m1")),
        )
        .await;
        assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
        let bearer = format!("Bearer {}", registered.body["secret"].as_str().unwrap());
        let beat = call(
            app,
            "POST",
            "/hosts/heartbeat",
            ("authorization", &bearer),
            Some(json!({"version": "0.1.1"})),
        )
        .await;
        assert_eq!(beat.status, StatusCode::OK, "{}", beat.body);
        let more = call(
            app,
            "POST",
            "/hosts/enrollments",
            ("authorization", &bearer),
            None,
        )
        .await;
        assert_eq!(more.status, StatusCode::OK, "{}", more.body);
    }

    /// A new account in its trial enrolls a host; once the trial is over
    /// it gets 403, its host still calls home, and nothing is gone: paying
    /// brings it all back.
    #[tokio::test]
    async fn a_trial_enrolls_a_host_and_its_end_leaves_the_host_running() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let user = testing::user(&app.store, "trial@example.com").await;
        assert!(app.store.start_trial(&user, Utc::now()).await.unwrap());
        let key = testing::session(&app.store, &user).await;
        let as_user = ("x-api-key", key.as_str());
        let enrolled = call(app, "POST", "/hosts/enrollments", as_user, None).await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
        let token = enrolled.body["token"].as_str().unwrap().to_string();
        let registered = call(
            app,
            "POST",
            "/hosts/register",
            ("x-real-ip", "203.0.113.7"),
            Some(register_body(&token, "m1")),
        )
        .await;
        assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
        let bearer = format!("Bearer {}", registered.body["secret"].as_str().unwrap());
        let beat = || {
            call(
                app,
                "POST",
                "/hosts/heartbeat",
                ("authorization", bearer.as_str()),
                Some(json!({"version": "0.1.1"})),
            )
        };
        assert_eq!(beat().await.status, StatusCode::OK);

        testing::lapse(&app.store, &user, Utc::now() - chrono::Duration::days(1)).await;
        for (method, path, missing) in [
            ("POST", "/hosts/enrollments", "hosts.enroll"),
            ("GET", "/hosts", "hosts.list"),
        ] {
            let refused = call(app, method, path, as_user, None).await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(refused.body["missing"], missing);
        }
        let account = call(app, "GET", "/account", as_user, None).await;
        assert_eq!(account.body["membership"]["state"], "none");
        let still = beat().await;
        assert_eq!(still.status, StatusCode::OK, "{}", still.body);

        let paid_until = Utc::now() + chrono::Duration::days(30);
        assert!(
            app.store
                .extend_membership(&user, paid_until, "billing:stripe")
                .await
                .unwrap()
        );
        let hosts = call(app, "GET", "/hosts", as_user, None).await;
        assert_eq!(hosts.status, StatusCode::OK, "{}", hosts.body);
        assert_eq!(hosts.body["hosts"].as_array().unwrap().len(), 1);
        let account = call(app, "GET", "/account", as_user, None).await;
        assert_eq!(account.body["membership"]["state"], "paid");
    }

    #[tokio::test]
    async fn a_host_registers_calls_home_and_is_forgotten() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let user = testing::member(&app.store, "u14155552671@example.com").await;
        let key = testing::session(&app.store, &user).await;
        let as_user = ("x-api-key", key.as_str());

        let enrolled = call(app, "POST", "/hosts/enrollments", as_user, None).await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
        let token = enrolled.body["token"].as_str().unwrap().to_string();

        let registered = call(
            app,
            "POST",
            "/hosts/register",
            ("x-forwarded-for", "203.0.113.7, 10.0.0.1"),
            Some(register_body(&token, "m1")),
        )
        .await;
        assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
        assert_eq!(registered.body["heartbeat_seconds"], HEARTBEAT_SECONDS);
        let id = registered.body["id"].as_str().unwrap().to_string();
        let secret = registered.body["secret"].as_str().unwrap().to_string();

        // A token is good once.
        let again = call(
            app,
            "POST",
            "/hosts/register",
            ("x-real-ip", "203.0.113.7"),
            Some(register_body(&token, "m1")),
        )
        .await;
        assert_eq!(again.status, StatusCode::UNAUTHORIZED);

        let bearer = format!("Bearer {secret}");
        let beat = call(
            app,
            "POST",
            "/hosts/heartbeat",
            ("authorization", &bearer),
            Some(json!({
                "version": "0.1.1", "uptime_seconds": 42,
                "modules": [{"name": "mesh", "status": "ok"},
                            {"name": "kube", "status": "error", "detail": "no k3s"}],
            })),
        )
        .await;
        assert_eq!(beat.status, StatusCode::OK, "{}", beat.body);
        assert_eq!(beat.body["id"], id.as_str());

        // A registered host enrolls one more of its owner's, a node of its
        // cluster; a secret nobody has gets nothing.
        let more = call(
            app,
            "POST",
            "/hosts/enrollments",
            ("authorization", &bearer),
            None,
        )
        .await;
        assert_eq!(more.status, StatusCode::OK, "{}", more.body);
        let sibling = call(
            app,
            "POST",
            "/hosts/register",
            ("x-real-ip", "203.0.113.8"),
            Some(register_body(more.body["token"].as_str().unwrap(), "m2")),
        )
        .await;
        assert_eq!(sibling.status, StatusCode::OK, "{}", sibling.body);
        let sibling_id = sibling.body["id"].as_str().unwrap().to_string();
        let nobody = call(
            app,
            "POST",
            "/hosts/enrollments",
            ("authorization", "Bearer 0000.nobody"),
            None,
        )
        .await;
        assert_eq!(nobody.status, StatusCode::UNAUTHORIZED);
        let removed = call(
            app,
            "DELETE",
            &format!("/hosts/{sibling_id}"),
            as_user,
            None,
        )
        .await;
        assert_eq!(removed.status, StatusCode::NO_CONTENT);

        let listed = call(app, "GET", "/hosts", as_user, None).await;
        let hosts = listed.body["hosts"].as_array().unwrap();
        assert_eq!(hosts.len(), 1);
        let host = &hosts[0];
        assert_eq!(host["name"], "edge");
        assert_eq!(host["version"], "0.1.1");
        assert_eq!(host["uptime_seconds"], 42);
        assert_eq!(host["last_ip"], "203.0.113.7");
        assert_eq!(host["online"], true);
        assert_eq!(host["failing"], true);
        assert_eq!(host["modules"][1]["detail"], "no k3s");
        assert_eq!(listed.body["total"], 1);
        assert_eq!(
            listed.body["counts"],
            json!({"all": 1, "online": 1, "offline": 0, "failing": 1})
        );

        // The same machine registering again keeps its row and gets a new
        // secret; the old one stops working.
        let token = call(app, "POST", "/hosts/enrollments", as_user, None)
            .await
            .body["token"]
            .as_str()
            .unwrap()
            .to_string();
        let back = call(
            app,
            "POST",
            "/hosts/register",
            ("x-real-ip", "203.0.113.7"),
            Some(register_body(&token, "m1")),
        )
        .await;
        assert_eq!(back.body["id"], id.as_str());
        let old = call(
            app,
            "POST",
            "/hosts/heartbeat",
            ("authorization", &bearer),
            None,
        )
        .await;
        assert_eq!(old.status, StatusCode::UNAUTHORIZED);
        let bearer = format!("Bearer {}", back.body["secret"].as_str().unwrap());

        let deleted = call(app, "DELETE", &format!("/hosts/{id}"), as_user, None).await;
        assert_eq!(deleted.status, StatusCode::NO_CONTENT);
        let gone = call(
            app,
            "POST",
            "/hosts/heartbeat",
            ("authorization", &bearer),
            None,
        )
        .await;
        assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
        let listed = call(app, "GET", "/hosts", as_user, None).await;
        assert_eq!(listed.body["hosts"], json!([]));
    }

    #[tokio::test]
    async fn hundreds_of_hosts_come_a_page_at_a_time() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let user = testing::member(&app.store, "u14155552672@example.com").await;
        let key = testing::session(&app.store, &user).await;
        let as_user = ("x-api-key", key.as_str());

        for i in 0..120 {
            let token = app
                .store
                .issue_host_enrollment(&user, Utc::now() + ENROLLMENT_TTL, None)
                .await
                .unwrap();
            let name = format!("web-{i:03}");
            let host = NewHost {
                name: &name,
                machine_id: &name,
                version: "0.1.0",
                arch: "x86_64",
                os: if i % 2 == 0 { "Debian" } else { "Ubuntu" },
                ip: None,
            };
            let (_, secret) = app
                .store
                .register_host(&token, host)
                .await
                .unwrap()
                .unwrap();
            let modules = if i < 5 {
                json!([{"name": "mesh", "status": "error", "detail": "no key"}])
            } else {
                json!([{"name": "mesh", "status": "ok"}])
            };
            let beat = Heartbeat {
                version: "0.1.0",
                modules: &modules,
                uptime_seconds: Some(1),
                ip: None,
                workspaces: None,
            };
            app.store.host_heartbeat(&secret, beat).await.unwrap();
        }
        // Ten went quiet an hour ago.
        let pool = app.store.db().pool(&None).await.unwrap();
        sqlx::query(
            "UPDATE hosts SET last_seen_at = now() - interval '1 hour'
             WHERE name >= 'web-110'",
        )
        .execute(&pool)
        .await
        .unwrap();

        let page = call(app, "GET", "/hosts", as_user, None).await.body;
        assert_eq!(page["hosts"].as_array().unwrap().len(), PAGE as usize);
        assert_eq!(page["total"], 120);
        assert_eq!(page["hosts"][0]["name"], "web-000");
        assert_eq!(
            page["counts"],
            json!({"all": 120, "online": 110, "offline": 10, "failing": 5})
        );

        let last = call(app, "GET", "/hosts?offset=100&limit=50", as_user, None)
            .await
            .body;
        assert_eq!(last["hosts"].as_array().unwrap().len(), 20);
        assert_eq!(last["hosts"][0]["name"], "web-100");

        let quiet = call(app, "GET", "/hosts?state=offline", as_user, None)
            .await
            .body;
        assert_eq!(quiet["total"], 10);
        assert_eq!(quiet["hosts"][0]["online"], false);

        let failing = call(app, "GET", "/hosts?state=failing", as_user, None)
            .await
            .body;
        assert_eq!(failing["total"], 5);

        let found = call(app, "GET", "/hosts?q=WEB-01", as_user, None)
            .await
            .body;
        assert_eq!(found["total"], 10);
        assert_eq!(found["counts"]["all"], 10);
        let debian = call(app, "GET", "/hosts?q=debian&limit=1", as_user, None)
            .await
            .body;
        assert_eq!(debian["total"], 60);
        assert_eq!(debian["hosts"].as_array().unwrap().len(), 1);
        // LIKE's wildcards are only themselves.
        let none = call(app, "GET", "/hosts?q=%25", as_user, None).await.body;
        assert_eq!(none["total"], 0);

        let bad = call(app, "GET", "/hosts?state=sleepy", as_user, None).await;
        assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[test]
    fn the_install_script_calls_home_to_this_api() {
        let repo = Repo::parse("https://git.example.test/ada/uzcode").unwrap();
        let script =
            render_install_script("https://api.example.test", "https://example.test", &repo);
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(!script.contains('@'), "a placeholder is left: {script}");
        assert!(script.contains(r#"ENDPOINT="${UZ_UZCODE_API:-https://api.example.test}""#));
        assert!(script.contains(r#"CONSOLE="https://example.test""#));
        assert!(script.contains(r#"RELEASES="https://git.example.test/ada/uzcode/releases""#));
        assert!(script.contains(
            r#"LATEST="https://git.example.test/api/v1/repos/ada/uzcode/releases/latest""#
        ));
        assert!(script.contains("curl -fsSL https://api.example.test/hosts/install | sh -s TOKEN"));
    }

    #[tokio::test]
    async fn a_host_made_as_a_server_knows_it_and_goes_with_it() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let user = testing::member(&app.store, "u14155552673@example.com").await;
        let key = testing::session(&app.store, &user).await;
        let as_user = ("x-api-key", key.as_str());
        let partition = app.store.db().partition_for_user(&user).await.unwrap();

        // POST /servers with `host` makes the token; the create step binds
        // it to the server the provider made, confirming marks the server.
        let token = enroll(app, &user, None).await.unwrap();
        app.store
            .bind_host_enrollment(&user, &token, "hetzner", "4711")
            .await
            .unwrap();
        let server = NewServer {
            provider: "hetzner",
            provider_server_id: "4711",
            r#type: "x1-fsn",
            name: "box-1",
            status: "running",
            public_ip4: Some("198.51.100.9"),
            public_ip6: None,
        };
        let (row, _) = app
            .store
            .upsert_server_by_provider_id(&partition, &user, server)
            .await
            .unwrap();
        app.store
            .mark_server_made_as_host(&partition, &user, "hetzner", "4711")
            .await
            .unwrap();

        // Booting, it's coming.
        let listed = call(app, "GET", "/hosts", as_user, None).await.body;
        assert_eq!(listed["hosts"], json!([]));
        assert_eq!(listed["coming"][0]["name"], "box-1");
        assert_eq!(listed["coming"][0]["provider"], "hetzner");

        // Registered, it's a host that knows its server.
        let registered = call(
            app,
            "POST",
            "/hosts/register",
            ("x-real-ip", "198.51.100.9"),
            Some(json!({"token": token, "name": "box-1", "machine_id": "m-box"})),
        )
        .await;
        assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
        let listed = call(app, "GET", "/hosts", as_user, None).await.body;
        assert_eq!(listed["coming"], json!([]));
        assert_eq!(listed["hosts"][0]["server"]["id"], row.id.to_string());
        assert_eq!(listed["hosts"][0]["server"]["type"], "x1-fsn");

        // A host added by its command has none.
        let other = enroll(app, &user, None).await.unwrap();
        let mut body = register_body(&other, "m-own");
        body["name"] = json!("own");
        call(
            app,
            "POST",
            "/hosts/register",
            ("x-real-ip", "203.0.113.1"),
            Some(body),
        )
        .await;
        let listed = call(app, "GET", "/hosts", as_user, None).await.body;
        assert_eq!(listed["hosts"][1]["name"], "own");
        assert_eq!(listed["hosts"][1]["server"], Value::Null);

        // The server deleted, the host goes with it.
        let gone = app
            .store
            .delete_hosts_on_server(&partition, &user, "hetzner", "4711")
            .await
            .unwrap();
        assert_eq!(gone, 1);
        let listed = call(app, "GET", "/hosts", as_user, None).await.body;
        assert_eq!(listed["total"], 1);
    }

    #[tokio::test]
    async fn a_host_enrolled_for_a_single_node_cluster_gets_its_kube_settings() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let user = testing::member(&app.store, "u14155552674@example.com").await;
        let key = testing::session(&app.store, &user).await;
        let as_user = ("x-api-key", key.as_str());

        let bad = call(
            app,
            "POST",
            "/hosts/enrollments",
            as_user,
            Some(json!({"cluster": "huge"})),
        )
        .await;
        assert_eq!(bad.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", bad.body);

        let enrolled = call(
            app,
            "POST",
            "/hosts/enrollments",
            as_user,
            Some(json!({"cluster": "single"})),
        )
        .await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
        let token = enrolled.body["token"].as_str().unwrap();
        let registered = call(
            app,
            "POST",
            "/hosts/register",
            ("x-real-ip", "203.0.113.9"),
            Some(register_body(token, "m-single")),
        )
        .await;
        assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);
        let kube = json!({"enabled": true, "no_traefik": true, "api_from": []});
        assert_eq!(registered.body["kube"], kube);

        // Every heartbeat says it again, so a host that lost it gets it back.
        let bearer = format!("Bearer {}", registered.body["secret"].as_str().unwrap());
        let beat = call(
            app,
            "POST",
            "/hosts/heartbeat",
            ("authorization", &bearer),
            None,
        )
        .await;
        assert_eq!(beat.body["kube"], kube);
        let listed = call(app, "GET", "/hosts", as_user, None).await.body;
        assert_eq!(listed["hosts"][0]["cluster"], "single");

        // Registering again with a plain token keeps what it runs.
        let plain = call(app, "POST", "/hosts/enrollments", as_user, None).await;
        let again = call(
            app,
            "POST",
            "/hosts/register",
            ("x-real-ip", "203.0.113.9"),
            Some(register_body(
                plain.body["token"].as_str().unwrap(),
                "m-single",
            )),
        )
        .await;
        assert_eq!(again.body["kube"], kube);

        // A host enrolled for nothing hears nothing of Kubernetes.
        let plain = call(app, "POST", "/hosts/enrollments", as_user, None).await;
        let other = call(
            app,
            "POST",
            "/hosts/register",
            ("x-real-ip", "203.0.113.10"),
            Some(register_body(
                plain.body["token"].as_str().unwrap(),
                "m-plain",
            )),
        )
        .await;
        assert_eq!(other.status, StatusCode::OK, "{}", other.body);
        assert_eq!(other.body.get("kube"), None);
    }

    #[test]
    fn single_is_the_cluster_a_host_runs_or_none() {
        assert_eq!(cluster_asked(None).unwrap(), None);
        assert_eq!(cluster_asked(Some("none")).unwrap(), None);
        assert_eq!(cluster_asked(Some(" single ")).unwrap(), Some(SINGLE));
        assert!(cluster_asked(Some("ha")).is_err());
        assert_eq!(kube_settings(None), None);
        assert_eq!(kube_settings(Some(SINGLE)).unwrap()["enabled"], true);
    }

    #[test]
    fn a_server_made_as_a_host_installs_uzcoded_on_first_boot() {
        let data = host_user_data("https://api.example.test/", "0001.tok-en", "box-1");
        assert!(data.starts_with("#!/bin/sh\n"));
        assert!(data.contains(
            "curl -fsSL -o /run/uzcode-install.sh https://api.example.test/hosts/install"
        ));
        assert!(data.contains("UZ_HOST_NAME=box-1 exec sh /run/uzcode-install.sh 0001.tok-en\n"));
    }

    #[test]
    fn a_host_name_is_a_dns_label() {
        for good in ["a", "box-1", "web01", &"x".repeat(63)] {
            assert!(is_host_name(good), "{good}");
        }
        for bad in ["", "-a", "a-", "Box", "a_b", "a.b", "a b", &"x".repeat(64)] {
            assert!(!is_host_name(bad), "{bad}");
        }
    }

    #[test]
    fn the_client_ip_comes_from_the_ingress() {
        let mut headers = HeaderMap::new();
        assert_eq!(client_ip(&headers), None);
        headers.insert("x-real-ip", "198.51.100.2".parse().unwrap());
        assert_eq!(client_ip(&headers).as_deref(), Some("198.51.100.2"));
        headers.insert("x-forwarded-for", "2001:db8::1, 10.0.0.1".parse().unwrap());
        assert_eq!(client_ip(&headers).as_deref(), Some("2001:db8::1"));
        headers.insert("x-forwarded-for", "not an ip".parse().unwrap());
        assert_eq!(client_ip(&headers), None);
    }
}
