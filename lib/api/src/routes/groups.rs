// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! /groups: the node groups of your clusters (ADR-0002), as their
//! autoscaler says they're doing (#97).
//!
//! A controller's uzcoded hands on its cluster's autoscaler status on its
//! relay socket (`{"type": "groups", ...}`, see [`crate::relay`]): each
//! group's size or `min`/`max`, its nodes with their state, provider,
//! location, server type, age and whether they're up to date, what it
//! costs per hour now and has cost this month, and the autoscaler's recent
//! decisions. It's kept on the host as it came, and only shape-checked
//! ([`reported`]).
//!
//! - `GET /groups`: each cluster once, from its best placed controller
//!   (connected, then online, then the freshest status).
//! - `POST /groups/{host}/{group}/rotate` with `{"node": "ci-x"}` (or no
//!   node for all of the group's): mark them out of date, as `uz kube
//!   group rotate` does; the autoscaler replaces them one at a time, new
//!   before old.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::App;
use crate::error::{AppError, AppResult};
use crate::extract::{Client, Path};
use crate::relay::{Act, Ticket};
use crate::routes::access::Api;
use crate::routes::hosts::online_window;
use crate::routes::workspaces::{act_on, connected};
use crate::store::{GroupsRow, ts};

/// The most a host's status may weigh, as JSON.
const MAX_STATUS: usize = 512 * 1024;

pub fn routes(api: Api) -> Api {
    api.get("/groups", "groups.list", list).post(
        "/groups/{host_id}/{group}/rotate",
        "groups.rotate",
        rotate,
    )
}

/// What a host reported, as it's kept: an object with a `groups` list,
/// not too big; `None` for anything else.
pub fn reported(status: &Value) -> Option<Value> {
    if !status["groups"].is_array() {
        return None;
    }
    let size = serde_json::to_string(status).map(|s| s.len()).unwrap_or(0);
    (size <= MAX_STATUS).then(|| status.clone())
}

#[derive(Serialize)]
pub struct GroupClusterOut {
    pub cluster_id: String,
    /// The controller it came from, which rotates nodes.
    pub host_id: String,
    pub host_name: String,
    pub online: bool,
    /// Its relay socket is open: a rotation can be asked for.
    pub connected: bool,
    pub last_seen_at: f64,
    /// What the autoscaler said, as it said it.
    pub status: Value,
}

#[derive(Serialize)]
pub struct GroupListOut {
    pub clusters: Vec<GroupClusterOut>,
}

/// Each cluster once, from its best placed controller.
fn clusters(rows: Vec<GroupsRow>, now: chrono::DateTime<Utc>) -> Vec<GroupClusterOut> {
    let mut best: BTreeMap<String, GroupClusterOut> = BTreeMap::new();
    for row in rows {
        let online = now - row.last_seen_at < online_window();
        let out = GroupClusterOut {
            cluster_id: row.cluster_id.clone(),
            host_id: row.id.to_string(),
            host_name: row.name,
            online,
            connected: online && row.relay_url.is_some(),
            last_seen_at: ts(row.last_seen_at),
            status: row.groups.0,
        };
        let rank = |c: &GroupClusterOut| (c.connected, c.online, c.status["at"].as_i64());
        if best
            .get(&row.cluster_id)
            .is_none_or(|have| rank(&out) > rank(have))
        {
            best.insert(row.cluster_id, out);
        }
    }
    let mut all: Vec<GroupClusterOut> = best.into_values().collect();
    all.sort_by(|a, b| a.host_name.cmp(&b.host_name));
    all
}

async fn list(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
) -> AppResult<Json<GroupListOut>> {
    let rows = app.store.hosts_with_groups(&client.environment).await?;
    Ok(Json(GroupListOut {
        clusters: clusters(rows, Utc::now()),
    }))
}

#[derive(Deserialize, Default)]
struct RotateIn {
    /// Only this node of the group; all of them when left out.
    #[serde(default)]
    node: Option<String>,
}

/// Why `group` (or `node` of it) can't be rotated, as the cluster last
/// said: there's no such group or node, or it's the bastion.
fn refuse(status: &Value, group: &str, node: Option<&str>) -> Option<String> {
    let groups = status["groups"].as_array()?;
    let Some(g) = groups.iter().find(|g| g["name"] == group) else {
        return Some(format!("The cluster has no group {group}."));
    };
    if g["role"] == "bastion" {
        return Some("The bastion is replaced on its own, without the cluster.".into());
    }
    if let Some(node) = node {
        let nodes = g["nodes"].as_array().into_iter().flatten();
        let known = nodes
            .filter(|n| n["state"] != "creating")
            .any(|n| n["name"] == node);
        if !known {
            return Some(format!("{node} is no node of {group}."));
        }
    }
    None
}

/// Rotate `group` on controller `host_id`'s cluster, or one node of it:
/// it answers once the nodes are marked; the autoscaler does the rest, and
/// `GET /groups` follows it.
async fn rotate(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path((host_id, group)): Path<(String, String)>,
    body: Bytes,
) -> AppResult<StatusCode> {
    let body: RotateIn = if body.iter().all(u8::is_ascii_whitespace) {
        RotateIn::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| AppError::bad_request("Send {\"node\": \"...\"}, or nothing for all."))?
    };
    let node = body.node.filter(|n| !n.is_empty());
    let not_found = || AppError::not_found("No such host.");
    let host_id = Uuid::parse_str(&host_id).map_err(|_| not_found())?;
    let host = app
        .store
        .get_host(&client.environment, &host_id)
        .await?
        .ok_or_else(not_found)?;
    let status = app
        .store
        .host_groups(&client.environment, &host_id)
        .await?
        .ok_or_else(|| {
            AppError::new(
                StatusCode::CONFLICT,
                format!(
                    "{} hasn't said what node groups its cluster has: it isn't a controller \
                     of a cluster with an autoscaler, or its uzcode daemon is older than that.",
                    host.name
                ),
            )
        })?;
    if let Some(why) = refuse(&status, &group, node.as_deref()) {
        return Err(AppError::new(StatusCode::CONFLICT, why));
    }
    connected(&host)?;
    let act = Act::Rotate {
        node: node.clone().unwrap_or_default(),
    };
    act_on(
        &app,
        &host,
        Ticket::new(client.user_id, client.environment, host.id, &group),
        &act,
    )
    .await?;
    tracing::info!(host = %host.id, %group, node = node.as_deref().unwrap_or(""), "rotate");
    Ok(StatusCode::ACCEPTED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sqlx::types::Json as SqlJson;

    fn status() -> Value {
        json!({"at": 10, "groups": [
            {"name": "ci", "role": "worker", "nodes": [
                {"name": "ci-a", "state": "ready"}, {"name": "ci-b", "state": "creating"}]},
            {"name": "bastion", "role": "bastion", "nodes": []},
        ]})
    }

    #[test]
    fn only_a_status_with_groups_is_kept() {
        assert!(reported(&status()).is_some());
        assert!(reported(&Value::Null).is_none());
        assert!(reported(&json!({"groups": "x"})).is_none());
        let big = json!({"groups": [], "pad": "x".repeat(MAX_STATUS)});
        assert!(reported(&big).is_none());
    }

    #[test]
    fn a_rotation_needs_a_group_and_a_node_of_it() {
        let s = status();
        assert_eq!(refuse(&s, "ci", None), None);
        assert_eq!(refuse(&s, "ci", Some("ci-a")), None);
        assert!(refuse(&s, "ci", Some("ci-b")).unwrap().contains("no node"));
        assert!(refuse(&s, "workers", None).unwrap().contains("no group"));
        assert!(refuse(&s, "bastion", None).unwrap().contains("bastion"));
    }

    #[test]
    fn a_cluster_shows_once_from_its_best_controller() {
        let now = Utc::now();
        let row = |name: &str, relay: bool, at: i64| GroupsRow {
            id: Uuid::new_v4(),
            name: name.into(),
            cluster_id: "k1".into(),
            last_seen_at: now,
            relay_url: relay.then(|| "http://10.0.0.1:8000".into()),
            groups: SqlJson(json!({"at": at, "groups": []})),
        };
        let listed = clusters(
            vec![
                row("ctl-1", false, 30),
                row("ctl-2", true, 10),
                row("ctl-3", true, 20),
            ],
            now,
        );
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].host_name, "ctl-3");
        assert!(listed[0].connected);
    }

    /// The daemon says the groups, the page lists them and rotates a node
    /// through another instance, which hands it to the daemon's.
    #[tokio::test]
    async fn groups_are_listed_and_rotated_through_the_relay() {
        use axum::http::{Request, header};
        use futures::{SinkExt, StreamExt};
        use std::time::Duration;
        use tokio_tungstenite::connect_async;
        use tokio_tungstenite::tungstenite::Message as W;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        use crate::environment::EnvironmentId;
        use crate::store::NewHost;
        use crate::testing::{self, Answer};

        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let listen = || tokio::net::TcpListener::bind("127.0.0.1:0");
        let (la, lb) = (listen().await.unwrap(), listen().await.unwrap());
        let a_addr = la.local_addr().unwrap();
        let a = t.sibling(&format!("http://{a_addr}"));
        let b = t.sibling(&format!("http://{}", lb.local_addr().unwrap()));
        for (listener, app) in [(la, a.clone()), (lb, b.clone())] {
            let service = crate::routes::router(app);
            tokio::spawn(async move { axum::serve(listener, service).await });
        }
        let user = testing::member(&b.store, "u14155552674@example.com").await;
        let key = testing::session(&b.store, &user).await;
        let token = b
            .store
            .issue_host_enrollment(
                &EnvironmentId::first_of(&user),
                Utc::now() + chrono::Duration::hours(1),
                None,
            )
            .await
            .unwrap();
        let new = NewHost {
            name: "ctl-1",
            machine_id: "m-groups",
            version: "0.1.0",
            arch: "x86_64",
            os: "Debian",
            ip: None,
        };
        let (host, secret) = b.store.register_host(&token, new).await.unwrap().unwrap();
        let call = |method: &str, path: String, body: Option<Value>| {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header("x-api-key", &key);
            if body.is_some() {
                request = request.header(header::CONTENT_TYPE, "application/json");
            }
            let request = request
                .body(match body {
                    Some(b) => axum::body::Body::from(b.to_string()),
                    None => axum::body::Body::empty(),
                })
                .unwrap();
            let b = b.clone();
            async move { testing::request_app(&b, request).await }
        };

        let empty: Answer = call("GET", "/groups".into(), None).await;
        assert_eq!(empty.body["clusters"], json!([]));

        let mut request = format!("ws://{a_addr}/hosts/connect")
            .into_client_request()
            .unwrap();
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {secret}").parse().unwrap(),
        );
        let (mut daemon, _) = connect_async(request).await.unwrap();
        let said = json!({"type": "groups", "cluster_id": "k1", "status": status()});
        daemon.send(W::Text(said.to_string().into())).await.unwrap();
        let mut listed = empty;
        for _ in 0..100 {
            listed = call("GET", "/groups".into(), None).await;
            if listed.body["clusters"][0]["connected"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(listed.body["clusters"][0]["host_name"], "ctl-1");
        assert_eq!(
            listed.body["clusters"][0]["status"]["groups"][0]["name"],
            "ci"
        );

        let path = format!("/groups/{}/ci/rotate", host.id);
        let wrong: Answer = call("POST", path.clone(), Some(json!({"node": "w-a"}))).await;
        assert_eq!(wrong.status, StatusCode::CONFLICT, "{}", wrong.body);

        let rotating = tokio::spawn(call("POST", path, Some(json!({"node": "ci-a"}))));
        let ask: Value = match daemon.next().await {
            Some(Ok(W::Text(text))) => serde_json::from_str(text.as_str()).unwrap(),
            other => panic!("wanted the ask, got {other:?}"),
        };
        assert_eq!(
            (&ask["type"], &ask["group"], &ask["node"], &ask["do"]),
            (
                &json!("group"),
                &json!("ci"),
                &json!("ci-a"),
                &json!("rotate")
            )
        );
        let done = json!({"type": "done", "request": ask["request"]});
        daemon.send(W::Text(done.to_string().into())).await.unwrap();
        let answer = rotating.await.unwrap();
        assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    }
}
