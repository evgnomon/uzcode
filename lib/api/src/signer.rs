// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The admins' token signer, on a cluster's controllers (#152), as the API
//! reaches it.
//!
//! An admin shell's kubectl logs in to its cluster with an ID token. The
//! API doesn't make it: the uzcode daemon on the cluster's controllers
//! does (lib/daemon's `signer`), with a key that never leaves them, and
//! only for a fresh passkey assertion on a challenge it issued. The API
//! only carries the challenge to the console, the assertion back, and the
//! tokens to the bastion, over the controllers' relay sockets:
//!
//! - `challenge`: the signer's challenge, the site (`rp_id`) and the
//!   passkeys (`allow`) that may sign it;
//! - `sign` with the `assertion`: a token (`token`, 15 minutes) and a
//!   session (`session`, 12 hours from the touch);
//! - `refresh` with the `session`: a fresh token, no new touch.
//!
//! The signer is the first connected controller of the bastion's cluster
//! whose `signer` module is on, by host id, so a challenge and its
//! assertion reach the same one. A cluster with none (a console-made one,
//! with no `oidc`) gives its admin shells no kubectl token. Its
//! socket may be on another instance: the ask is handed on there
//! (`POST /hosts/signer`, with a ticket signed for it).

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use crate::App;
use crate::error::{AppError, AppResult};
use crate::relay::{HostLink, Ticket};
use crate::store::{GroupsRow, HostRow};

/// What a ticket handing an ask on is signed for.
const PURPOSE: &str = "signer";
/// How long the signer has to answer.
const ASK_SECONDS: u64 = 20;
/// How often an admin shell's token is refreshed: well inside the
/// signer's 15 minutes, so it never runs out while the shell is open.
pub const REFRESH_SECONDS: u64 = 300;

/// The controller that signs for `bastion`'s cluster: the first connected
/// one, by id. The cluster is the one whose node groups name the bastion,
/// else the user's only one.
fn pick<'a>(controllers: &'a [GroupsRow], bastion: &str) -> AppResult<&'a GroupsRow> {
    let named = format!("\"{bastion}\"");
    let mut clusters: Vec<&str> = controllers
        .iter()
        .filter(|c| c.groups.0.to_string().contains(&named))
        .map(|c| c.cluster_id.as_str())
        .collect();
    if clusters.is_empty() {
        clusters = controllers.iter().map(|c| c.cluster_id.as_str()).collect();
    }
    clusters.sort_unstable();
    clusters.dedup();
    let cluster = match clusters.as_slice() {
        [one] => *one,
        [] => {
            return Err(AppError::new(
                StatusCode::CONFLICT,
                "No controller of your cluster signs admin tokens: its uzcode daemon is older \
                 than that, or the controllers group has no oidc.",
            ));
        }
        _ => {
            return Err(AppError::new(
                StatusCode::CONFLICT,
                format!("Can't tell which of your clusters {bastion} is the bastion of."),
            ));
        }
    };
    controllers
        .iter()
        .filter(|c| c.cluster_id == cluster && c.relay_url.is_some())
        .min_by_key(|c| c.id)
        .ok_or_else(|| {
            AppError::new(
                StatusCode::CONFLICT,
                "No controller of the cluster is connected just now; they connect again by \
                 themselves within a minute while their uzcode daemon runs.",
            )
        })
}

/// Ask the signer of `bastion`'s cluster for `message` (its `"do"` and
/// what that takes), for `user_id`; what it answered.
pub async fn ask(app: &App, user_id: Uuid, bastion: &HostRow, message: Value) -> AppResult<Value> {
    let controllers = app.store.signers_of(&user_id).await?;
    let signer = pick(&controllers, &bastion.name)?;
    if let Some(link) = app.relay.link(&signer.id) {
        return ask_here(app, &link, user_id, message).await;
    }
    let Some(url) = signer
        .relay_url
        .as_ref()
        .filter(|url| **url != app.relay.internal_url)
    else {
        return Err(gone());
    };
    let ticket = Ticket::new(user_id, signer.id, "").encode_for(PURPOSE, &app.settings.secret_key);
    let answer = app
        .http
        .post(format!("{url}/hosts/signer"))
        .query(&[("ticket", ticket.as_str())])
        .json(&message)
        .timeout(Duration::from_secs(ASK_SECONDS + 5))
        .send()
        .await
        .map_err(|err| {
            tracing::warn!(%url, "handing an ask of the signer on: {err}");
            gone()
        })?;
    let status = answer.status().as_u16();
    let body: Value = answer.json().await.unwrap_or_default();
    if (200..300).contains(&status) {
        return Ok(body);
    }
    Err(AppError {
        status: StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
        detail: match &body["detail"] {
            Value::Null => Value::String("The cluster's token signer didn't answer.".into()),
            detail => detail.clone(),
        },
        missing: None,
        touch: false,
    })
}

fn gone() -> AppError {
    AppError::new(
        StatusCode::CONFLICT,
        "The cluster's controller isn't connected just now; it connects again by itself within \
         a minute while its uzcode daemon runs.",
    )
}

/// Ask the signer on `link`, here.
async fn ask_here(app: &App, link: &HostLink, user_id: Uuid, message: Value) -> AppResult<Value> {
    if link.user_id != user_id {
        return Err(AppError::not_found("No such host."));
    }
    let request = app.relay.next_session();
    let asked = link.ask_signer(request, message);
    match tokio::time::timeout(Duration::from_secs(ASK_SECONDS), asked).await {
        Ok(Ok(Ok(result))) => Ok(result),
        Ok(Ok(Err(why))) => Err(AppError::new(StatusCode::FORBIDDEN, why)),
        Ok(Err(_)) => Err(gone()),
        Err(_) => {
            link.forget(request);
            Err(AppError::new(
                StatusCode::GATEWAY_TIMEOUT,
                format!(
                    "The cluster's token signer didn't answer within {ASK_SECONDS} seconds; its \
                     uzcode daemon may be older than signing admin tokens."
                ),
            ))
        }
    }
}

#[derive(Deserialize)]
pub struct RelayedQuery {
    #[serde(default)]
    ticket: String,
}

/// An ask of the signer another instance hands on, here where the
/// controller's relay socket is.
pub async fn relayed(
    State(app): State<Arc<App>>,
    Query(query): Query<RelayedQuery>,
    Json(message): Json<Value>,
) -> AppResult<Json<Value>> {
    let ticket = Ticket::decode_for(&query.ticket, PURPOSE, &app.settings.secret_key)
        .ok_or_else(|| AppError::unauthorized("That ticket is unknown or ran out; try again."))?;
    if !app.relay.use_ticket(&ticket) {
        return Err(AppError::unauthorized("That ticket was used; try again."));
    }
    let link = app.relay.link(&ticket.host_id).ok_or_else(gone)?;
    Ok(Json(ask_here(&app, &link, ticket.user_id, message).await?))
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use sqlx::types::Json as SqlJson;

    use super::*;

    fn controller(id: u128, cluster: &str, connected: bool, groups: Value) -> GroupsRow {
        GroupsRow {
            id: Uuid::from_u128(id),
            name: format!("cp-{id}"),
            cluster_id: cluster.into(),
            last_seen_at: Utc::now(),
            relay_url: connected.then(|| "http://a".to_string()),
            groups: SqlJson(groups),
        }
    }

    #[test]
    fn the_signer_is_the_first_connected_controller_of_the_bastions_cluster() {
        let bastion_of = |name: &str| serde_json::json!({"groups": [{"nodes": [{"name": name}]}]});
        let rows = vec![
            controller(1, "k1", false, bastion_of("b1")),
            controller(3, "k1", true, bastion_of("b1")),
            controller(2, "k1", true, bastion_of("b1")),
            controller(4, "k2", true, bastion_of("b2")),
        ];
        let bastion = |name: &str| name.to_string();
        assert_eq!(pick(&rows, &bastion("b1")).unwrap().id, Uuid::from_u128(2));
        assert_eq!(pick(&rows, &bastion("b2")).unwrap().id, Uuid::from_u128(4));
        // Named by neither: one cluster is enough, two are a question.
        assert!(pick(&rows, &bastion("b3")).is_err());
        assert_eq!(
            pick(&rows[..3], &bastion("b3")).unwrap().id,
            Uuid::from_u128(2)
        );
        assert!(pick(&[], &bastion("b1")).is_err());
        assert!(pick(&rows[..1], &bastion("b1")).is_err());
    }
}
