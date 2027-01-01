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
//! `uz kube login`, on an admin's own machine (#153), asks through
//! [`login`]: `nonce` for a challenge, then `login` with the machine's
//! signature on it and the IAM token it came with, for a token. The signer
//! checks both itself; the API just needs to know whose cluster it is.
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
use serde_json::{Value, json};
use uuid::Uuid;

use crate::App;
use crate::environment::EnvironmentId;
use crate::error::{AppError, AppResult};
use crate::extract::{Client, JsonBody};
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
    pick_of(controllers, clusters, || {
        format!("Can't tell which of your clusters {bastion} is the bastion of.")
    })
}

/// The controller that signs for the cluster `cluster` (its id), or the
/// user's only one when it's empty.
fn pick_cluster<'a>(controllers: &'a [GroupsRow], cluster: &str) -> AppResult<&'a GroupsRow> {
    let clusters = controllers
        .iter()
        .map(|c| c.cluster_id.as_str())
        .filter(|id| cluster.is_empty() || *id == cluster)
        .collect();
    pick_of(controllers, clusters, || {
        "You have more than one cluster: name the one to log in to.".into()
    })
}

/// The first connected controller of the one cluster in `clusters`; with
/// more than one, `which` says what can't be told.
fn pick_of<'a>(
    controllers: &'a [GroupsRow],
    mut clusters: Vec<&str>,
    which: impl Fn() -> String,
) -> AppResult<&'a GroupsRow> {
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
            return Err(AppError::new(StatusCode::CONFLICT, which()));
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
    let environment = bastion.environment_id;
    let controllers = app.store.signers_of(&environment).await?;
    let signer = pick(&controllers, &bastion.name)?;
    ask_signer(app, user_id, environment, signer, message).await
}

/// Ask the signer on `environment`'s controller `signer`, for `user_id`.
async fn ask_signer(
    app: &App,
    user_id: Uuid,
    environment: EnvironmentId,
    signer: &GroupsRow,
    message: Value,
) -> AppResult<Value> {
    if let Some(link) = app.relay.link(&signer.id) {
        return ask_here(app, &link, environment, message).await;
    }
    let Some(url) = signer
        .relay_url
        .as_ref()
        .filter(|url| **url != app.relay.internal_url)
    else {
        return Err(gone());
    };
    let ticket = Ticket::new(user_id, environment, signer.id, "")
        .encode_for(PURPOSE, &app.settings.secret_key);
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

#[derive(Deserialize)]
pub struct LoginIn {
    /// The cluster's id; the user's only one when left out.
    #[serde(default)]
    cluster: String,
    /// What proves the login; without it, the answer is a challenge.
    login: Option<Proof>,
}

/// What the signer checks for a machine's login.
#[derive(Deserialize)]
pub struct Proof {
    /// The signer's challenge.
    challenge: String,
    /// What the machine is called.
    machine: String,
    /// Its key's signature on the challenge, `seal_to` and the token.
    signature: String,
    /// The key the signer seals the kubectl token to: the machine's alone,
    /// so the API can't read what it carries.
    seal_to: String,
    /// The access token of the login at IAM.
    access_token: String,
}

/// `uz kube login` (#153): a challenge of the caller's cluster's signer, or
/// with a [`Proof`] on one, a kubectl token sealed to the machine.
pub async fn login(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    JsonBody(given): JsonBody<LoginIn>,
) -> AppResult<Json<Value>> {
    let message = match given.login {
        None => json!({"do": "nonce"}),
        Some(proof) => json!({
            "do": "login",
            "challenge": proof.challenge,
            "machine": proof.machine,
            "signature": proof.signature,
            "seal_to": proof.seal_to,
            "access_token": proof.access_token,
        }),
    };
    let controllers = app.store.signers_of(&client.environment).await?;
    let signer = pick_cluster(&controllers, &given.cluster)?;
    let answer = ask_signer(&app, client.user_id, client.environment, signer, message).await?;
    Ok(Json(answer))
}

fn gone() -> AppError {
    AppError::new(
        StatusCode::CONFLICT,
        "The cluster's controller isn't connected just now; it connects again by itself within \
         a minute while its uzcode daemon runs.",
    )
}

/// Ask the signer on `link`, here.
async fn ask_here(
    app: &App,
    link: &HostLink,
    environment: EnvironmentId,
    message: Value,
) -> AppResult<Value> {
    if link.environment != environment {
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
    Ok(Json(
        ask_here(&app, &link, ticket.environment, message).await?,
    ))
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
        // `uz kube login` names the cluster, or has only one.
        assert_eq!(pick_cluster(&rows, "k1").unwrap().id, Uuid::from_u128(2));
        assert_eq!(pick_cluster(&rows[..3], "").unwrap().id, Uuid::from_u128(2));
        assert!(pick_cluster(&rows, "").is_err());
        assert!(pick_cluster(&rows, "k3").is_err());
    }
}
