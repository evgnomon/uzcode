// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The passkeys an owner registers on uzcode.ai for their clusters' admin
//! tokens (#152).
//!
//! The console makes one (WebAuthn, on the console's own site, so the
//! admin shell's page can ask it for an assertion) and keeps its public
//! half here. That alone trusts it nowhere: the owner's `uz kube group
//! passkeys pull` takes it from `GET /admin-passkeys` into the user
//! config, and `uz kube group apply` delivers it to the controllers, whose
//! token signer only signs for the passkeys it got that way.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use p256::pkcs8::DecodePublicKey;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::App;
use crate::config::Settings;
use crate::error::{AppError, AppResult};
use crate::extract::Client;
use crate::oidc::KUBE_PERMISSION;
use crate::routes::access::{Api, Need};
use crate::store::AdminPasskey;

/// The most passkeys an account keeps for its clusters.
const MAX_PASSKEYS: usize = 10;

pub fn routes(api: Api) -> Api {
    api.get("/account/admin-passkeys", KUBE_PERMISSION, list)
        .post("/account/admin-passkeys", KUBE_PERMISSION, add)
        .delete("/account/admin-passkeys/{id}", KUBE_PERMISSION, remove)
        .get("/admin-passkeys", Need::Public, public)
}

/// The site the passkeys are made on and asked on: the console's host.
pub fn rp_id(settings: &Settings) -> String {
    host_of(&settings.console_url)
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    host.rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(host, |(host, _)| host)
        .to_string()
}

fn origin(settings: &Settings) -> String {
    origin_of(&settings.console_url)
}

fn origin_of(url: &str) -> String {
    let url = url.trim_end_matches('/');
    match url.split_once("://") {
        Some((scheme, rest)) => {
            format!("{scheme}://{}", rest.split('/').next().unwrap_or_default())
        }
        None => url.to_string(),
    }
}

/// Your passkeys for your clusters.
async fn list(State(app): State<Arc<App>>, Client(client, _): Client) -> AppResult<Json<Value>> {
    let passkeys = app.store.admin_passkeys(&client.user_id).await?;
    let listed: Vec<Value> = passkeys
        .iter()
        .map(|p| json!({"id": p.id, "name": p.name, "created_at": p.created_at.timestamp()}))
        .collect();
    Ok(Json(json!({
        "rp_id": rp_id(&app.settings),
        "admin": client.user_id,
        "passkeys": listed,
    })))
}

#[derive(Deserialize)]
struct NewPasskey {
    /// The credential's id, base64url.
    id: String,
    /// `getPublicKey()`: SubjectPublicKeyInfo DER, base64url.
    public_key: String,
    #[serde(default)]
    name: String,
    /// The registration's clientDataJSON, base64url: made on the console,
    /// for a passkey.
    client_data_json: String,
}

fn b64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// Keep a passkey you just made on the console.
async fn add(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Json(body): Json<NewPasskey>,
) -> AppResult<(StatusCode, Json<Value>)> {
    let id = b64(&body.id).filter(|id| (16..=1023).contains(&id.len()));
    if id.is_none() {
        return Err(AppError::bad_request("That passkey's id isn't one."));
    }
    let key = b64(&body.public_key).and_then(|der| p256::PublicKey::from_public_key_der(&der).ok());
    if key.is_none() {
        return Err(AppError::bad_request(
            "That passkey's key isn't a P-256 one (ES256); make it again.",
        ));
    }
    let said: Value = b64(&body.client_data_json)
        .and_then(|j| serde_json::from_slice(&j).ok())
        .unwrap_or_default();
    if said["type"] != "webauthn.create" || said["origin"] != origin(&app.settings).as_str() {
        return Err(AppError::bad_request(
            "That passkey wasn't made on the console's own site.",
        ));
    }
    if app.store.admin_passkeys(&client.user_id).await?.len() >= MAX_PASSKEYS {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            format!(
                "You keep {MAX_PASSKEYS} passkeys for your clusters already; remove one first."
            ),
        ));
    }
    let name: String = body.name.trim().chars().take(64).collect();
    let passkey = AdminPasskey {
        id: body.id.trim_end_matches('=').to_string(),
        user_id: client.user_id,
        public_key: body.public_key.trim_end_matches('=').to_string(),
        name,
        created_at: Utc::now(),
    };
    if !app.store.add_admin_passkey(&passkey).await? {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            "That passkey is kept already.",
        ));
    }
    tracing::info!(user = %client.user_id, passkey = %passkey.id, "an admin passkey registered");
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"id": passkey.id, "name": passkey.name, "created_at": passkey.created_at.timestamp()}),
        ),
    ))
}

/// Forget one of your passkeys. The clusters forget it once the user
/// config does.
async fn remove(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    if app.store.remove_admin_passkey(&client.user_id, &id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::not_found("No such passkey."))
    }
}

#[derive(Deserialize)]
struct PublicQuery {
    #[serde(default)]
    admin: String,
}

/// The passkeys `admin` (an account's id) keeps for their clusters, as
/// `uz kube group passkeys` takes them into the user config: public
/// keys, nothing that logs anyone in.
async fn public(
    State(app): State<Arc<App>>,
    Query(query): Query<PublicQuery>,
) -> AppResult<Json<Value>> {
    let admin = Uuid::parse_str(&query.admin)
        .map_err(|_| AppError::bad_request("Say whose: ?admin=<account id>."))?;
    let passkeys = app.store.admin_passkeys(&admin).await?;
    let listed: Vec<Value> = passkeys
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "public_key": p.public_key,
                "admin": admin,
                "name": p.name,
                "created_at": p.created_at.timestamp(),
            })
        })
        .collect();
    Ok(Json(
        json!({"rp_id": rp_id(&app.settings), "passkeys": listed}),
    ))
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::EncodePublicKey;

    use axum::http::Request;

    use super::*;
    use crate::testing::{self, Browser};

    #[test]
    fn the_site_is_the_consoles_host() {
        assert_eq!(host_of("https://uzcode.ai"), "uzcode.ai");
        assert_eq!(origin_of("https://uzcode.ai"), "https://uzcode.ai");
        assert_eq!(host_of("http://localhost:5173/"), "localhost");
        assert_eq!(origin_of("http://localhost:5173/"), "http://localhost:5173");
    }

    /// Made on the console, kept, listed for `uz` with its key, and
    /// forgotten.
    #[tokio::test]
    async fn a_passkey_for_the_clusters_is_kept_and_listed() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let user = testing::bare_user(&t.app.store).await;
        testing::grant(&t.app.store, &user, "member").await;
        let key = testing::session(&t.app.store, &user).await;
        let call = |method: &str, path: String, body: Option<Value>| {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header("x-api-key", &key);
            let body = match body {
                Some(json) => {
                    request = request.header("content-type", "application/json");
                    axum::body::Body::from(json.to_string())
                }
                None => axum::body::Body::empty(),
            };
            let request = request.body(body).unwrap();
            let app = t.app.clone();
            async move { testing::request_app(&app, request).await }
        };
        let spki = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng)
            .verifying_key()
            .to_public_key_der()
            .unwrap();
        let made = |origin: &str| {
            URL_SAFE_NO_PAD.encode(
                json!({"type": "webauthn.create", "challenge": "x", "origin": origin}).to_string(),
            )
        };
        let id = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let body = |origin: &str| {
            json!({
                "id": id,
                "public_key": URL_SAFE_NO_PAD.encode(spki.as_bytes()),
                "name": "laptop",
                "client_data_json": made(origin),
            })
        };
        let path = || "/account/admin-passkeys".to_string();
        let elsewhere = call("POST", path(), Some(body("https://evil.example"))).await;
        assert_eq!(
            elsewhere.status,
            StatusCode::BAD_REQUEST,
            "{}",
            elsewhere.body
        );
        let origin = origin(&t.app.settings);
        let added = call("POST", path(), Some(body(&origin))).await;
        assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
        let again = call("POST", path(), Some(body(&origin))).await;
        assert_eq!(again.status, StatusCode::CONFLICT);

        let mine = call("GET", path(), None).await;
        assert_eq!(mine.body["passkeys"][0]["name"], "laptop");
        let listed = Browser::new(&t.app)
            .get(&format!("/admin-passkeys?admin={user}"))
            .await;
        assert_eq!(listed.body["passkeys"][0]["id"], id.as_str());
        assert_eq!(listed.body["passkeys"][0]["admin"], user.to_string());
        assert_eq!(listed.body["rp_id"], rp_id(&t.app.settings));

        let removed = call("DELETE", format!("/account/admin-passkeys/{id}"), None).await;
        assert_eq!(removed.status, StatusCode::NO_CONTENT);
        let listed = Browser::new(&t.app)
            .get(&format!("/admin-passkeys?admin={user}"))
            .await;
        assert_eq!(listed.body["passkeys"], json!([]));
    }
}
