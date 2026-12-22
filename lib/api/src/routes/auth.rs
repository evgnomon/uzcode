// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! /auth: the caller's identity, logging out, and API key management.
//! Logging in is the console's email flow (`routes::account`).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::App;
use crate::error::{AppError, AppResult};
use crate::extract::{Client, JsonBody, SESSION_COOKIE, credential};
use crate::models::{ApiKeyCreateIn, ApiKeyCreateOut, ApiKeyListOut, ApiKeyOut, MeOut};
use crate::routes::access::{Api, Need};
use crate::routes::account::set_cookie;

pub fn routes(api: Api) -> Api {
    api.get("/auth/me", Need::SignedIn, me)
        .post("/auth/logout", Need::SignedIn, logout)
        .post("/auth/api-keys", "api_keys.manage", create_api_key)
        .get("/auth/api-keys", "api_keys.manage", list_api_keys)
        .delete("/auth/api-keys/{key_id}", "api_keys.manage", revoke_api_key)
}

async fn me(Client(client, _): Client) -> Json<MeOut> {
    Json(MeOut {
        email: client.email,
        username: client.username,
        created_at: client.created_at,
    })
}

/// Revoke the caller's key, from the header or the session cookie, and
/// clear the cookie.
async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> AppResult<Response> {
    if let Some(api_key) = credential(&headers) {
        app.store.revoke_api_key(&api_key).await?;
    }
    let clear = set_cookie(&app.settings, SESSION_COOKIE, "", "/", 0, "Lax", true);
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, clear)]).into_response())
}

async fn create_api_key(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    JsonBody(payload): JsonBody<ApiKeyCreateIn>,
) -> AppResult<Json<ApiKeyCreateOut>> {
    let api_key = app
        .store
        .issue_api_key(&client.user_id, &payload.label)
        .await?;
    let created = app
        .store
        .get_api_key(&api_key)
        .await?
        .ok_or_else(|| anyhow::anyhow!("a freshly issued API key does not resolve"))?;
    Ok(Json(ApiKeyCreateOut {
        id: created.id,
        api_key,
        label: created.label,
        created_at: created.created_at,
    }))
}

async fn list_api_keys(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
) -> AppResult<Json<ApiKeyListOut>> {
    let keys = app.store.list_api_keys(&client.user_id).await?;
    Ok(Json(ApiKeyListOut {
        api_keys: keys
            .into_iter()
            .map(|key| ApiKeyOut {
                id: key.id,
                label: key.label,
                created_at: key.created_at,
                last_used_at: key.last_used_at,
            })
            .collect(),
    }))
}

async fn revoke_api_key(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
    Path(key_id): Path<String>,
) -> AppResult<StatusCode> {
    // The id of an API key is its hash — what routes to the instance holding
    // it. See schema::API_KEYS.
    if !app
        .store
        .revoke_api_key_for_user(&client.user_id, &key_id)
        .await?
    {
        return Err(AppError::not_found("API key not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}
