// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Request extractors: the authenticated API client, and JSON bodies that
//! fail with the API's own 422 shape.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::App;
use crate::error::{AppError, AppResult};
use crate::store::ApiKeyRecord;

/// The cookie a browser's session is in. It is an API key that runs out,
/// set for the console's domain so the console's own server sees it too.
pub const SESSION_COOKIE: &str = "uz_session";

/// The caller, authenticated by the `X-API-Key` header or, from a browser,
/// the session cookie, and what it may do: its user's permissions from
/// lib/iam, read at each request so a grant taken away lands at once, cut
/// down to what the credential carries (a session carries all of them, an
/// API key what was chosen for it).
#[derive(Debug, Clone)]
pub struct Client(pub ApiKeyRecord, pub iam::Permissions);

impl Client {
    /// The caller with the credential `api_key`, if it's a live one.
    pub async fn authenticate(app: &App, api_key: &str) -> AppResult<Option<Client>> {
        let Some(key) = app.store.get_api_key(api_key).await? else {
            return Ok(None);
        };
        Ok(Some(Client::with(app, key).await?))
    }

    /// The caller with the live credential `key`.
    pub async fn with(app: &App, key: ApiKeyRecord) -> AppResult<Client> {
        let held = app.store.permissions(&key.partition, &key.user_id).await?;
        let permissions = key.carries.cut(held);
        Ok(Client(key, permissions))
    }

    /// The caller of a request, or the 401 for one without a live
    /// credential.
    pub async fn of(app: &App, headers: &HeaderMap) -> AppResult<Client> {
        let api_key = credential(headers)
            .ok_or_else(|| AppError::unauthorized("Missing X-API-Key header"))?;
        Self::authenticate(app, &api_key)
            .await?
            .ok_or_else(|| AppError::unauthorized("Invalid or expired API key"))
    }

    /// Whether the caller holds `permission`.
    pub fn may(&self, permission: &str) -> bool {
        self.1.contains(permission)
    }

    /// The 403 naming `permission` unless the caller holds it: one saying
    /// the key wasn't given it, or that the account hasn't got it.
    pub fn require(&self, permission: &'static str) -> AppResult<()> {
        if self.may(permission) {
            Ok(())
        } else if self.0.carries.given(permission) {
            Err(AppError::missing(permission))
        } else {
            Err(AppError::missing_on_key(permission))
        }
    }
}

impl FromRequestParts<Arc<App>> for Client {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, AppError> {
        // The route's permission check found it already.
        if let Some(client) = parts.extensions.get::<Client>() {
            return Ok(client.clone());
        }
        Client::of(app, &parts.headers).await
    }
}

/// The caller if there is one: for what answers everyone, e.g. who's
/// looking.
pub struct MaybeClient(pub Option<ApiKeyRecord>);

impl FromRequestParts<Arc<App>> for MaybeClient {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, AppError> {
        if let Some(Client(key, _)) = parts.extensions.get::<Client>() {
            return Ok(MaybeClient(Some(key.clone())));
        }
        Ok(MaybeClient(match credential(&parts.headers) {
            Some(api_key) => app.store.get_api_key(&api_key).await?,
            None => None,
        }))
    }
}

/// The API key a request carries: the header, else the session cookie.
pub fn credential(headers: &HeaderMap) -> Option<String> {
    api_key(headers).or_else(|| cookie(headers, SESSION_COOKIE))
}

/// The value of the cookie `name`, if the request has it.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, value)| value.trim_matches('"').to_string())
        .filter(|value| !value.is_empty())
}

pub fn api_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-api-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// A JSON request body. An empty body reads as `{}`, so a body whose fields
/// all have defaults may be omitted.
pub struct JsonBody<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for JsonBody<T> {
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, AppError> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|err| AppError::new(StatusCode::BAD_REQUEST, err.body_text()))?;
        let bytes: &[u8] = if bytes.iter().all(u8::is_ascii_whitespace) {
            b"{}"
        } else {
            &bytes
        };
        serde_json::from_slice(bytes).map(JsonBody).map_err(|err| {
            let kind = if err.is_data() {
                "value_error"
            } else {
                "json_invalid"
            };
            AppError {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                detail: json!([{"type": kind, "loc": ["body"], "msg": err.to_string()}]),
                missing: None,
            }
        })
    }
}
