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
use crate::store::{ApiKeyRecord, Carries};

/// The cookie a browser's session is in. It is an API key that runs out,
/// set for the console's domain so the console's own server sees it too.
pub const SESSION_COOKIE: &str = "uz_session";

/// The caller, authenticated by the `X-API-Key` header, from a browser
/// the session cookie, or an access token IAM made out to us
/// (`Authorization: Bearer`), and what it may do: what IAM says its
/// identity holds now (see [`crate::identity`]), cut down to what the
/// credential carries (a session or an IAM token all of it, an API key
/// what was chosen for it), and the staff permissions only after a passkey
/// touch (#186): a session's login had one, an IAM token says so; an API
/// key never.
#[derive(Debug, Clone)]
pub struct Client(pub ApiKeyRecord, pub iam::Permissions);

impl Client {
    /// The caller with the credential `api_key`, if it's a live one whose
    /// identity IAM still has.
    pub async fn authenticate(app: &App, api_key: &str) -> AppResult<Option<Client>> {
        let Some(key) = app.store.get_api_key(api_key).await? else {
            return Ok(None);
        };
        Client::with(app, key).await
    }

    /// The caller with the live credential `key`, as IAM says its identity
    /// is and what it holds now; `None` once IAM has no such identity.
    pub async fn with(app: &App, mut key: ApiKeyRecord) -> AppResult<Option<Client>> {
        let Some(subject) = app.identity.subject(&app.store, &key.user_id).await? else {
            return Ok(None);
        };
        key.email = subject.email;
        key.username = subject.username;
        let carried = key.carries.cut(subject.permissions);
        let permissions = iam::behind_touch(carried.clone(), key.touched_at, chrono::Utc::now());
        key.wants_touch = carried.difference(&permissions).cloned().collect();
        Ok(Some(Client(key, permissions)))
    }

    /// The caller with an access token IAM made out to us: what it carries
    /// is what it may do.
    async fn with_token(app: &App, token: &str) -> AppResult<Option<Client>> {
        let Some(access) = app.identity.access(token).await? else {
            return Ok(None);
        };
        // Its row in `users`, for what it makes, the first time it's seen.
        let mut record = app.store.identity_record(&access.user_id).await?;
        if record.is_none() {
            let Some(who) = app.identity.subject(&app.store, &access.user_id).await? else {
                return Ok(None);
            };
            app.store
                .mirror(&who.id, who.email.as_deref(), who.username.as_deref())
                .await?;
            record = app.store.identity_record(&access.user_id).await?;
        }
        Ok(record.map(|mut record| {
            record.client = Some(access.client);
            Client(record, access.permissions)
        }))
    }

    /// The caller of a request, or the 401 for one without a live
    /// credential.
    pub async fn of(app: &App, headers: &HeaderMap) -> AppResult<Client> {
        if let Some(token) = iam_token(headers) {
            return Self::with_token(app, &token)
                .await?
                .ok_or_else(|| AppError::unauthorized("That token is not IAM's, or ran out"));
        }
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

    /// Where the caller is calling from, by the credential it came with, so
    /// not by anything it says of itself: `console` with a browser session,
    /// `api-key`, or the IAM client its token was made out to (`uz-work`).
    pub fn via(&self) -> &str {
        match (&self.0.client, &self.0.carries) {
            (Some(client), _) => client,
            (None, Carries::All) => "console",
            (None, Carries::Only(_)) => "api-key",
        }
    }

    /// The 403 naming `permission` unless the caller holds it: one saying
    /// the key wasn't given it, that it takes a passkey touch, or that the
    /// account hasn't got it.
    pub fn require(&self, permission: &'static str) -> AppResult<()> {
        if self.may(permission) {
            Ok(())
        } else if self.0.wants_touch.contains(permission) {
            Err(AppError::wants_touch(permission))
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
pub struct MaybeClient(pub Option<Client>);

impl FromRequestParts<Arc<App>> for MaybeClient {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, AppError> {
        if let Some(client) = parts.extensions.get::<Client>() {
            return Ok(MaybeClient(Some(client.clone())));
        }
        if iam_token(&parts.headers).is_none() && credential(&parts.headers).is_none() {
            return Ok(MaybeClient(None));
        }
        match Client::of(app, &parts.headers).await {
            Ok(client) => Ok(MaybeClient(Some(client))),
            Err(err) if err.status == StatusCode::UNAUTHORIZED => Ok(MaybeClient(None)),
            Err(err) => Err(err),
        }
    }
}

/// An access token from IAM, if the request has one: a bearer token that's
/// a JWT, which a host's own secret (also a bearer token) never is.
pub fn iam_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|v| v.starts_with("eyJ") && v.matches('.').count() == 2)
        .map(str::to_string)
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
                touch: false,
            }
        })
    }
}
