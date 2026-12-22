// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The HTTP surface: the pages, the account's JSON API, the OpenID Connect
//! issuer and the management API.
//!
//! Who's calling is a session cookie (`iam_session`, from a log in on
//! IAM's pages) or an access token IAM made (`Authorization: Bearer`). A
//! new identity holds nothing; what it may see and do here without a
//! grant is the short list in ADR-0003: log in and out, reset its
//! password, pick a username, see its account, pay for membership. The
//! management API needs `iam.manage`.

mod account;
mod billing;
mod manage;
mod oidc;
mod pages;

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::App;
use super::config::Settings;
use super::error::AppError;
use super::store::Who;

/// The cookie a browser's session is in.
pub const SESSION_COOKIE: &str = "iam_session";

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/health", get(health))
        .merge(pages::routes())
        .merge(account::routes())
        .merge(billing::routes())
        .merge(oidc::routes())
        .merge(manage::routes(app.clone()))
        .fallback(|| async { AppError::not_found("Not Found") })
        .layer(middleware::from_fn(same_site_only))
        .with_state(app)
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

/// A browser posting from another site is turned away, so it can't act
/// with someone's cookies (CSRF): an unsafe request with an `Origin` has to
/// come from IAM's own host. Requests without one (a site's server
/// swapping a code, scripts) don't carry a browser's cookies.
async fn same_site_only(request: Request, next: Next) -> Response {
    let safe = matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    if let (false, Some(origin)) = (safe, origin) {
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let own = origin.split_once("://").is_some_and(|(_, h)| h == host);
        if !own {
            return AppError::new(StatusCode::FORBIDDEN, "Not from a page we know.")
                .into_response();
        }
    }
    next.run(request).await
}

/// A `Set-Cookie` value, for IAM's host (and `cookie_domain`'s, when set).
pub fn set_cookie(
    settings: &Settings,
    name: &str,
    value: &str,
    path: &str,
    max_age: i64,
    same_site: &str,
) -> HeaderValue {
    let mut cookie =
        format!("{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; SameSite={same_site}");
    if settings.secure_cookies() {
        cookie.push_str("; Secure");
    }
    if let Some(domain) = &settings.cookie_domain {
        cookie.push_str(&format!("; Domain={domain}"));
    }
    HeaderValue::from_str(&cookie).expect("cookie values are tokens")
}

/// The value of the cookie `name`, if the request has it.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, value)| value.trim_matches('"').to_string())
        .filter(|value| !value.is_empty())
}

/// The bearer token of a request, if it has one.
pub fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Who's calling: a live session, or a live access token IAM made.
#[derive(Debug, Clone)]
pub struct Caller(pub Who);

impl Caller {
    async fn find(app: &App, headers: &HeaderMap) -> Result<Option<Caller>, AppError> {
        if let Some(token) = bearer(headers) {
            let Some(user_id) = oidc::access_token_user(app, &token) else {
                return Ok(None);
            };
            return Ok(app.store.who(&user_id).await?.map(Caller));
        }
        match cookie(headers, SESSION_COOKIE) {
            Some(token) => Ok(app.store.session(&token).await?.map(Caller)),
            None => Ok(None),
        }
    }

    /// The 403 naming `permission` unless the caller holds it now.
    pub async fn require(&self, app: &App, permission: &'static str) -> Result<(), AppError> {
        if app
            .store
            .permissions(&self.0.id)
            .await?
            .contains(permission)
        {
            Ok(())
        } else {
            Err(AppError::missing(permission))
        }
    }
}

impl FromRequestParts<Arc<App>> for Caller {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, AppError> {
        Caller::find(app, &parts.headers)
            .await?
            .ok_or_else(|| AppError::unauthorized("Log in first."))
    }
}

/// The caller if there is one: for what answers everyone.
pub struct MaybeCaller(pub Option<Caller>);

impl FromRequestParts<Arc<App>> for MaybeCaller {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, AppError> {
        Ok(MaybeCaller(Caller::find(app, &parts.headers).await?))
    }
}

/// A JSON request body. An empty body reads as `{}`, so a body whose fields
/// all have defaults may be omitted.
pub struct JsonBody<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for JsonBody<T> {
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self, AppError> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|err| AppError::bad_request(err.body_text()))?;
        let bytes: &[u8] = if bytes.iter().all(u8::is_ascii_whitespace) {
            b"{}"
        } else {
            &bytes
        };
        serde_json::from_slice(bytes).map(JsonBody).map_err(|err| {
            AppError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("That isn't the JSON this takes: {err}"),
            )
        })
    }
}

/// Now and then, the sessions and codes of the past go.
pub async fn sweep_now_and_then(app: &App) {
    use rand::Rng;
    if rand::rng().random_ratio(1, 50)
        && let Err(err) = app.store.sweep(Utc::now()).await
    {
        tracing::warn!("sweeping old sessions and codes: {err:#}");
    }
}
