// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The HTTP surface: the JSON API routers, the health check and the version. `/` sends a
//! browser to the console; the API has no pages of its own.

pub(crate) mod access;
pub(crate) mod account;
mod auth;
mod environments;
pub(crate) mod groups;
mod hosts;
mod oidc;
mod passkeys;
mod providers;
mod servers;
mod tasks;
mod work;
mod workspaces;

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Json, Router};
use serde_json::{Value, json};
use tower_http::cors::{AllowHeaders, AllowMethods, CorsLayer};

use crate::App;
use crate::config::Settings;
use crate::error::AppError;
use crate::models::TaskOut;
use crate::routes::access::{Api, Need};
use crate::store::TaskRecord;

pub fn router(app: Arc<App>) -> Router {
    let origins: Vec<HeaderValue> = allowed_origins(&app.settings)
        .iter()
        .filter_map(|origin| origin.parse().ok())
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(origins)
        .allow_credentials(true)
        .allow_methods(AllowMethods::mirror_request())
        .allow_headers(AllowHeaders::mirror_request());

    api()
        .into_router(&app)
        .fallback(|| async { AppError::not_found("Not Found") })
        .method_not_allowed_fallback(|| async {
            AppError::new(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed")
        })
        .layer(middleware::from_fn_with_state(app.clone(), same_site_only))
        .layer(cors)
        .with_state(app)
}

/// Every route, with what it needs (see [`access`]).
pub fn api() -> Api {
    let api = Api::new()
        .get("/", Need::Public, home)
        .get("/health", Need::Public, health)
        .get("/version", Need::Public, version);
    let api = account::routes(api);
    let api = auth::routes(api);
    let api = environments::routes(api);
    let api = groups::routes(api);
    let api = hosts::routes(api);
    let api = oidc::routes(api);
    let api = passkeys::routes(api);
    let api = providers::routes(api);
    let api = servers::routes(api);
    let api = tasks::routes(api);
    let api = work::routes(api);
    workspaces::routes(api)
}

/// The origins whose pages may call the API with the browser's cookies:
/// the console's, and any in UZCODE_AGENT_CORS_ORIGINS.
fn allowed_origins(settings: &Settings) -> Vec<String> {
    let mut origins = settings.cors_origins.clone();
    origins.push(settings.console_url.clone());
    origins
}

/// A browser posting from a page the API doesn't know is turned away, so
/// another site can't act with someone's cookies (CSRF): an unsafe request
/// with an `Origin` has to come from an allowed origin or the API's own
/// host. Requests without one (`uz`, scripts, Stripe) don't carry a
/// browser's cookies.
async fn same_site_only(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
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
        if !own && !allowed_origins(&app.settings).iter().any(|o| o == origin) {
            return AppError::new(StatusCode::FORBIDDEN, "Not from a page we know.")
                .into_response();
        }
    }
    next.run(request).await
}

async fn health(State(app): State<Arc<App>>) -> Json<Value> {
    // Caddy load-balances over the nodes and health-checks this endpoint, so
    // name the node in the response — it's the simplest way to see which one
    // served a given request.
    Json(json!({"status": "ok", "node": app.settings.node_name}))
}

/// Which version this is, for anyone, and nothing else about the server:
/// what a deploy checks it put live (scripts/live.sh), and `uz --drive` too.
async fn version(State(app): State<Arc<App>>) -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"version": app.settings.version})),
    )
}

/// Someone who opens the API in a browser wants the console.
async fn home(State(app): State<Arc<App>>) -> Redirect {
    Redirect::to(&app.settings.console_url)
}

pub fn task_out(task: TaskRecord) -> TaskOut {
    TaskOut {
        id: task.id.to_string(),
        kind: task.kind,
        assignee: task.assignee,
        state: task.state,
        resources: task.resources,
        error: task.error,
        created_at: task.created_at,
        updated_at: task.updated_at,
    }
}

#[cfg(test)]
mod tests {
    use axum::http::{StatusCode, header};
    use serde_json::json;

    use crate::testing::{self, Browser};

    #[tokio::test]
    async fn anyone_sees_the_version_and_nothing_else() {
        let live = "0.4.15-63-gc03ec057";
        let Some(t) = testing::app(|s| s.version = live.into()).await else {
            return;
        };
        let said = Browser::new(&t.app).get("/version").await;
        assert_eq!(said.status, StatusCode::OK);
        assert_eq!(said.headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(said.body, json!({"version": live}));
    }

    #[tokio::test]
    async fn no_way_in_but_the_consoles() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let mut browser = Browser::new(&t.app);
        let home = browser.get("/").await;
        assert!(home.status.is_redirection(), "{}", home.status);
        assert_eq!(home.headers[header::LOCATION], "http://localhost:8080");
        for path in [
            "/auth/otp/request",
            "/auth/otp/verify",
            "/web/auth/request-otp",
            "/web/auth/verify-otp",
        ] {
            let answer = browser.post(path, json!({"phone": "+14155552671"})).await;
            assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
        }
        assert_eq!(
            browser.get("/static/css/app.css").await.status,
            StatusCode::NOT_FOUND
        );
    }
}
