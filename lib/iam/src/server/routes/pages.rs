// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! IAM's pages: sign up, log in, a forgotten password, the account, and
//! "you need access". One small page, built into the binary, that calls
//! the account's JSON API; which view it shows goes by the path.

use std::sync::Arc;

use axum::Router;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;

use crate::server::App;

const PAGE: &str = include_str!("../pages/index.html");
const SCRIPT: &str = include_str!("../pages/app.js");
const STYLE: &str = include_str!("../pages/app.css");

/// Only what IAM serves itself, and never in a frame.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                   img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/", get(page))
        .route("/login", get(page))
        .route("/signup", get(page))
        .route("/reset", get(page))
        .route("/access", get(page))
        .route("/app.js", get(script))
        .route("/app.css", get(style))
}

async fn page() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        PAGE,
    )
}

async fn script() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        SCRIPT,
    )
}

async fn style() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        STYLE,
    )
}
