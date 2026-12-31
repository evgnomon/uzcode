// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Paying for membership, from the membership page (`/membership`): off to
//! Stripe's checkout or its customer portal, what it costs there, and
//! Stripe's signed webhook (`billing.rs` has the rest).
//!
//! The page posts `{"next": URL}`, where the browser goes once done: a path
//! here, or an address on a site IAM knows (as `/back` takes it). Stripe
//! sends a paid checkout back to the membership page with `paid=1`, which
//! waits for the webhook to land and then goes on to `next`.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{JsonBody, MaybeCaller};
use crate::server::App;
use crate::server::billing::{self, WEBHOOK_PATH};
use crate::server::config::Settings;
use crate::server::error::{AppError, AppResult};
use crate::server::oidc;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/billing/price", get(price))
        .route("/billing/checkout", post(checkout))
        .route("/billing/portal", post(portal))
        .route(WEBHOOK_PATH, post(webhook))
}

#[derive(Deserialize, Default)]
struct NextIn {
    #[serde(default)]
    next: String,
}

/// The address `next` asks for, if IAM may send a browser there: a path
/// here, or an address on IAM or on a site it knows; else the membership
/// page.
pub fn back(settings: &Settings, next: &str) -> String {
    let next = next.trim();
    let own = &settings.public_url;
    let path = next.starts_with('/') && !next.starts_with("//") && !next.starts_with("/\\");
    if path {
        return format!("{own}{next}");
    }
    if next.starts_with(&format!("{own}/")) {
        return next.to_string();
    }
    oidc::back_to(settings, next).unwrap_or_else(|| format!("{own}/membership"))
}

/// The membership page, going on to `back` after; `paid`: back from a
/// checkout, waiting for the payment to land.
pub fn membership_page(settings: &Settings, back: &str, paid: bool) -> String {
    let own = &settings.public_url;
    let next = back
        .strip_prefix(own.as_str())
        .filter(|path| path.starts_with('/'))
        .unwrap_or(back);
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if paid {
        query.append_pair("paid", "1");
    }
    if next != "/membership" {
        query.append_pair("next", next);
    }
    match query.finish() {
        q if q.is_empty() => format!("{own}/membership"),
        q => format!("{own}/membership?{q}"),
    }
}

fn log_in_first() -> AppError {
    AppError::unauthorized("Log in first.")
}

fn closed() -> AppError {
    AppError::new(
        StatusCode::CONFLICT,
        "Paying online isn't open yet. Please write to us.",
    )
}

/// What a membership costs, as Stripe has it; null where paying is off, or
/// when Stripe doesn't say, and then the page names no amount.
async fn price(State(app): State<Arc<App>>) -> Json<Value> {
    let price = match &app.settings.stripe {
        Some(stripe) => billing::price(&app, stripe)
            .await
            .inspect_err(|err| tracing::warn!("reading the membership's price: {err:#}"))
            .ok(),
        None => None,
    };
    Json(json!({"price": price}))
}

/// Where to send the browser to pay: Stripe's checkout, or straight back
/// when the membership is paid for already, or has no end.
async fn checkout(
    State(app): State<Arc<App>>,
    MaybeCaller(caller): MaybeCaller,
    JsonBody(body): JsonBody<NextIn>,
) -> AppResult<Json<Value>> {
    let who = caller.ok_or_else(log_in_first)?.0;
    let stripe = app.settings.stripe.as_ref().ok_or_else(closed)?;
    let back = back(&app.settings, &body.next);
    let membership = iam::grants(&app.store.pool, &who.id)
        .await?
        .membership(Utc::now());
    if matches!(
        membership.state,
        iam::MembershipState::Paid | iam::MembershipState::Waived
    ) {
        return Ok(Json(json!({"url": back})));
    }
    let url = billing::checkout_url(
        &app,
        stripe,
        &who,
        &membership,
        &membership_page(&app.settings, &back, true),
        &membership_page(&app.settings, &back, false),
    )
    .await?;
    Ok(Json(json!({"url": url})))
}

/// Where the user manages their card and cancels; the membership page
/// before they have paid.
async fn portal(
    State(app): State<Arc<App>>,
    MaybeCaller(caller): MaybeCaller,
    JsonBody(body): JsonBody<NextIn>,
) -> AppResult<Json<Value>> {
    let who = caller.ok_or_else(log_in_first)?.0;
    let page = membership_page(&app.settings, &back(&app.settings, &body.next), false);
    let url = match &app.settings.stripe {
        Some(stripe) => billing::portal_url(&app, stripe, &who.id, &page).await?,
        None => None,
    };
    Ok(Json(json!({"url": url.unwrap_or(page)})))
}

/// Stripe signs the raw body; it comes from Stripe, not a browser.
async fn webhook(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Json<Value>> {
    let Some(stripe) = &app.settings.stripe else {
        return Err(AppError::not_found("Paying is off."));
    };
    let signature = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !billing::verify_signature(
        &body,
        signature,
        &stripe.webhook_secret,
        Utc::now().timestamp(),
    ) {
        return Err(AppError::bad_request("bad signature"));
    }
    let event: billing::Event =
        serde_json::from_slice(&body).map_err(|_| AppError::bad_request("not an event"))?;
    billing::handle_event(&app, stripe, &event).await?;
    Ok(Json(json!({"received": true})))
}
