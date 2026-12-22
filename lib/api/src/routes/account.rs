// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The console's account: who's looking, and billing. Signing up, logging
//! in and a forgotten password are IAM's (iam.clusterlean.com, see
//! `routes::auth` and `identity`).
//!
//! The console's pages call these straight from the browser, with the
//! `uz_session` cookie: a session the API starts once IAM has logged the
//! browser in, set for the console's domain so its own server can render
//! pages for whoever is logged in. Anything else (`uz`, scripts) sends
//! `X-API-Key`, or an access token IAM made (`Authorization: Bearer`).

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde_json::{Value, json};

use crate::App;
use crate::billing;
use crate::config::Settings;
use crate::error::{AppError, AppResult};
use crate::extract::{Client, MaybeClient};
use crate::routes::access::{Api, Need};

pub fn routes(api: Api) -> Api {
    api.get("/account", Need::SignedIn, account)
        .post("/billing/checkout", Need::SignedIn, checkout)
        .post("/billing/portal", Need::SignedIn, portal)
        .post("/stripe/webhook", Need::Public, webhook)
}

/// A `Set-Cookie` value. `shared` ones go to the console's domain too.
pub fn set_cookie(
    settings: &Settings,
    name: &str,
    value: &str,
    path: &str,
    max_age: i64,
    same_site: &str,
    shared: bool,
) -> HeaderValue {
    let mut cookie =
        format!("{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; SameSite={same_site}");
    if settings.secure_cookies() {
        cookie.push_str("; Secure");
    }
    if let (true, Some(domain)) = (shared, &settings.cookie_domain) {
        cookie.push_str(&format!("; Domain={domain}"));
    }
    HeaderValue::from_str(&cookie).expect("cookie values are tokens")
}

fn fail(status: StatusCode, message: &str) -> AppError {
    AppError::new(status, message)
}

/// Who's looking, and what billing they have: what the console's pages
/// need to show the right thing. Who they are and their membership are
/// IAM's word.
async fn account(
    State(app): State<Arc<App>>,
    MaybeClient(client): MaybeClient,
) -> AppResult<Response> {
    let billing = app.settings.stripe.is_some();
    let body = match client {
        None => {
            json!({"user": null, "billing": billing, "membership": null, "subscription": null, "subscribed": false})
        }
        Some(Client(client, permissions)) => {
            let sub = app.store.subscription(&client.user_id).await?;
            let membership = membership(&app, &client.user_id).await?;
            json!({
                "user": {
                    // What a cluster names you by (a token's `sub`), e.g.
                    // in its controllers' oidc admins (#140).
                    "id": client.user_id,
                    "email": client.email,
                    "username": client.username,
                },
                "billing": billing,
                // trial|paid|waived|none, and when it ends (or ended).
                "membership": {
                    "state": membership.state,
                    "until": membership.until.map(|t| t.to_rfc3339()),
                },
                "subscription": sub.as_ref().map(|s| json!({
                    "status": s.status,
                    "currentPeriodEnd": s.current_period_end.map(|t| t.to_rfc3339()),
                    "cancelAtPeriodEnd": s.cancel_at_period_end,
                })),
                "subscribed": membership.state == iam::MembershipState::Paid,
                // What this credential may do now: a session, all the
                // user has; an API key, what it carries of that.
                "permissions": permissions,
            })
        }
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response())
}

/// `user_id`'s membership, as IAM says it.
async fn membership(app: &App, user_id: &uuid::Uuid) -> AppResult<iam::MembershipStatus> {
    Ok(app
        .identity
        .subject(&app.store, user_id)
        .await?
        .map(|s| s.membership)
        .unwrap_or(iam::MembershipStatus {
            state: iam::MembershipState::None,
            until: None,
        }))
}

fn log_in_first() -> AppError {
    fail(StatusCode::UNAUTHORIZED, "Log in first.")
}

/// Where to send the browser to subscribe: Stripe's checkout, or the
/// account when their membership is paid for already, or has no end.
async fn checkout(
    State(app): State<Arc<App>>,
    MaybeClient(client): MaybeClient,
) -> AppResult<Json<Value>> {
    let Client(client, _) = client.ok_or_else(log_in_first)?;
    let Some(stripe) = &app.settings.stripe else {
        return Err(fail(StatusCode::CONFLICT, "Subscriptions aren't open yet."));
    };
    let console = &app.settings.console_url;
    let membership = membership(&app, &client.user_id).await?;
    if matches!(
        membership.state,
        iam::MembershipState::Paid | iam::MembershipState::Waived
    ) {
        return Ok(Json(json!({"url": format!("{console}/account")})));
    }
    let email = client.email.clone().unwrap_or_default();
    let url = billing::checkout_url(&app, stripe, &client.user_id, &email, &membership).await?;
    Ok(Json(json!({"url": url})))
}

/// Where the user manages their card and cancels.
async fn portal(
    State(app): State<Arc<App>>,
    MaybeClient(client): MaybeClient,
) -> AppResult<Json<Value>> {
    let Client(client, _) = client.ok_or_else(log_in_first)?;
    let back = format!("{}/account", app.settings.console_url);
    let url = match &app.settings.stripe {
        Some(stripe) => billing::portal_url(&app, stripe, &client.user_id).await?,
        None => None,
    };
    Ok(Json(json!({"url": url.unwrap_or(back)})))
}

/// Stripe signs the raw body; it comes from Stripe, not a browser.
async fn webhook(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Json<Value>> {
    let Some(stripe) = &app.settings.stripe else {
        return Err(AppError::not_found("billing is off"));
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
        300,
    ) {
        return Err(AppError::bad_request("bad signature"));
    }
    let event: billing::Event =
        serde_json::from_slice(&body).map_err(|_| AppError::bad_request("not an event"))?;
    billing::handle_event(&app, stripe, &event).await?;
    Ok(Json(json!({"received": true})))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::testing::{self, Browser};

    const ADA: &str = "ada@example.com";

    /// A new account for `email` with the trial, as a first login to the
    /// console through IAM gives it, and `browser` logged in to it.
    async fn sign_up(t: &testing::TestApp, browser: &mut Browser, email: &str) -> uuid::Uuid {
        let id = testing::user(&t.app.store, email).await;
        assert!(t.app.store.start_trial(&id, Utc::now()).await.unwrap());
        testing::log_in(browser, &id).await;
        id
    }

    #[tokio::test]
    async fn another_site_cant_post() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let mut browser = Browser::new(&t.app);
        sign_up(&t, &mut browser, ADA).await;
        browser.origin = Some("https://evil.example".into());
        let answer = browser.post("/auth/logout", json!({})).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
        // Reading is fine; CORS keeps the answer from the page.
        assert_eq!(browser.get("/account").await.status, StatusCode::OK);
        assert_eq!(browser.get("/account").await.body["user"]["email"], ADA);
        // No browser, no Origin: uz and scripts.
        browser.origin = None;
        let answer = browser.post("/auth/logout", json!({})).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(browser.get("/account").await.body["user"], Value::Null);
    }

    #[tokio::test]
    async fn billing_needs_a_login_and_stripe() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let mut browser = Browser::new(&t.app);
        let answer = browser.post("/billing/checkout", json!({})).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        sign_up(&t, &mut browser, ADA).await;
        let answer = browser.post("/billing/checkout", json!({})).await;
        assert_eq!(answer.status, StatusCode::CONFLICT);
        let answer = browser.post("/billing/portal", json!({})).await;
        assert_eq!(answer.body["url"], "http://localhost:8080/account");
        assert_eq!(browser.get("/account").await.body["billing"], false);
    }

    /// What the fake Stripe answers for a subscription, and what it was
    /// asked for a checkout.
    #[derive(Default)]
    struct Stripe {
        status: String,
        period_end: i64,
        cancel_at_period_end: bool,
        checkout: Vec<(String, String)>,
    }

    type Shared = std::sync::Arc<std::sync::Mutex<Stripe>>;

    /// Stripe, as much of it as billing uses.
    async fn fake_stripe() -> (String, Shared) {
        use axum::Router;
        use axum::extract::{Form, Path};
        use axum::routing::{get, post};
        let shared = Shared::default();
        let state = shared.clone();
        let app = Router::new()
            .route(
                "/customers",
                post(|| async { Json(json!({"id": "cus_1"})) }),
            )
            .route(
                "/checkout/sessions",
                post(
                    |State(s): State<Shared>, Form(form): Form<Vec<(String, String)>>| async move {
                        s.lock().unwrap().checkout = form;
                        Json(json!({"url": "https://checkout.stripe.test/s"}))
                    },
                ),
            )
            .route(
                "/subscriptions/{id}",
                get(
                    |State(s): State<Shared>, Path(id): Path<String>| async move {
                        let s = s.lock().unwrap();
                        Json(json!({
                            "id": id, "customer": "cus_1", "status": s.status,
                            "cancel_at_period_end": s.cancel_at_period_end,
                            "items": {"data": [{"current_period_end": s.period_end}]},
                        }))
                    },
                ),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        (format!("http://{addr}"), shared)
    }

    fn signed(payload: &str, secret: &str) -> String {
        use hmac::{Hmac, Mac};
        let t = Utc::now().timestamp();
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(format!("{t}.{payload}").as_bytes());
        let sig: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("t={t},v1={sig}")
    }

    /// A sign-up is a member for 7 days; paying moves the end to the end
    /// of each paid period, starting when the trial ends; cancelling lets
    /// it run to the end of what was paid for.
    #[tokio::test]
    async fn subscribing_through_stripe() {
        let (base, stripe) = fake_stripe().await;
        let Some(t) = testing::app(|s| {
            s.stripe_api_base = base;
            s.stripe = Some(crate::config::Stripe {
                secret_key: "sk_test".into(),
                price_id: "price_1".into(),
                webhook_secret: "whsec_1".into(),
            });
        })
        .await
        else {
            return;
        };
        let mut browser = Browser::new(&t.app);
        let before = Utc::now();
        sign_up(&t, &mut browser, ADA).await;
        let me = browser.get("/account").await.body;
        assert_eq!(me["membership"]["state"], "trial", "{me}");
        assert_eq!(me["subscribed"], false);
        let trial_end: chrono::DateTime<Utc> =
            me["membership"]["until"].as_str().unwrap().parse().unwrap();
        let days = (trial_end - before).num_seconds() as f64 / 86400.0;
        assert!((6.99..=7.01).contains(&days), "{me}");

        // Paying during the trial: the first period starts when it ends.
        let answer = browser.post("/billing/checkout", json!({})).await;
        assert_eq!(
            answer.body["url"], "https://checkout.stripe.test/s",
            "{}",
            answer.body
        );
        let trial_end_ts = trial_end.timestamp().to_string();
        assert!(
            stripe
                .lock()
                .unwrap()
                .checkout
                .iter()
                .any(|(k, v)| k == "subscription_data[trial_end]" && *v == trial_end_ts),
            "{:?}",
            stripe.lock().unwrap().checkout
        );

        let mut n = 0;
        let mut event = |status: &str, period_end: i64, cancel: bool| {
            let mut s = stripe.lock().unwrap();
            s.status = status.into();
            s.period_end = period_end;
            s.cancel_at_period_end = cancel;
            n += 1;
            json!({
                "id": format!("evt_{n}"), "type": "customer.subscription.updated",
                "data": {"object": {"id": "sub_1"}},
            })
            .to_string()
        };
        let hook = |event: &str, signature: String| {
            axum::http::Request::post("/stripe/webhook")
                .header("stripe-signature", signature)
                .body(axum::body::Body::from(event.to_string()))
                .unwrap()
        };
        let send = |event: String| {
            let app = t.app.clone();
            async move {
                let ok = testing::request_app(&app, hook(&event, signed(&event, "whsec_1"))).await;
                assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
            }
        };

        let first = event("trialing", trial_end.timestamp(), false);
        let bad = testing::request_app(&t.app, hook(&first, "t=1,v1=00".into())).await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
        send(first.clone()).await;
        let now = browser.get("/account").await.body["membership"].clone();
        assert_eq!(now["state"], "paid", "{now}");
        assert_eq!(now["until"], trial_end.to_rfc3339(), "{now}");

        // The first charge, then a month on.
        send(event("active", 1_900_000_000, false)).await;
        let now = browser.get("/account").await.body["membership"].clone();
        assert_eq!(now["state"], "paid");
        assert_eq!(now["until"], "2030-03-17T17:46:40+00:00", "{now}");
        let me = browser.get("/account").await.body;
        assert_eq!(me["subscribed"], true);
        assert_eq!(me["subscription"]["status"], "active");
        // Sent again, it's the same event.
        send(first).await;
        // Paid already: back to the account.
        let answer = browser.post("/billing/checkout", json!({})).await;
        assert_eq!(answer.body["url"], "http://localhost:8080/account");

        // Cancelling, and Stripe ending it: it runs to the period's end.
        send(event("active", 1_900_000_000, true)).await;
        send(event("canceled", 1_900_000_000, true)).await;
        // A renewal that didn't pay moves nothing either.
        send(event("past_due", 1_910_000_000, false)).await;
        let now = browser.get("/account").await.body["membership"].clone();
        assert_eq!(now["state"], "paid");
        assert_eq!(now["until"], "2030-03-17T17:46:40+00:00", "{now}");
    }

    /// The trial runs out: the account is still there, and says so.
    #[tokio::test]
    async fn a_trial_runs_out() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let mut browser = Browser::new(&t.app);
        let id = sign_up(&t, &mut browser, ADA).await;
        let ended = chrono::DateTime::from_timestamp(Utc::now().timestamp() - 86400, 0).unwrap();
        testing::lapse(&t.app.store, &id, ended).await;
        let me = browser.get("/account").await.body;
        assert_eq!(me["user"]["email"], ADA);
        assert_eq!(me["membership"]["state"], "none", "{me}");
        assert_eq!(me["membership"]["until"], ended.to_rfc3339());
        // Once per identity: nothing gives it again.
        assert!(!t.app.store.start_trial(&id, Utc::now()).await.unwrap());
        assert_eq!(
            browser.get("/account").await.body["membership"]["state"],
            "none"
        );
    }
}
