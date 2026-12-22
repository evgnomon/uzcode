// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The console's account: who's looking, their membership and what they
//! may do. Signing up, logging in, a forgotten password and paying for
//! membership are IAM's (iam.clusterlean.com, see `routes::auth` and
//! `identity`).
//!
//! The console's pages call these straight from the browser, with the
//! `uz_session` cookie: a session the API starts once IAM has logged the
//! browser in, set for the console's domain so its own server can render
//! pages for whoever is logged in. Anything else (`uz`, scripts) sends
//! `X-API-Key`, or an access token IAM made (`Authorization: Bearer`).

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::App;
use crate::config::Settings;
use crate::error::AppResult;
use crate::extract::{Client, MaybeClient};
use crate::routes::access::{Api, Need};

pub fn routes(api: Api) -> Api {
    api.get("/account", Need::SignedIn, account)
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

/// Who's looking, their membership and what they may do: what the
/// console's pages need to show the right thing. Who they are and their
/// membership are IAM's word; paying for it is on IAM's membership page
/// (`/auth/membership`).
async fn account(
    State(app): State<Arc<App>>,
    MaybeClient(client): MaybeClient,
) -> AppResult<Response> {
    let body = match client {
        None => json!({"user": null, "membership": null, "subscribed": false}),
        Some(Client(client, permissions)) => {
            let membership = membership(&app, &client.user_id).await?;
            json!({
                "user": {
                    // What a cluster names you by (a token's `sub`), e.g.
                    // in its controllers' oidc admins (#140).
                    "id": client.user_id,
                    "email": client.email,
                    "username": client.username,
                },
                // trial|paid|waived|none, and when it ends (or ended).
                "membership": {
                    "state": membership.state,
                    "until": membership.until.map(|t| t.to_rfc3339()),
                },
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

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use chrono::Utc;
    use serde_json::{Value, json};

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
