// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! /auth: logging in and out through IAM, the caller's identity, and API
//! key management.
//!
//! Logging in is OpenID Connect's code flow with IAM (iam.clusterlean.com),
//! as the client `uzcode-console`, with PKCE:
//!
//! 1. The console sends the browser to `/auth/login?next=/hosts` (`&signup`
//!    for its "Sign up"). It goes on to IAM's authorization endpoint, with
//!    what the way back needs in a cookie on this host (`uz_login`).
//! 2. IAM logs it in (signs it up, has it pick a username) and sends it to
//!    `/auth/callback` with a code. The code is swapped for an ID token,
//!    checked against IAM's keys, and the browser gets a session of the
//!    API's own (`uz_session`, for the console's domain), and goes to `next`.
//! 3. `/auth/logout` ends it, and says where the browser ends IAM's too.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{AppendHeaders, IntoResponse, Redirect, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use crate::App;
use crate::config::Settings;
use crate::error::{AppError, AppResult};
use crate::extract::{Client, JsonBody, Path, SESSION_COOKIE, cookie, credential};
use crate::models::{ApiKeyCreateIn, ApiKeyCreateOut, ApiKeyListOut, ApiKeyOut, MeOut};
use crate::oidc::s256;
use crate::routes::access::{Api, Need};
use crate::routes::account::set_cookie;
use crate::store::{ApiKeyRecord, Carries, token_urlsafe};

/// Where IAM sends a login back to.
pub const CALLBACK_PATH: &str = "/auth/callback";
/// The cookie holding what a login on its way needs on the way back.
pub const LOGIN_COOKIE: &str = "uz_login";
/// How long a login may take at IAM.
const LOGIN_MINUTES: i64 = 15;
/// How long a browser's session lasts.
pub const SESSION_DAYS: i64 = 30;

pub fn routes(api: Api) -> Api {
    api.get("/auth/login", Need::Public, login)
        .get(CALLBACK_PATH, Need::Public, callback)
        .get("/auth/membership", Need::Public, membership)
        .get("/auth/account", Need::Public, account)
        .get("/auth/me", Need::SignedIn, me)
        .post("/auth/logout", Need::SignedIn, logout)
        .post("/auth/api-keys", "api_keys.manage", create_api_key)
        .get("/auth/api-keys", "api_keys.manage", list_api_keys)
        .delete("/auth/api-keys/{key_id}", "api_keys.manage", revoke_api_key)
}

/// Where IAM sends this API's logins back to.
fn redirect_uri(settings: &Settings) -> String {
    format!("{}{CALLBACK_PATH}", settings.public_url)
}

/// `next` when it's a path on the console, else its account page: a
/// login never sends anyone elsewhere.
fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(next)
            if next.starts_with('/') && !next.starts_with("//") && !next.starts_with("/\\") =>
        {
            next.to_string()
        }
        _ => "/account".to_string(),
    }
}

#[derive(Deserialize, Default)]
struct LoginIn {
    next: Option<String>,
    /// The console's "Sign up": IAM's sign up page first.
    signup: Option<String>,
    /// A passkey touch at IAM, for a session with the staff permissions
    /// (#186).
    passkey: Option<String>,
}

/// Step one: off to IAM, with what the way back needs in a cookie.
async fn login(State(app): State<Arc<App>>, Query(q): Query<LoginIn>) -> Response {
    let (state, verifier, nonce) = (token_urlsafe(), token_urlsafe(), token_urlsafe());
    let next = URL_SAFE_NO_PAD.encode(safe_next(q.next.as_deref()));
    let started = set_cookie(
        &app.settings,
        LOGIN_COOKIE,
        &format!("{state}.{verifier}.{nonce}.{next}"),
        CALLBACK_PATH,
        LOGIN_MINUTES * 60,
        "Lax",
        false,
    );
    let to = app.identity.authorize_url(
        &redirect_uri(&app.settings),
        &state,
        &s256(&verifier),
        &nonce,
        q.signup.is_some(),
        q.passkey.is_some(),
    );
    ([(header::SET_COOKIE, started)], Redirect::to(&to)).into_response()
}

#[derive(Deserialize, Default)]
struct AccountIn {
    page: Option<String>,
}

/// The console's account page: off to the account at IAM, where people
/// see and download what's kept on them (`page` unset), or delete it
/// (`page=delete`), on their own (#209).
async fn account(State(app): State<Arc<App>>, Query(q): Query<AccountIn>) -> Response {
    let path = match q.page.as_deref() {
        Some("delete") => "/delete",
        _ => "/",
    };
    Redirect::to(&app.identity.page_url(path)).into_response()
}

#[derive(Deserialize, Default)]
struct MembershipIn {
    next: Option<String>,
}

/// The console's "Upgrade" and "Become a member": off to the membership
/// page at IAM (clusterlean.com's, where people pay), and back to `next`,
/// a path on the console.
async fn membership(State(app): State<Arc<App>>, Query(q): Query<MembershipIn>) -> Response {
    let back = format!(
        "{}{}",
        app.settings.console_url,
        safe_next(q.next.as_deref())
    );
    Redirect::to(&app.identity.membership_url(&back)).into_response()
}

#[derive(Deserialize, Default)]
struct CallbackIn {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Step two: IAM's code, swapped and checked, becomes a session.
async fn callback(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(q): Query<CallbackIn>,
) -> AppResult<Response> {
    let settings = &app.settings;
    let clear = set_cookie(settings, LOGIN_COOKIE, "", CALLBACK_PATH, 0, "Lax", false);
    let failed = |why: &str| {
        let text = format!(
            "We couldn't log you in: {why}\n\nTry again: {}/login\n",
            settings.console_url
        );
        (
            StatusCode::BAD_REQUEST,
            [(header::SET_COOKIE, clear.clone())],
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            text,
        )
            .into_response()
    };
    let started = cookie(&headers, LOGIN_COOKIE).unwrap_or_default();
    let parts: Vec<&str> = started.split('.').collect();
    let [state, verifier, nonce, next] = parts[..] else {
        return Ok(failed(
            "that login took too long, or began in another browser.",
        ));
    };
    if q.state.as_deref() != Some(state) {
        return Ok(failed("that login began in another tab or browser."));
    }
    if let Some(error) = &q.error {
        let why = q.error_description.as_deref().unwrap_or(error);
        return Ok(failed(&format!("{why}.")));
    }
    let code = q.code.as_deref().unwrap_or_default();
    let Some(who) = app
        .identity
        .exchange(&app.store, code, verifier, &redirect_uri(settings), nonce)
        .await?
    else {
        return Ok(failed(&format!(
            "{} didn't vouch for that login.",
            settings
                .iam_url
                .split("://")
                .nth(1)
                .unwrap_or(&settings.iam_url)
        )));
    };
    app.store
        .mirror(&who.id, who.email.as_deref(), who.username.as_deref())
        .await?;
    // What they hold is read afresh: a login may have started a trial.
    app.identity.forget(&who.id);
    let expires = Utc::now() + chrono::Duration::days(SESSION_DAYS);
    let session = app
        .store
        .issue_session(&who.id, expires, who.touched_at)
        .await?;
    let session = set_cookie(
        settings,
        SESSION_COOKIE,
        &session,
        "/",
        SESSION_DAYS * 24 * 3600,
        "Lax",
        true,
    );
    let next = URL_SAFE_NO_PAD
        .decode(next)
        .ok()
        .and_then(|n| String::from_utf8(n).ok());
    let to = format!("{}{}", settings.console_url, safe_next(next.as_deref()));
    Ok((
        AppendHeaders([(header::SET_COOKIE, clear), (header::SET_COOKIE, session)]),
        Redirect::to(&to),
    )
        .into_response())
}

async fn me(Client(client, _): Client) -> Json<MeOut> {
    Json(MeOut {
        email: client.email,
        username: client.username,
        created_at: client.created_at,
    })
}

/// Revoke the caller's key, from the header or the session cookie, and
/// clear the cookie. `next` is where the browser ends its session at IAM
/// too, and comes back to the console.
async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> AppResult<Response> {
    if let Some(api_key) = credential(&headers) {
        app.store.revoke_api_key(&api_key).await?;
    }
    let clear = set_cookie(&app.settings, SESSION_COOKIE, "", "/", 0, "Lax", true);
    let back = format!("{}/", app.settings.console_url);
    Ok((
        [(header::SET_COOKIE, clear)],
        Json(json!({"next": app.identity.logout_url(&back)})),
    )
        .into_response())
}

/// A key for the environment the call is about, carrying the permissions
/// asked for, each one the caller has now:
/// with a key, that's what the key may do, so a key never makes one that
/// can do more than itself.
async fn create_api_key(
    State(app): State<Arc<App>>,
    caller: Client,
    JsonBody(payload): JsonBody<ApiKeyCreateIn>,
) -> AppResult<Json<ApiKeyCreateOut>> {
    let permissions = chosen(&caller, &payload.permissions)?;
    if let Some(at) = payload.expires_at
        && at <= Utc::now()
    {
        return Err(AppError::invalid(
            &["body", "expires_at"],
            "The key would have run out already; pick a time ahead.",
        ));
    }
    let Client(client, _) = caller;
    let api_key = app
        .store
        .issue_api_key(
            &client.user_id,
            &client.environment,
            &payload.label,
            &permissions,
            payload.expires_at,
        )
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
        permissions: permissions.into_iter().collect(),
        expires_at: created.expires_at,
        environment: client.environment.to_string(),
    }))
}

/// The permissions asked for a key: a 422 for none or a name lib/iam
/// doesn't know, a 403 naming the first the caller hasn't got.
fn chosen(caller: &Client, asked: &[String]) -> AppResult<iam::Permissions> {
    if asked.is_empty() {
        return Err(AppError::invalid(
            &["body", "permissions"],
            "Pick what the key may do: one permission at least.",
        ));
    }
    let mut permissions = iam::Permissions::new();
    for name in asked {
        let Some(permission) = iam::permission(name) else {
            return Err(AppError::invalid(
                &["body", "permissions"],
                format!("There's no permission {name}."),
            ));
        };
        // A key is a bearer secret with no touch behind it, so it never
        // carries what only staff do (#186).
        if iam::staff_only(permission.name) {
            return Err(AppError::invalid(
                &["body", "permissions"],
                format!(
                    "An API key can't carry {name}: staff powers need a passkey touch, which a \
                     key hasn't got."
                ),
            ));
        }
        caller.require(permission.name)?;
        permissions.insert(permission.name.to_string());
    }
    Ok(permissions)
}

/// The caller's keys in the environment the call is about.
async fn keys_there(app: &App, client: &ApiKeyRecord) -> AppResult<Vec<ApiKeyRecord>> {
    let mut keys = app.store.list_api_keys(&client.user_id).await?;
    keys.retain(|key| key.only_in == Some(client.environment));
    Ok(keys)
}

async fn list_api_keys(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
) -> AppResult<Json<ApiKeyListOut>> {
    let keys = keys_there(&app, &client).await?;
    Ok(Json(ApiKeyListOut {
        api_keys: keys
            .into_iter()
            .map(|key| ApiKeyOut {
                id: key.id,
                label: key.label,
                created_at: key.created_at,
                last_used_at: key.last_used_at,
                permissions: match key.carries {
                    Carries::All => Vec::new(),
                    Carries::Only(chosen) => chosen.into_iter().collect(),
                },
                expires_at: key.expires_at,
                legacy: key.legacy,
                environment: client.environment.to_string(),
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
    let there = keys_there(&app, &client).await?;
    if !there.iter().any(|key| key.id == key_id)
        || !app
            .store
            .revoke_api_key_for_user(&client.user_id, &key_id)
            .await?
    {
        return Err(AppError::not_found("API key not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use serde_json::{Value, json};

    use super::*;
    use crate::testing::{self, Answer, Browser};

    async fn call(
        app: &Arc<App>,
        method: &str,
        path: &str,
        key: &str,
        body: Option<Value>,
    ) -> Answer {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("x-api-key", key);
        let body = match body {
            Some(json) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        testing::request_app(app, request.body(body).unwrap()).await
    }

    /// Logging in goes to IAM and back: the way back has to be the one
    /// this browser set out on, `next` stays on the console, and logging
    /// out says where IAM's session ends too.
    #[tokio::test]
    async fn logging_in_and_out_through_iam() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let ada = testing::member(&app.store, "ada@example.com").await;
        let mut browser = Browser::new(app);
        let started = browser
            .get("/auth/login?next=https%3A%2F%2Fevil.example&signup")
            .await;
        assert!(started.status.is_redirection());
        assert!(started.cookie(LOGIN_COOKIE).is_some());
        let to = url::Url::parse(started.headers[header::LOCATION].to_str().unwrap()).unwrap();
        assert_eq!(to.host_str(), Some("iam.test"));
        let q: std::collections::HashMap<String, String> = to.query_pairs().into_owned().collect();
        assert_eq!(q["redirect_uri"], "http://localhost:8000/auth/callback");
        assert_eq!(q["client_id"], "uzcode-console");
        assert_eq!(q["prompt"], "create");
        let state = &q["state"];

        // Another browser can't finish it, nor can a code without a state.
        let mut other = Browser::new(app);
        let refused = other
            .get(&format!("/auth/callback?code={ada}&state={state}"))
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
        assert_eq!(other.get("/account").await.body["user"], Value::Null);

        let done = browser
            .get(&format!("/auth/callback?code={ada}&state={state}"))
            .await;
        assert!(done.status.is_redirection(), "{}", done.status);
        // Not off to another site.
        assert_eq!(
            done.headers[header::LOCATION],
            "http://localhost:8080/account"
        );
        assert!(done.cookie(SESSION_COOKIE).is_some());
        let me = browser.get("/account").await.body;
        assert_eq!(me["user"]["email"], "ada@example.com");
        assert_eq!(me["user"]["id"], ada.to_string());
        assert_eq!(me["membership"]["state"], "waived", "{me}");
        // The way back works once.
        let again = browser
            .get(&format!("/auth/callback?code={ada}&state={state}"))
            .await;
        assert_eq!(again.status, StatusCode::BAD_REQUEST);

        // A code IAM won't swap, or IAM saying no, logs nobody in.
        for back in [
            "code=not-a-code".to_string(),
            "error=access_denied&error_description=Nope".to_string(),
        ] {
            let mut bob = Browser::new(app);
            let started = bob.get("/auth/login").await;
            let to = url::Url::parse(started.headers[header::LOCATION].to_str().unwrap()).unwrap();
            let state = to.query_pairs().find(|(k, _)| k == "state").unwrap().1;
            let answer = bob
                .get(&format!("/auth/callback?{back}&state={state}"))
                .await;
            assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{back}");
            assert_eq!(bob.get("/account").await.body["user"], Value::Null);
        }

        let out = browser.post("/auth/logout", json!({})).await;
        assert_eq!(out.status, StatusCode::OK, "{}", out.body);
        assert_eq!(
            out.body["next"],
            "http://iam.test/oauth/logout?client_id=uzcode-console\
             &post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8080%2F"
        );
        assert_eq!(browser.get("/account").await.body["user"], Value::Null);

        // "Upgrade" goes to the membership page at IAM, and back to a page
        // of the console only.
        for (next, back) in [
            ("/account", "http%3A%2F%2Flocalhost%3A8080%2Faccount"),
            (
                "https://evil.example/",
                "http%3A%2F%2Flocalhost%3A8080%2Faccount",
            ),
            ("/pricing", "http%3A%2F%2Flocalhost%3A8080%2Fpricing"),
        ] {
            let next: String = url::form_urlencoded::byte_serialize(next.as_bytes()).collect();
            let off = browser.get(&format!("/auth/membership?next={next}")).await;
            assert!(off.status.is_redirection(), "{}", off.status);
            assert_eq!(
                off.headers[header::LOCATION],
                format!("http://iam.test/membership?next={back}").as_str()
            );
        }

        // "Your data" and "Delete your account" go to IAM's pages.
        for (page, at) in [
            ("", "http://iam.test/"),
            ("?page=delete", "http://iam.test/delete"),
            ("?page=elsewhere", "http://iam.test/"),
        ] {
            let off = browser.get(&format!("/auth/account{page}")).await;
            assert!(off.status.is_redirection(), "{}", off.status);
            assert_eq!(off.headers[header::LOCATION], at);
        }
    }

    /// An access token IAM made out to us does what it carries, and no
    /// token from elsewhere does anything.
    #[tokio::test]
    async fn an_iam_access_token_does_what_it_carries() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let ada = testing::member(&app.store, "ada@example.com").await;
        let token = |key: &str, sub: uuid::Uuid| {
            crate::oidc::Keys::new(key).sign(&json!({
                "iss": "http://iam.test", "sub": sub.to_string(), "aud": "uzcode-console",
                "token_use": "access", "permissions": ["hosts.list"],
                "exp": Utc::now().timestamp() + 600,
            }))
        };
        let get = |path: &'static str, token: String| {
            let app = app.clone();
            async move {
                testing::request_app(
                    &app,
                    Request::get(path)
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
            }
        };
        let iam = crate::identity::LOCAL_SECRET;
        let hosts = get("/hosts", token(iam, ada)).await;
        assert_eq!(hosts.status, StatusCode::OK, "{}", hosts.body);
        let servers = get("/servers", token(iam, ada)).await;
        assert_eq!(servers.status, StatusCode::FORBIDDEN);
        assert_eq!(servers.body["missing"], "servers.list");
        let me = get("/account", token(iam, ada)).await;
        assert_eq!(me.body["user"]["email"], "ada@example.com");
        assert_eq!(me.body["permissions"], json!(["hosts.list"]));
        let forged = get("/hosts", token("not IAM's", ada)).await;
        assert_eq!(forged.status, StatusCode::UNAUTHORIZED);
        // Someone IAM doesn't have.
        let nobody = get("/hosts", token(iam, uuid::Uuid::new_v4())).await;
        assert_eq!(nobody.status, StatusCode::UNAUTHORIZED);
    }

    /// A key made with `hosts.enroll` alone enrolls a host, and gets a 403
    /// naming what it wasn't given anywhere else.
    #[tokio::test]
    async fn a_key_does_what_it_was_given() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let user = testing::member(&app.store, "ada@example.com").await;
        let session = testing::session(&app.store, &user).await;
        let made = call(
            app,
            "POST",
            "/auth/api-keys",
            &session,
            Some(json!({"label": "edge", "permissions": ["hosts.enroll"]})),
        )
        .await;
        assert_eq!(made.status, StatusCode::OK, "{}", made.body);
        assert_eq!(made.body["permissions"], json!(["hosts.enroll"]));
        assert_eq!(made.body["expires_at"], Value::Null);
        let key = made.body["api_key"].as_str().unwrap();

        let enrolled = call(app, "POST", "/hosts/enrollments", key, None).await;
        assert_eq!(enrolled.status, StatusCode::OK, "{}", enrolled.body);
        let registered = testing::request_app(
            app,
            Request::builder()
                .method("POST")
                .uri("/hosts/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"token": enrolled.body["token"], "name": "edge", "machine_id": "m1"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(registered.status, StatusCode::OK, "{}", registered.body);

        for (method, path, permission) in [
            ("GET", "/servers", "servers.list"),
            ("GET", "/hosts", "hosts.list"),
            ("GET", "/auth/api-keys", "api_keys.manage"),
        ] {
            let refused = call(app, method, path, key, None).await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(refused.body["missing"], permission, "{path}");
            let detail = refused.body["detail"].as_str().unwrap();
            assert!(detail.contains("API key"), "{detail}");
        }
        // The same user's session sees them.
        let servers = call(app, "GET", "/servers", &session, None).await;
        assert_eq!(servers.status, StatusCode::OK, "{}", servers.body);

        // What the key may do, as /account says it.
        let account = call(app, "GET", "/account", key, None).await;
        assert_eq!(account.body["permissions"], json!(["hosts.enroll"]));
        let account = call(app, "GET", "/account", &session, None).await;
        let all = account.body["permissions"].as_array().unwrap();
        assert!(all.len() > 10, "{all:?}");

        // Listed with what it carries; the session isn't listed.
        let listed = call(app, "GET", "/auth/api-keys", &session, None).await;
        let keys = listed.body["api_keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1, "{keys:?}");
        assert_eq!(keys[0]["label"], "edge");
        assert_eq!(keys[0]["permissions"], json!(["hosts.enroll"]));
        assert_eq!(keys[0]["legacy"], false);
    }

    /// A key is never asked for more than its maker has, and never for
    /// what only staff do (it has no passkey touch behind it, #186); a key
    /// can't make one that does more than itself.
    #[tokio::test]
    async fn a_key_gets_no_more_than_its_maker_has() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let user = testing::member(&app.store, "bob@example.com").await;
        let session = testing::session(&app.store, &user).await;
        let ask = |permissions: Value| json!({"label": "x", "permissions": permissions});

        let refused = call(
            app,
            "POST",
            "/auth/api-keys",
            &session,
            Some(ask(json!(["hosts.list", "catalog.sync"]))),
        )
        .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            refused.body
        );
        let staff = testing::user(&app.store, "staff@example.com").await;
        let pool = app.store.pool_for_user(&staff).await.unwrap();
        iam::join_group(&pool, &staff, "staff", "test")
            .await
            .unwrap();
        let touched = testing::touched_session(&app.store, &staff).await;
        let refused = call(
            app,
            "POST",
            "/auth/api-keys",
            &touched,
            Some(ask(json!(["iam.manage"]))),
        )
        .await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            refused.body
        );
        let refused = call(
            app,
            "POST",
            "/auth/api-keys",
            &session,
            Some(ask(json!(["hosts.list", "login.forgejo"]))),
        )
        .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
        assert_eq!(refused.body["missing"], "login.forgejo");

        for wrong in [json!([]), json!(["hosts.everything"])] {
            let answer = call(app, "POST", "/auth/api-keys", &session, Some(ask(wrong))).await;
            assert_eq!(
                answer.status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{}",
                answer.body
            );
        }
        let no_permissions = call(
            app,
            "POST",
            "/auth/api-keys",
            &session,
            Some(json!({"label": "x"})),
        )
        .await;
        assert_eq!(no_permissions.status, StatusCode::UNPROCESSABLE_ENTITY);
        let past = call(
            app,
            "POST",
            "/auth/api-keys",
            &session,
            Some(json!({"permissions": ["hosts.list"], "expires_at": "2020-01-01T00:00:00Z"})),
        )
        .await;
        assert_eq!(past.status, StatusCode::UNPROCESSABLE_ENTITY);

        let manager = testing::key(&app.store, &user, &["api_keys.manage", "hosts.list"]).await;
        let refused = call(
            app,
            "POST",
            "/auth/api-keys",
            &manager,
            Some(ask(json!(["hosts.enroll"]))),
        )
        .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.body["missing"], "hosts.enroll");
        let made = call(
            app,
            "POST",
            "/auth/api-keys",
            &manager,
            Some(ask(json!(["hosts.list"]))),
        )
        .await;
        assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    }

    /// A key does what it was given and its owner still has, whichever is
    /// less: made in the trial, it stops when the trial does, and comes
    /// back with a membership. A key with an end stops there.
    #[tokio::test]
    async fn a_key_stops_with_its_owner_or_its_end() {
        let Some(t) = testing::app(|_| {}).await else {
            return;
        };
        let app = &t.app;
        let user = testing::member(&app.store, "cy@example.com").await;
        let key = testing::key(&app.store, &user, &["hosts.list"]).await;
        assert_eq!(
            call(app, "GET", "/hosts", &key, None).await.status,
            StatusCode::OK
        );
        testing::lapse(&app.store, &user, Utc::now() - chrono::Duration::days(1)).await;
        let refused = call(app, "GET", "/hosts", &key, None).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.body["missing"], "hosts.list");
        let detail = refused.body["detail"].as_str().unwrap();
        assert!(detail.contains("your account"), "{detail}");
        testing::grant(&app.store, &user, "member").await;
        assert_eq!(
            call(app, "GET", "/hosts", &key, None).await.status,
            StatusCode::OK
        );

        let session = testing::session(&app.store, &user).await;
        let soon = Utc::now() + chrono::Duration::hours(1);
        let made = call(
            app,
            "POST",
            "/auth/api-keys",
            &session,
            Some(json!({"permissions": ["hosts.list"], "expires_at": soon.to_rfc3339()})),
        )
        .await;
        assert_eq!(made.status, StatusCode::OK, "{}", made.body);
        let ending = made.body["api_key"].as_str().unwrap();
        assert!(made.body["expires_at"].as_f64().is_some());
        assert_eq!(
            call(app, "GET", "/hosts", ending, None).await.status,
            StatusCode::OK
        );
        let keys = app
            .store
            .pool_for_key(crate::schema::API_KEYS, made.body["id"].as_str().unwrap())
            .await
            .unwrap();
        sqlx::query(
            "UPDATE api_keys SET expires_at = now() - interval '1 second' WHERE key_hash = $1",
        )
        .bind(made.body["id"].as_str().unwrap())
        .execute(&keys)
        .await
        .unwrap();
        assert_eq!(
            call(app, "GET", "/hosts", ending, None).await.status,
            StatusCode::UNAUTHORIZED
        );
        let listed = call(app, "GET", "/auth/api-keys", &session, None).await;
        assert_eq!(listed.body["api_keys"].as_array().unwrap().len(), 1);
    }
}
