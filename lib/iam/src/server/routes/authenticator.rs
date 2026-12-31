// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The authenticator app (`server/authenticator.rs`, #300): the rest of a
//! login, sign up or reset once the password or the mailed code was right,
//! and the app on the account's page.
//!
//! What isn't done yet answers 202 and says what it takes: `{"code": true}`
//! a mailed code (`/auth/email/verify`), `{"app": true}` the app's code,
//! `{"setup": true}` an app to be set up. The cookie `iam_step` holds the
//! token of the last two; it's no session. Each code is the app's or a
//! recovery code.
//!
//! - `POST /auth/app/verify` `{"code"}`: the app's code of a login or reset.
//! - `POST /auth/app/setup`, `POST /auth/app/confirm` `{"code"}`: a login
//!   that sets up the account's first app: its secret and QR code, then a
//!   first code of it. That turns it on, answers the recovery codes, once,
//!   and logs in.
//! - `POST /account/app/setup` `{"code"}`, `POST /account/app/confirm`
//!   `{"code"}`: the same from the account's page. Another app takes a code
//!   of the one there is; the first takes a fresh login.
//! - `POST /account/app/recovery-codes` `{"code"}`: ten new ones.
//! - `POST /account/app/mail-code` `{"code", "on"}`: a mailed code at login
//!   as an extra step, or not.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::account::{caller_address, challenge, fail, own_pages};
use super::{Caller, JsonBody, SESSION_COOKIE, cookie, set_cookie, sweep_now_and_then};
use crate::server::accounts::{self, Pending, Purpose};
use crate::server::authenticator::{
    self, Finished, Keys, Next, Notice, Progress, Step, Tried, next,
};
use crate::server::error::{AppError, AppResult};
use crate::server::store::SESSION_DAYS;
use crate::server::{App, held};

/// The cookie holding the token of a login or reset that isn't done.
pub const STEP_COOKIE: &str = "iam_step";
const STEP_PATH: &str = "/auth/app";

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/auth/app/verify", post(verify))
        .route("/auth/app/setup", post(login_setup))
        .route("/auth/app/confirm", post(login_confirm))
        .route("/account/app/setup", post(account_setup))
        .route("/account/app/confirm", post(account_confirm))
        .route("/account/app/recovery-codes", post(recovery_codes))
        .route("/account/app/mail-code", post(mail_code))
}

fn keys(app: &App) -> Keys {
    Keys::new(&app.settings.secret_key)
}

fn clear_step(app: &App) -> header::HeaderValue {
    set_cookie(&app.settings, STEP_COOKIE, "", STEP_PATH, 0, "Strict")
}

/// The next step of `p`: a code to mail, one to ask for, an app to set up,
/// or the session once it's all there.
pub async fn go_on(app: &App, headers: &HeaderMap, p: Progress) -> AppResult<Response> {
    let standing = app.store.standing(&p.user_id).await?;
    let (step, says) = match next(&p, standing, app.settings.app_required) {
        Next::LetIn => return let_in(app, headers, &p, None).await,
        Next::Refused => return Err(refused(&p)),
        Next::MailedCode => {
            let pending = Pending {
                purpose: p.purpose,
                email: p.email,
                user_id: Some(p.user_id),
                password_hash: p.password_hash,
                username: None,
                app: p.app,
            };
            return challenge(app, pending).await;
        }
        Next::AppCode => (Step::App, "app"),
        Next::SetUp => (Step::SetUp, "setup"),
    };
    let token = app.store.start_step(step, &p).await?;
    let cookie = set_cookie(
        &app.settings,
        STEP_COOKIE,
        &token,
        STEP_PATH,
        step.minutes() * 60,
        "Strict",
    );
    Ok((
        StatusCode::ACCEPTED,
        [(header::SET_COOKIE, cookie)],
        Json(json!({says: true, "email": p.email})),
    )
        .into_response())
}

/// A reset that would open a guarded account with its mailbox alone.
fn refused(p: &Progress) -> AppError {
    tracing::warn!(target: iam::AUDIT, who = %p.email, user = %p.user_id,
        "a reset refused: the account holds staff powers and has no authenticator app");
    fail(
        StatusCode::FORBIDDEN,
        "This account holds staff powers and has no authenticator app yet, so a mailed code \
         isn't enough to set a new password. Nothing was changed: log in with the password you \
         have, or ask who runs this IAM to let you back in.",
    )
}

/// Everything was right: a reset's new password is set, and the browser
/// gets its session. `codes` are the recovery codes of an app just set up.
async fn let_in(
    app: &App,
    headers: &HeaderMap,
    p: &Progress,
    codes: Option<Vec<String>>,
) -> AppResult<Response> {
    if let (Purpose::Reset, Some(hash)) = (p.purpose, &p.password_hash) {
        app.store.set_password(&p.user_id, hash).await?;
    }
    let key = accounts::login_key(&p.email, caller_address(headers));
    app.limits.login.clear(&key);
    app.limits.login_email.clear(&p.email);
    sweep_now_and_then(app).await;
    let session = app.store.issue_session(&p.user_id).await?;
    let session = set_cookie(
        &app.settings,
        SESSION_COOKIE,
        &session,
        "/",
        SESSION_DAYS * 24 * 3600,
        "Lax",
    );
    let status = if p.purpose == Purpose::Signup {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let mut body = json!({"email": p.email});
    if let Some(codes) = codes {
        body["recovery_codes"] = json!(codes);
    }
    let mut response = (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response();
    for cookie in [clear_step(app), session] {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    Ok(response)
}

/// Mails `email` what changed on their account, without keeping the caller
/// waiting for it: what they did is done, and the answer may be the only
/// time they see their recovery codes.
fn tell(app: &App, email: &str, what: Notice) {
    let (subject, text) =
        authenticator::notice(what, &app.settings.brand, &app.settings.public_url);
    let (mailer, email) = (app.mailer.clone(), email.to_string());
    tokio::spawn(async move {
        if let Err(err) = mailer.send(&email, &subject, &text).await {
            tracing::error!("telling {email} of a change to their account: {err:#}");
        }
    });
}

/// Uses up `code`, the app's or a recovery code, or says why it can't.
async fn take_code(app: &App, user_id: &Uuid, email: &str, code: &str) -> AppResult<()> {
    let wrong = |message: &str| Err(fail(StatusCode::UNAUTHORIZED, message));
    let tried = app
        .store
        .try_code(&keys(app), user_id, code, Utc::now())
        .await?;
    match tried {
        Tried::App => Ok(()),
        Tried::Recovery { left } => {
            tracing::info!(target: iam::AUDIT, who = %email, user = %user_id, left,
                "recovery code used");
            tell(app, email, Notice::RecoveryCode { left });
            Ok(())
        }
        Tried::Wrong => wrong("That code isn't right. Look at your authenticator app again."),
        Tried::Used => wrong(
            "That code was used already, and each works once. Wait for your app to show the next \
             one.",
        ),
        Tried::Locked => {
            tracing::warn!(target: iam::AUDIT, who = %email, user = %user_id,
                "too many wrong authenticator codes");
            Err(fail(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many wrong codes. Take a break and try again in an hour.",
            ))
        }
        Tried::NoApp => Err(fail(
            StatusCode::CONFLICT,
            "Your account has no authenticator app now. Log in again to set one up.",
        )),
    }
}

#[derive(Deserialize, Default)]
struct CodeIn {
    #[serde(default)]
    code: String,
}

/// The 410 for a login that ran out, and its cookie gone.
fn gone(app: &App) -> Response {
    let gone = fail(
        StatusCode::GONE,
        "That took too long, or too many tries. Please start again.",
    );
    ([(header::SET_COOKIE, clear_step(app))], gone).into_response()
}

/// The app's code of a login or a reset.
async fn verify(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    JsonBody(body): JsonBody<CodeIn>,
) -> AppResult<Response> {
    let token = cookie(&headers, STEP_COOKIE).unwrap_or_default();
    let Some(p) = app.store.step(Step::App, &token).await? else {
        return Ok(gone(&app));
    };
    take_code(&app, &p.user_id, &p.email, &body.code).await?;
    // Only one request gets to use it.
    if !app.store.end_step(&token).await? {
        return Ok(gone(&app));
    }
    go_on(&app, &headers, Progress { app: true, ..p }).await
}

/// Begins a setup for the holder of `token`, and shows its secret.
async fn begin(
    app: &App,
    user_id: &Uuid,
    email: &str,
    token: &str,
    replaces: bool,
) -> AppResult<Response> {
    let secret = app
        .store
        .start_setup(&keys(app), user_id, token, replaces)
        .await?;
    let shown = authenticator::shown(&secret, email, &app.settings.brand)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(shown)).into_response())
}

/// Turns on the app that the holder of `token` was setting up, tells its
/// owner, and gives back the recovery codes.
async fn finish(
    app: &App,
    user_id: &Uuid,
    email: &str,
    token: &str,
    code: &str,
) -> AppResult<Vec<String>> {
    let done = app
        .store
        .finish_setup(&keys(app), user_id, token, code, Utc::now())
        .await?;
    match done {
        Finished::Done { codes, replaced } => {
            tracing::info!(target: iam::AUDIT, who = %email, user = %user_id, replaced,
                "authenticator app set up");
            let what = if replaced {
                Notice::Replaced
            } else {
                Notice::SetUp
            };
            tell(app, email, what);
            Ok(codes)
        }
        Finished::Wrong => Err(fail(
            StatusCode::UNAUTHORIZED,
            "That code isn't right. Type the one your app shows now; if it keeps being wrong, \
             check your phone's clock.",
        )),
        Finished::Gone => Err(fail(
            StatusCode::GONE,
            "That took too long, or was begun again elsewhere. Please start again.",
        )),
        Finished::Changed => Err(fail(
            StatusCode::CONFLICT,
            "Your account's authenticator app changed meanwhile. Log in again.",
        )),
    }
}

/// The app a login has to set up.
async fn login_setup(State(app): State<Arc<App>>, headers: HeaderMap) -> AppResult<Response> {
    let token = cookie(&headers, STEP_COOKIE).unwrap_or_default();
    let Some(p) = app.store.step(Step::SetUp, &token).await? else {
        return Ok(gone(&app));
    };
    begin(&app, &p.user_id, &p.email, &token, false).await
}

/// Its first code, which logs in.
async fn login_confirm(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    JsonBody(body): JsonBody<CodeIn>,
) -> AppResult<Response> {
    let token = cookie(&headers, STEP_COOKIE).unwrap_or_default();
    let Some(p) = app.store.step(Step::SetUp, &token).await? else {
        return Ok(gone(&app));
    };
    // Asked again: it may have been given staff powers since the reset.
    if p.purpose == Purpose::Reset && app.store.standing(&p.user_id).await?.guarded {
        return Err(refused(&p));
    }
    let codes = finish(&app, &p.user_id, &p.email, &token, &body.code).await?;
    let_in(&app, &headers, &p, Some(codes)).await
}

/// An app from the account's page: another one takes a code of the one
/// there is. The first takes a login made just now, as whoever finds a
/// browser logged in mustn't put their own app on the account.
async fn account_setup(
    State(app): State<Arc<App>>,
    caller: Caller,
    JsonBody(body): JsonBody<CodeIn>,
) -> AppResult<Response> {
    let token = own_pages(&caller)?;
    let who = &caller.0;
    let replaces = app.store.authenticator(&who.id).await?.is_some();
    if replaces {
        take_code(&app, &who.id, &who.email, &body.code).await?;
    } else if !held::fresh(app.store.session_started(token).await?, Utc::now()) {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({
                "detail": format!(
                    "Setting up your authenticator app needs a fresh login: log in again, then \
                     set it up within {} minutes.",
                    held::FRESH_MINUTES
                ),
                "fresh": false,
            })),
        )
            .into_response());
    }
    begin(&app, &who.id, &who.email, token, replaces).await
}

/// The answer that shows recovery codes, the once.
fn show_codes(codes: &[String]) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"recovery_codes": codes})),
    )
        .into_response()
}

async fn account_confirm(
    State(app): State<Arc<App>>,
    caller: Caller,
    JsonBody(body): JsonBody<CodeIn>,
) -> AppResult<Response> {
    let token = own_pages(&caller)?;
    let who = &caller.0;
    let codes = finish(&app, &who.id, &who.email, token, &body.code).await?;
    Ok(show_codes(&codes))
}

async fn recovery_codes(
    State(app): State<Arc<App>>,
    caller: Caller,
    JsonBody(body): JsonBody<CodeIn>,
) -> AppResult<Response> {
    own_pages(&caller)?;
    let who = &caller.0;
    take_code(&app, &who.id, &who.email, &body.code).await?;
    let codes = app.store.new_recovery_codes(&keys(&app), &who.id).await?;
    tracing::info!(target: iam::AUDIT, who = %who.email, user = %who.id, "new recovery codes");
    Ok(show_codes(&codes))
}

#[derive(Deserialize)]
struct MailCodeIn {
    #[serde(default)]
    code: String,
    on: bool,
}

async fn mail_code(
    State(app): State<Arc<App>>,
    caller: Caller,
    JsonBody(body): JsonBody<MailCodeIn>,
) -> AppResult<Json<Value>> {
    own_pages(&caller)?;
    let who = &caller.0;
    take_code(&app, &who.id, &who.email, &body.code).await?;
    app.store.set_mail_code(&who.id, body.on).await?;
    tracing::info!(target: iam::AUDIT, who = %who.email, user = %who.id, on = body.on,
        "mailed code at login");
    Ok(Json(json!({"mail_code": body.on})))
}
