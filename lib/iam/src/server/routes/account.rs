// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The account: sign up, log in and a forgotten password, as far as the
//! email, the password and the mailed code go (the authenticator app is
//! `authenticator.rs`'s); who's looking and what's held on them, as one
//! file to download too; a username; log out; and deleting it all.
//!
//! A sign up makes an identity that holds nothing: no trial, no role, no
//! group. What it may do anywhere is given to it (ADR-0003).

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::authenticator::go_on;
use super::{Caller, JsonBody, MaybeCaller, SESSION_COOKIE, cookie, set_cookie};
use crate::server::accounts::{
    self, CODE_MINUTES, Checked, Created, Pending, Picked, Purpose, normalize_email,
    normalize_username, signup_problem, username_problem,
};
use crate::server::authenticator::Progress;
use crate::server::error::{AppError, AppResult};
use crate::server::{App, billing, captcha, first_owner, held};

/// The cookie holding the token of the code waiting to be typed in.
pub const OTP_COOKIE: &str = "iam_otp";
pub const VERIFY_PATH: &str = "/auth/email/verify";

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/account", get(account))
        .route("/account/username", post(pick_username))
        .route("/account/export", get(export))
        .route("/account/delete", post(delete_account))
        .route("/auth/challenge", get(bot_check))
        .route("/auth/email/signup", post(signup))
        .route("/auth/email/login", post(login))
        .route("/auth/email/reset", post(reset))
        .route(VERIFY_PATH, post(verify))
        .route("/auth/logout", post(logout))
}

pub(super) fn fail(status: StatusCode, message: &str) -> AppError {
    AppError::new(status, message)
}

const ON_OUR_SIDE: &str = "Something went wrong on our side. Please try again in a moment.";
const USERNAME_TAKEN: &str = "That username is taken. Try another.";

/// Who's looking, their membership and what they may do, and what else
/// IAM holds on them: passkeys, grants, sessions and the sites they're
/// logged in to (`held.rs`).
async fn account(
    State(app): State<Arc<App>>,
    MaybeCaller(caller): MaybeCaller,
) -> AppResult<Response> {
    // Whether paying works here; without it the membership page says how
    // to ask for a membership instead.
    let billing = app.settings.stripe.is_some();
    let body = match caller {
        None => json!({
            "user": null, "membership": null, "permissions": [], "billing": billing,
            "subscription": null, "subscribed": false,
        }),
        Some(caller) => {
            let who = &caller.0;
            let grants = iam::grants(&app.store.pool, &who.id).await?;
            let now = Utc::now();
            let membership = grants.membership(now);
            let permissions: Vec<String> = grants.permissions(now).into_keys().collect();
            let sub = app.store.subscription(&who.id).await?;
            json!({
                "user": {"id": who.id, "email": who.email, "username": who.username},
                // trial|paid|waived|none, and when it ends (or ended).
                "membership": {
                    "state": membership.state,
                    "until": membership.until.map(|t| t.to_rfc3339()),
                },
                "permissions": permissions,
                "billing": billing,
                // As Stripe last told us about it.
                "subscription": sub.as_ref().map(|s| json!({
                    "status": s.status,
                    "currentPeriodEnd": s.current_period_end.map(|t| t.to_rfc3339()),
                    "cancelAtPeriodEnd": s.cancel_at_period_end,
                })),
                "subscribed": membership.state == iam::MembershipState::Paid,
                // The rest of what's held on them.
                "passkeys": app.store.passkeys(&who.id).await?,
                // The app, once there's one, and the extra mailed code.
                "authenticator": app.store.authenticator(&who.id).await?,
                "authenticator_required": app.settings.app_required,
                "mail_code": app.store.mail_code(&who.id).await?,
                "grants": {"roles": grants.roles, "groups": grants.groups},
                "sessions": app.store.sessions_of(&who.id, caller.session()).await?,
                "authorizations": app.store.authorizations_of(&who.id).await?,
            })
        }
    };
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(body)).into_response())
}

/// The session's token, or the 401: exporting and deleting the account
/// are only for IAM's own pages, never for a token a site holds.
pub(super) fn own_pages(caller: &Caller) -> AppResult<&str> {
    caller.session().ok_or_else(|| {
        AppError::unauthorized("That's only for your account page at IAM, logged in there.")
    })
}

/// What's kept of the account but not handed out, and why.
const NOT_INCLUDED: &str = "Your password, session tokens, mailed codes and recovery codes are \
    kept only as one-way hashes, which say nothing about you and aren't handed out. The secret \
    your authenticator app makes its codes from is kept encrypted, and isn't either: whoever \
    has this file could make your codes with it.";

/// What stays once the account is deleted, and why.
const KEPT: &str = "The invoices of what you paid stay with Stripe for seven years, as the \
    Swedish Bookkeeping Act makes us keep them; the audit log keeps that the account was \
    deleted, and when.";

/// Everything IAM holds on the caller, as one JSON file to download.
async fn export(State(app): State<Arc<App>>, caller: Caller) -> AppResult<Response> {
    own_pages(&caller)?;
    let who = &caller.0;
    let Some(account) = app.store.account_record(&who.id).await? else {
        return Err(AppError::not_found("There's no such account."));
    };
    let grants = iam::grants(&app.store.pool, &who.id).await?;
    let now = Utc::now();
    let membership = grants.membership(now);
    let body = json!({
        "exported_at": now,
        "from": app.settings.public_url,
        "account": account,
        "membership": {"state": membership.state, "until": membership.until},
        // Each permission held now, and why.
        "permissions": grants.permissions(now),
        "roles": grants.roles,
        "groups": grants.groups,
        "passkeys": app.store.passkey_records(&who.id).await?,
        "authenticator": app.store.authenticator(&who.id).await?,
        "mail_code": app.store.mail_code(&who.id).await?,
        "sessions": app.store.sessions_of(&who.id, caller.session()).await?,
        "authorizations": app.store.authorizations_of(&who.id).await?,
        "pending_codes": app.store.pending_codes(&who.id, &who.email).await?,
        "pending_logins": app.store.pending_logins(&who.id).await?,
        "billing": app.store.billing_record(&who.id).await?,
        "changes_by_staff": app.store.changes_on(&who.id).await?,
        "not_included": NOT_INCLUDED,
    });
    let text = serde_json::to_string_pretty(&body).map_err(anyhow::Error::from)?;
    let file = format!("attachment; filename=\"account-{}.json\"", who.id);
    Ok((
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::CONTENT_DISPOSITION, file),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        text,
    )
        .into_response())
}

#[derive(Deserialize, Default)]
struct DeleteIn {
    /// The account's email or username, typed in again.
    #[serde(default)]
    confirm: String,
}

/// Delete the caller's account and what hangs off it (`held.rs`), after a
/// fresh login or passkey touch and the email or username typed in again.
/// The membership's billing is cancelled first: should Stripe not take
/// that, nothing is deleted.
async fn delete_account(
    State(app): State<Arc<App>>,
    caller: Caller,
    JsonBody(body): JsonBody<DeleteIn>,
) -> AppResult<Response> {
    let token = own_pages(&caller)?;
    let who = &caller.0;
    let typed = body.confirm.trim().to_lowercase();
    let matches =
        typed == normalize_email(&who.email) || who.username.as_deref().is_some_and(|u| typed == u);
    if typed.is_empty() || !matches {
        return Err(fail(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Type your email or username to say it's your account you're deleting.",
        ));
    }
    let now = Utc::now();
    let started = app.store.session_started(token).await?;
    if !held::fresh(caller.touched_at(), now) && !held::fresh(started, now) {
        let passkey = !app.store.passkeys(&who.id).await?.is_empty();
        let how = if passkey {
            "touch your passkey"
        } else {
            "log in again"
        };
        let detail = format!(
            "Deleting your account needs a fresh login: {how}, then delete it within {} minutes.",
            held::FRESH_MINUTES
        );
        return Ok((
            StatusCode::FORBIDDEN,
            Json(json!({"detail": detail, "fresh": false, "passkey": passkey})),
        )
            .into_response());
    }
    let cancelled = billing::cancel(&app, &who.id).await.map_err(|err| {
        tracing::error!(user = %who.id, "cancelling billing before deleting the account: {err:#}");
        fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "We couldn't cancel your membership's billing just now, so nothing was deleted. \
             Please try again in a moment.",
        )
    })?;
    if !app.store.erase(&who.id, &who.email).await? {
        return Err(AppError::not_found("There's no such account."));
    }
    tracing::info!(target: iam::AUDIT, who = %who.email, user = %who.id, billing_cancelled = cancelled,
        "account deleted by its owner");
    let clear = set_cookie(&app.settings, SESSION_COOKIE, "", "/", 0, "Lax");
    Ok((
        [(header::SET_COOKIE, clear)],
        Json(json!({"deleted": true, "billing_cancelled": cancelled, "kept": KEPT})),
    )
        .into_response())
}

#[derive(Deserialize, Default)]
struct Credentials {
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    /// Only a sign up picks one.
    #[serde(default)]
    username: String,
    /// Sign up's solved bot check (`captcha.rs`), as ALTCHA names it.
    #[serde(default)]
    altcha: String,
}

/// Sign up's bot check: a challenge for the browser to solve
/// (`captcha.rs`).
async fn bot_check(State(app): State<Arc<App>>) -> Response {
    let challenge = captcha::issue(&app.settings.secret_key, app.settings.captcha_max_number);
    ([(header::CACHE_CONTROL, "no-store")], Json(challenge)).into_response()
}

/// Sign up's door: a few tries per caller's address and per email, then
/// a solved bot check, taken once (#202). All before a password is hashed
/// or a mail goes out, so a script can't make either happen at scale.
async fn signup_door(
    app: &App,
    headers: &HeaderMap,
    body: &Credentials,
    email: &str,
) -> AppResult<()> {
    let from = caller_address(headers);
    let busy = from.is_some_and(|ip| app.limits.signup_ip.blocked(ip))
        || app.limits.signup_email.blocked(email);
    if busy {
        return Err(fail(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many sign ups from here. Take a break and try again in a while.",
        ));
    }
    let solved = captcha::check(&app.settings.secret_key, &body.altcha, Utc::now())
        .map_err(|problem| fail(StatusCode::FORBIDDEN, problem.message()))?;
    if !app
        .store
        .spend_challenge(&solved.challenge, solved.expires)
        .await?
    {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "That bot check was used already. Try again and we'll make a new one.",
        ));
    }
    if let Some(ip) = from {
        app.limits.signup_ip.fail(ip);
    }
    app.limits.signup_email.fail(email);
    Ok(())
}

/// The caller's address, as the edge saw it.
pub(super) fn caller_address(headers: &HeaderMap) -> Option<&str> {
    iam::forwarded_for(headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()))
}

/// The codes mailed for `purpose` are counted here: resets apart, as
/// anyone can ask for one (#215).
fn mailed(app: &App, purpose: Purpose) -> &accounts::Limiter {
    match purpose {
        Purpose::Reset => &app.limits.reset_mailed,
        Purpose::Signup | Purpose::Login => &app.limits.mailed,
    }
}

fn sent_a_few() -> AppError {
    fail(
        StatusCode::TOO_MANY_REQUESTS,
        "We've sent a few codes already. Check your inbox, or try again in a few minutes.",
    )
}

fn too_many_tries() -> AppError {
    fail(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many tries. Take a break and try again in a few minutes.",
    )
}

/// Mail a code for `pending` and keep its token in a cookie; the browser
/// then posts the code to the verify endpoint.
pub(super) async fn challenge(app: &App, pending: Pending) -> AppResult<Response> {
    let limit = mailed(app, pending.purpose);
    if limit.blocked(&pending.email) {
        return Err(sent_a_few());
    }
    // A reset for an address without an account: no row and nothing to
    // mail, the same answer.
    let nobody = pending.purpose == Purpose::Reset && pending.user_id.is_none();
    let token = if nobody {
        accounts::decoy_token(&app.settings.secret_key, Utc::now())
    } else {
        let (token, code) = app.store.start_code(&pending).await?;
        let (subject, text) = accounts::message(pending.purpose, &code, &app.settings.brand);
        if let Err(err) = app.mailer.send(&pending.email, &subject, &text).await {
            tracing::error!("mailing a code to {}: {err:#}", pending.email);
            return Err(fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "We couldn't send you the code just now. Please try again in a moment.",
            ));
        }
        token
    };
    limit.fail(&pending.email);
    let otp = set_cookie(
        &app.settings,
        OTP_COOKIE,
        &token,
        VERIFY_PATH,
        CODE_MINUTES * 60,
        "Strict",
    );
    Ok((
        StatusCode::ACCEPTED,
        [(header::SET_COOKIE, otp)],
        Json(json!({"code": true, "email": pending.email})),
    )
        .into_response())
}

/// Step one of a sign up: the email, password and username, with the
/// solved bot check, then a code goes out.
async fn signup(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    JsonBody(body): JsonBody<Credentials>,
) -> AppResult<Response> {
    let email = normalize_email(&body.email);
    signup_door(&app, &headers, &body, &email).await?;
    let username = normalize_username(&body.username);
    if let Some(problem) =
        username_problem(&username).or_else(|| signup_problem(&email, &body.password))
    {
        return Err(fail(StatusCode::UNPROCESSABLE_ENTITY, problem));
    }
    if app.store.find_email_user(&email).await?.is_some() {
        return Err(fail(
            StatusCode::CONFLICT,
            "That email already has an account. Try logging in.",
        ));
    }
    if app.store.find_username(&username).await?.is_some() {
        return Err(fail(StatusCode::CONFLICT, USERNAME_TAKEN));
    }
    app.limits.hashing();
    let password_hash = accounts::hash_password_async(body.password).await?;
    challenge(
        &app,
        Pending {
            purpose: Purpose::Signup,
            email,
            user_id: None,
            password_hash: Some(password_hash),
            username: Some(username),
            app: false,
        },
    )
    .await
}

/// Step one of a log in: the email and password, then it asks for the
/// authenticator app's code, or mails one to an account without an app.
/// Every limit comes before the password is checked: a few tries per
/// caller's address, failures per email and address (so a stranger's
/// don't lock the owner out), and a much higher ceiling per email against
/// a guess spread over many addresses (#215).
async fn login(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    JsonBody(body): JsonBody<Credentials>,
) -> AppResult<Response> {
    let email = normalize_email(&body.email);
    let from = caller_address(&headers);
    let limits = &app.limits;
    let key = accounts::login_key(&email, from);
    let busy = from.is_some_and(|ip| limits.login_ip.blocked(ip))
        || limits.login.blocked(&key)
        || limits.login_email.blocked(&email);
    if busy {
        return Err(too_many_tries());
    }
    if let Some(ip) = from {
        limits.login_ip.fail(ip);
    }
    let user = app.store.find_email_user(&email).await?;
    let stored = user.as_ref().and_then(|u| u.password_hash.clone());
    limits.hashing();
    let right = accounts::verify_password_async(body.password, stored).await?;
    let Some(user) = user.filter(|_| right) else {
        limits.login.fail(&key);
        limits.login_email.fail(&email);
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "That email and password don't match.",
        ));
    };
    go_on(
        &app,
        &headers,
        Progress {
            purpose: Purpose::Login,
            user_id: user.id,
            email: user.email,
            password_hash: None,
            mailed: false,
            app: false,
        },
    )
    .await
}

/// A forgotten password: the address and a new password, then a code goes
/// out. An unknown address gets the same answer, no mail and no row, so
/// this doesn't say who has an account. Its codes are counted apart from
/// login's, so resets someone else asks for don't stop the owner logging
/// in; and every limit comes before the new password is hashed (#215).
/// After the mailed code it takes the app's too, and only then is the new
/// password set.
async fn reset(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    JsonBody(body): JsonBody<Credentials>,
) -> AppResult<Response> {
    let email = normalize_email(&body.email);
    let from = caller_address(&headers);
    if from.is_some_and(|ip| app.limits.reset_ip.blocked(ip)) {
        return Err(too_many_tries());
    }
    if let Some(problem) = signup_problem(&email, &body.password) {
        return Err(fail(StatusCode::UNPROCESSABLE_ENTITY, problem));
    }
    if app.limits.reset_mailed.blocked(&email) {
        return Err(sent_a_few());
    }
    if let Some(ip) = from {
        app.limits.reset_ip.fail(ip);
    }
    app.limits.hashing();
    let password_hash = accounts::hash_password_async(body.password).await?;
    let user = app.store.find_email_user(&email).await?;
    challenge(
        &app,
        Pending {
            purpose: Purpose::Reset,
            email,
            user_id: user.map(|u| u.id),
            password_hash: Some(password_hash),
            username: None,
            app: false,
        },
    )
    .await
}

#[derive(Deserialize, Default)]
struct CodeIn {
    #[serde(default)]
    code: String,
}

/// The code from the mail. A right one makes a sign up's account; what a
/// login or reset still takes after it, `go_on` says.
async fn verify(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    JsonBody(body): JsonBody<CodeIn>,
) -> AppResult<Response> {
    let settings = &app.settings;
    let token = cookie(&headers, OTP_COOKIE).unwrap_or_default();
    let clear_otp = set_cookie(settings, OTP_COOKIE, "", VERIFY_PATH, 0, "Strict");
    let mut checked = app.store.check_code(&token, &body.code).await?;
    // A reset for an address without an account, answered as a live code.
    if matches!(checked, Checked::Gone)
        && accounts::live_decoy(&settings.secret_key, &token, Utc::now())
    {
        checked = Checked::Wrong;
    }
    let pending = match checked {
        Checked::Wrong => {
            return Err(fail(
                StatusCode::UNAUTHORIZED,
                "That code isn't right. Check the mail and try again.",
            ));
        }
        Checked::Gone => {
            let gone = fail(
                StatusCode::GONE,
                "That code has run out. Go back and we'll send you a new one.",
            );
            return Ok(([(header::SET_COOKIE, clear_otp)], gone).into_response());
        }
        Checked::Ok(pending) => pending,
    };
    let user_id: Uuid = match pending.purpose {
        Purpose::Signup => {
            let hash = pending.password_hash.as_deref().unwrap_or_default();
            match app
                .store
                .create_email_user(
                    &pending.email,
                    pending.username.as_deref(),
                    hash,
                    Utc::now(),
                )
                .await?
            {
                // Nothing given: no trial, no role, no group.
                Created::Made(id) => {
                    tracing::info!(user = %id, "a new identity, holding nothing");
                    // Unless it's the person this IAM is for, and nobody
                    // owns it yet (#205).
                    let first = settings.first_owner.as_deref();
                    if first.is_some_and(|e| normalize_email(e) == pending.email) {
                        first_owner::settle(&app.store, first).await;
                    }
                    id
                }
                Created::EmailTaken => {
                    return Err(fail(
                        StatusCode::CONFLICT,
                        "That email already has an account. Try logging in.",
                    ));
                }
                Created::UsernameTaken => {
                    let taken = fail(
                        StatusCode::GONE,
                        "Someone just took that username. Go back and pick another.",
                    );
                    return Ok(([(header::SET_COOKIE, clear_otp)], taken).into_response());
                }
            }
        }
        Purpose::Login | Purpose::Reset => pending
            .user_id
            .ok_or_else(|| fail(StatusCode::GONE, ON_OUR_SIDE))?,
    };
    mailed(&app, pending.purpose).clear(&pending.email);
    let done = go_on(
        &app,
        &headers,
        Progress {
            purpose: pending.purpose,
            user_id,
            email: pending.email,
            // A sign up's is the account's already.
            password_hash: pending
                .password_hash
                .filter(|_| pending.purpose == Purpose::Reset),
            mailed: true,
            app: pending.app,
        },
    )
    .await;
    let mut response = done.into_response();
    response.headers_mut().append(header::SET_COOKIE, clear_otp);
    Ok(response)
}

#[derive(Deserialize, Default)]
struct UsernameIn {
    #[serde(default)]
    username: String,
}

/// An account without a username (one carried over from before there
/// were usernames) picks one, once.
async fn pick_username(
    State(app): State<Arc<App>>,
    MaybeCaller(caller): MaybeCaller,
    JsonBody(body): JsonBody<UsernameIn>,
) -> AppResult<Json<Value>> {
    let caller = caller.ok_or_else(|| AppError::unauthorized("Log in first."))?;
    let username = normalize_username(&body.username);
    if let Some(problem) = username_problem(&username) {
        return Err(fail(StatusCode::UNPROCESSABLE_ENTITY, problem));
    }
    match app.store.pick_username(&caller.0.id, &username).await? {
        Picked::Set => Ok(Json(json!({"username": username}))),
        Picked::Taken => Err(fail(StatusCode::CONFLICT, USERNAME_TAKEN)),
        Picked::HasOne => Err(fail(
            StatusCode::CONFLICT,
            "Your account has a username already, and it stays as it is.",
        )),
    }
}

/// Log this browser out.
async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> AppResult<Response> {
    if let Some(token) = cookie(&headers, SESSION_COOKIE) {
        app.store.end_session(&token).await?;
    }
    let clear = set_cookie(&app.settings, SESSION_COOKIE, "", "/", 0, "Lax");
    Ok((
        [(header::SET_COOKIE, clear)],
        Json(json!({"logged_out": true})),
    )
        .into_response())
}
