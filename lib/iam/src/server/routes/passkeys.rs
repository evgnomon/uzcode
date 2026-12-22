// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The account's passkeys, and a touch of one (`server/passkey.rs`): only
//! with the session cookie, from IAM's own pages.
//!
//! - `GET /account/passkeys`: the passkeys, and until when the session's
//!   last touch opens the staff permissions.
//! - `POST /account/passkeys/challenge` `{"purpose": "register"|"assert"}`:
//!   a challenge, and what the browser's WebAuthn call needs with it.
//! - `POST /account/passkeys`: a new passkey. The account's first comes
//!   with the session; every later one after a touch that still holds.
//! - `DELETE /account/passkeys/{id}`: after a touch.
//! - `POST /auth/passkey`: a touch. The session carries the staff
//!   permissions it holds for [`iam::TOUCH_HOURS`] from now.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Caller, JsonBody};
use crate::server::App;
use crate::server::error::{AppError, AppResult};
use crate::server::passkey::{self, Assertion, Purpose, Registration};

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/account/passkeys", get(list).post(register))
        .route("/account/passkeys/challenge", post(challenge))
        .route("/account/passkeys/{id}", delete(remove))
        .route("/auth/passkey", post(touch))
}

/// The session's token, or the 401: passkeys are only for IAM's pages.
fn session(caller: &Caller) -> AppResult<&str> {
    caller
        .session()
        .ok_or_else(|| AppError::unauthorized("Passkeys are only for IAM's own pages."))
}

/// Until when a touch at `at` opens the staff permissions, if it still does.
fn touch_until(at: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    at.filter(|_| iam::touch_holds(at, Utc::now()))
        .map(|at| at + chrono::Duration::hours(iam::TOUCH_HOURS))
}

/// The 403 for what only a touch of a passkey the account has allows.
fn touch_first() -> AppError {
    AppError::new(StatusCode::FORBIDDEN, "Touch one of your passkeys first.")
}

async fn list(State(app): State<Arc<App>>, caller: Caller) -> AppResult<Json<Value>> {
    session(&caller)?;
    let passkeys = app.store.passkeys(&caller.0.id).await?;
    Ok(Json(json!({
        "passkeys": passkeys,
        "touch_until": touch_until(caller.touched_at()),
        "touch_hours": iam::TOUCH_HOURS,
    })))
}

#[derive(Deserialize)]
struct ChallengeIn {
    purpose: Purpose,
}

async fn challenge(
    State(app): State<Arc<App>>,
    caller: Caller,
    JsonBody(body): JsonBody<ChallengeIn>,
) -> AppResult<Json<Value>> {
    session(&caller)?;
    let who = &caller.0;
    let passkeys = app.store.passkeys(&who.id).await?;
    match body.purpose {
        Purpose::Register
            if !passkeys.is_empty() && !iam::touch_holds(caller.touched_at(), Utc::now()) =>
        {
            return Err(touch_first());
        }
        Purpose::Assert if passkeys.is_empty() => {
            return Err(AppError::not_found("This account has no passkey yet."));
        }
        _ => {}
    }
    let challenge = app
        .store
        .start_passkey_challenge(&who.id, body.purpose)
        .await?;
    let ids: Vec<&str> = passkeys.iter().map(|p| p.id.as_str()).collect();
    Ok(Json(json!({
        "challenge": challenge,
        "rp_id": passkey::rp_id(&app.settings),
        "rp_name": app.settings.brand,
        "user": {
            "id": URL_SAFE_NO_PAD.encode(who.id.as_bytes()),
            "name": who.email,
            "display_name": who.username.as_deref().unwrap_or(&who.email),
        },
        "credentials": ids,
        "timeout_ms": passkey::CHALLENGE_MINUTES * 60 * 1000,
    })))
}

async fn register(
    State(app): State<Arc<App>>,
    caller: Caller,
    JsonBody(body): JsonBody<Registration>,
) -> AppResult<(StatusCode, Json<Value>)> {
    session(&caller)?;
    let who = &caller.0;
    let settings = &app.settings;
    let new =
        passkey::check_registration(&body, &passkey::rp_id(settings), &passkey::origin(settings))
            .map_err(|err| AppError::bad_request(format!("That passkey didn't work: {err}.")))?;
    if !app
        .store
        .take_passkey_challenge(&new.challenge, &who.id, Purpose::Register)
        .await?
    {
        return Err(AppError::bad_request(
            "That took too long, or began elsewhere. Please try again.",
        ));
    }
    // Asked again: a touch may have run out since the challenge.
    let has = !app.store.passkeys(&who.id).await?.is_empty();
    if has && !iam::touch_holds(caller.touched_at(), Utc::now()) {
        return Err(touch_first());
    }
    let name = body.name.trim();
    let name = if name.is_empty() { "Passkey" } else { name };
    let name: String = name.chars().take(64).collect();
    if !app.store.add_passkey(&who.id, &new, &name).await? {
        return Err(AppError::new(
            StatusCode::CONFLICT,
            "That passkey is kept already.",
        ));
    }
    tracing::info!(target: iam::AUDIT, who = %who.email, passkey = %new.id, name, "passkey added");
    Ok((
        StatusCode::CREATED,
        Json(json!({"id": new.id, "name": name})),
    ))
}

async fn remove(
    State(app): State<Arc<App>>,
    caller: Caller,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    session(&caller)?;
    if !iam::touch_holds(caller.touched_at(), Utc::now()) {
        return Err(touch_first());
    }
    if !app.store.remove_passkey(&caller.0.id, &id).await? {
        return Err(AppError::not_found("There's no such passkey."));
    }
    tracing::info!(target: iam::AUDIT, who = %caller.0.email, passkey = %id, "passkey removed");
    Ok(Json(json!({"id": id})))
}

async fn touch(
    State(app): State<Arc<App>>,
    caller: Caller,
    JsonBody(body): JsonBody<Assertion>,
) -> AppResult<Json<Value>> {
    let token = session(&caller)?.to_string();
    let who = &caller.0;
    let settings = &app.settings;
    let failed = |why: String| AppError::bad_request(format!("That touch didn't work: {why}."));
    let id = URL_SAFE_NO_PAD
        .decode(body.id.trim_end_matches('='))
        .map(|id| URL_SAFE_NO_PAD.encode(id))
        .map_err(|_| failed("no such passkey".into()))?;
    let Some((public_key, kept)) = app.store.passkey_key(&who.id, &id).await? else {
        return Err(failed("that passkey isn't one of this account's".into()));
    };
    let touch = passkey::check_assertion(
        &body,
        &public_key,
        &passkey::rp_id(settings),
        &passkey::origin(settings),
    )
    .map_err(|err| failed(err.to_string()))?;
    if !app
        .store
        .take_passkey_challenge(&touch.challenge, &who.id, Purpose::Assert)
        .await?
    {
        return Err(AppError::bad_request(
            "That took too long, or began elsewhere. Please try again.",
        ));
    }
    if passkey::cloned(kept, touch.sign_count) {
        tracing::warn!(target: iam::AUDIT, who = %who.email, passkey = %id, kept, count = touch.sign_count,
            "a passkey's count went back: a copy of it?");
        return Err(failed("its count went back, as a copy's would".into()));
    }
    app.store.passkey_used(&id, touch.sign_count).await?;
    let now = Utc::now();
    app.store.touch_session(&token, now).await?;
    tracing::info!(target: iam::AUDIT, who = %who.email, passkey = %id, "passkey touched");
    Ok(Json(json!({"touch_until": touch_until(Some(now))})))
}
