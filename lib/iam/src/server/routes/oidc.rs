// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! OpenID Connect: every component logs people in with IAM.
//!
//! The authorization code flow, with PKCE when the site sends it:
//!
//! 1. The site sends the browser to `/oauth/authorize`. Someone logged in
//!    who holds the permission the site names (`login.forgejo` for
//!    Forgejo) goes straight back with a code; anyone else logs in on
//!    IAM's pages first, and an account without a username picks one,
//!    then they're sent here again. An account without the permission gets
//!    the "you need access" page (`/access`), and the site no code.
//! 2. The site's server swaps the code at `/oauth/token`, with its secret,
//!    for an ID token, an access token and a refresh token. Both tokens
//!    carry the user's permissions, and live ten minutes.
//! 3. It swaps the refresh token for new ones as they run out: the
//!    permissions are read again then, and a user who no longer holds
//!    what the site needs gets none.
//! 4. It may read `/oauth/userinfo` with the access token.
//!
//! Besides: a site that checks credentials of its own (uz-agent-api's API
//! keys) asks `/oauth/subjects/{id}` what an identity holds now, with its
//! secret; and `/oauth/logout` ends the browser's session at IAM and sends
//! it back to the site.

use std::sync::Arc;

use axum::extract::{Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use super::{MaybeCaller, SESSION_COOKIE, bearer, cookie, set_cookie};
use crate::server::App;
use crate::server::error::{AppError, AppResult};
use crate::server::oidc::{self, Grant, Keys, Needs, Refresh, TOKEN_SECONDS};
use crate::server::store::Who;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oauth/jwks", get(jwks))
        .route("/oauth/authorize", get(authorize))
        .route("/oauth/token", axum::routing::post(token))
        .route("/oauth/userinfo", get(userinfo).post(userinfo))
        .route("/oauth/subjects/{id}", get(subject))
        .route("/oauth/logout", get(logout))
}

fn keys(app: &App) -> Keys {
    Keys::new(&app.settings.secret_key)
}

/// What an access token says of a user: never more than the ID token.
const ACCESS: &str = "access";

/// The ID and access tokens' claim saying when the login they come from
/// had a passkey touched (unix seconds), while that still opens the staff
/// permissions; with it, `acr` is [`PHISHING_RESISTANT`].
pub const PASSKEY_AT: &str = "passkey_at";

/// The authentication context a passkey touch is, as OpenID's EAP ACR
/// values name it: phishing-resistant. A site asks for it with
/// `acr_values=phr`, and IAM has the person touch a passkey first.
pub const PHISHING_RESISTANT: &str = "phr";

/// What a live access token IAM made says.
#[derive(Debug, Clone, Copy)]
pub struct AccessToken {
    pub user_id: Uuid,
    pub touched_at: Option<chrono::DateTime<Utc>>,
}

/// What the live access token `token` says, if IAM made it.
pub fn access_token(app: &App, token: &str) -> Option<AccessToken> {
    let claims = keys(app).verify(token)?;
    let live = claims.get("exp").and_then(Value::as_i64) > Some(Utc::now().timestamp());
    let ours = claims.get("iss").and_then(Value::as_str) == Some(&app.settings.public_url);
    let access = claims.get("token_use").and_then(Value::as_str) == Some(ACCESS);
    if !(live && ours && access) {
        return None;
    }
    Some(AccessToken {
        user_id: claims.get("sub")?.as_str()?.parse().ok()?,
        touched_at: claims
            .get(PASSKEY_AT)
            .and_then(Value::as_i64)
            .and_then(|t| chrono::DateTime::from_timestamp(t, 0)),
    })
}

async fn discovery(State(app): State<Arc<App>>) -> Json<Value> {
    let issuer = &app.settings.public_url;
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "userinfo_endpoint": format!("{issuer}/oauth/userinfo"),
        "jwks_uri": format!("{issuer}/oauth/jwks"),
        "end_session_endpoint": format!("{issuer}/oauth/logout"),
        "prompt_values_supported": ["none", "create"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "email", "profile", "offline_access"],
        "acr_values_supported": [PHISHING_RESISTANT],
        "claims_supported": [
            "sub", "iss", "aud", "exp", "iat", "nonce",
            "email", "email_verified", "preferred_username", "nickname", "name",
            "permissions", "acr", PASSKEY_AT,
        ],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic", "client_secret_post", "none",
        ],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn jwks(State(app): State<Arc<App>>) -> Json<Value> {
    Json(json!({"keys": [keys(&app).jwk()]}))
}

#[derive(Deserialize, Default)]
struct AuthorizeIn {
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    scope: String,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    prompt: Option<String>,
    /// `phr`: a passkey touch first, if the session hasn't one that holds.
    acr_values: Option<String>,
}

/// A path on IAM with `params`.
fn page(path: &str, params: &[(&str, &str)]) -> Response {
    let query: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    Redirect::to(&format!("{path}?{query}")).into_response()
}

/// Step one: back to the site with a code, once the browser is logged in,
/// the account holds the permission the site needs and has a username.
async fn authorize(
    State(app): State<Arc<App>>,
    MaybeCaller(caller): MaybeCaller,
    RawQuery(raw): RawQuery,
    Query(q): Query<AuthorizeIn>,
) -> AppResult<Response> {
    // Until the client and the address are known good, nothing goes back
    // to the address: it could be anyone's.
    let client = oidc::client(&app.settings, &q.client_id)?
        .ok_or_else(|| AppError::bad_request("That site doesn't log in here."))?;
    if !client.may_redirect_to(&q.redirect_uri) {
        return Err(AppError::bad_request(
            "That address isn't one this site may be sent back to.",
        ));
    }
    let needs = client.needs();
    if needs == Needs::Nobody {
        tracing::error!(
            client = %q.client_id,
            permission = ?client.permission,
            "the OIDC client names no permission lib/iam knows, so nobody may log in to it"
        );
        return Err(AppError::bad_request(
            "That site doesn't say who may log in to it, so nobody can for now.",
        ));
    }
    let back = |params: &[(&str, &str)]| -> AppResult<Response> {
        let mut url = Url::parse(&q.redirect_uri)
            .map_err(|_| AppError::bad_request("The address to go back to isn't a URL."))?;
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                pairs.append_pair(k, v);
            }
            if let Some(state) = &q.state {
                pairs.append_pair("state", state);
            }
            pairs.append_pair("iss", &app.settings.public_url);
        }
        Ok(Redirect::to(url.as_str()).into_response())
    };
    let error = |code: &str, description: &str| {
        back(&[("error", code), ("error_description", description)])
    };

    if q.response_type != "code" {
        return error(
            "unsupported_response_type",
            "Only the code flow is supported.",
        );
    }
    if !q.scope.split_whitespace().any(|s| s == "openid") {
        return error("invalid_scope", "The openid scope is required.");
    }
    if q.code_challenge.is_some() && q.code_challenge_method.as_deref() != Some("S256") {
        return error(
            "invalid_request",
            "Only the S256 code challenge is supported.",
        );
    }
    if client.public && q.code_challenge.is_none() {
        return error(
            "invalid_request",
            "A client with no secret has to send a PKCE code challenge.",
        );
    }
    let wants_touch = q
        .acr_values
        .as_deref()
        .is_some_and(|v| v.split_whitespace().any(|a| a == PHISHING_RESISTANT));

    // Here again once they've logged in, or picked a username: a path on
    // IAM, so the pages never send anyone elsewhere.
    let again = format!("/oauth/authorize?{}", raw.unwrap_or_default());
    let none = q.prompt.as_deref() == Some("none");
    let Some(caller) = caller else {
        if none {
            return error("login_required", "Not logged in.");
        }
        // `prompt=create`: the site's "Sign up" rather than its "Log in".
        let first = if q.prompt.as_deref() == Some("create") {
            "/signup"
        } else {
            "/login"
        };
        return Ok(page(first, &[("next", &again)]));
    };
    let touched_at = caller.touched_at();
    let who = caller.0;
    // Before the username: someone who may not log in has no need of one.
    if let Needs::Permission(needs) = needs
        && !app.store.permissions(&who.id).await?.contains(needs)
    {
        tracing::info!(client = %q.client_id, user = %who.id, missing = needs, "no OIDC code");
        if none {
            return error(
                "access_denied",
                &format!("This account hasn't got {needs}."),
            );
        }
        let site = Url::parse(&q.redirect_uri)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
            .unwrap_or_else(|| q.client_id.clone());
        return Ok(page("/access", &[("missing", needs), ("site", &site)]));
    }
    if who.username.is_none() {
        if none {
            return error("interaction_required", "The account has no username yet.");
        }
        return Ok(page("/", &[("next", &again)]));
    }
    if wants_touch && !iam::touch_holds(touched_at, Utc::now()) {
        if none {
            return error("interaction_required", "That takes a passkey touch.");
        }
        return Ok(page("/passkey", &[("next", &again)]));
    }

    let code = app
        .store
        .start_oauth_code(&Grant {
            client_id: q.client_id.clone(),
            user_id: who.id,
            redirect_uri: q.redirect_uri.clone(),
            scope: q.scope.clone(),
            nonce: q.nonce.clone(),
            code_challenge: q.code_challenge.clone(),
            touched_at,
        })
        .await?;
    back(&[("code", &code)])
}

#[derive(Deserialize, Default)]
struct TokenIn {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    refresh_token: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    code_verifier: Option<String>,
}

/// An OAuth error, as RFC 6749 has the token endpoint answer.
fn oauth_error(status: StatusCode, code: &str, description: &str) -> Response {
    let mut response = (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"error": code, "error_description": description})),
    )
        .into_response();
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Basic realm=\"iam\""),
        );
    }
    response
}

/// The client's id and secret, from HTTP Basic (each form-encoded, as RFC
/// 6749 has it) or the form.
fn client_credentials(headers: &HeaderMap, body: &TokenIn) -> Option<(String, String)> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|v| STANDARD.decode(v.trim()).ok())
        .and_then(|v| String::from_utf8(v).ok());
    if let Some(basic) = basic {
        let (id, secret) = basic.split_once(':')?;
        let decode = |s: &str| -> String {
            url::form_urlencoded::parse(format!("v={s}").as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        };
        return Some((decode(id), decode(secret)));
    }
    Some((body.client_id.clone()?, body.client_secret.clone()?))
}

/// Step two, and three: the site's server swaps a code, or a refresh
/// token, for new tokens.
async fn token(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Form(body): Form<TokenIn>,
) -> AppResult<Response> {
    let bad_client = || {
        oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Unknown client, or the wrong secret.",
        )
    };
    // A public client names itself alone (`token_endpoint_auth_method`
    // none), and is let in only as one.
    let named = || body.client_id.clone().map(|id| (id, String::new()));
    let Some((client_id, secret)) = client_credentials(&headers, &body).or_else(named) else {
        return Ok(bad_client());
    };
    let client = match oidc::client(&app.settings, &client_id)? {
        Some(client) if client.is_secret(&secret) || client.public => client,
        _ => return Ok(bad_client()),
    };
    let bad_grant = |what: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", what);
    let (user_id, scope, nonce, touched_at) = match body.grant_type.as_str() {
        "authorization_code" => {
            // Taken even when the rest is wrong: a code is good for one try.
            let Some(grant) = app.store.take_oauth_code(&body.code).await? else {
                return Ok(bad_grant("The code is wrong, used or run out."));
            };
            if grant.client_id != client_id || grant.redirect_uri != body.redirect_uri {
                return Ok(bad_grant("The code is wrong, used or run out."));
            }
            if let Some(challenge) = &grant.code_challenge {
                let verifier = body.code_verifier.as_deref().unwrap_or_default();
                if oidc::s256(verifier) != *challenge {
                    return Ok(bad_grant("The code is wrong, used or run out."));
                }
            } else if client.public {
                return Ok(bad_grant("The code is wrong, used or run out."));
            }
            (grant.user_id, grant.scope, grant.nonce, grant.touched_at)
        }
        "refresh_token" => {
            let Some(refresh) = app.store.take_refresh(&body.refresh_token).await? else {
                return Ok(bad_grant("The refresh token is wrong, used or run out."));
            };
            if refresh.client_id != client_id {
                return Ok(bad_grant("The refresh token is wrong, used or run out."));
            }
            (refresh.user_id, refresh.scope, None, refresh.touched_at)
        }
        _ => {
            return Ok(oauth_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "Only authorization_code and refresh_token are supported.",
            ));
        }
    };
    let Some(who) = app.store.who(&user_id).await? else {
        return Ok(bad_grant("There's no such account any more."));
    };
    if client.starts_trial && body.grant_type == "authorization_code" {
        app.store.start_trial(&user_id).await?;
    }
    // What they hold now: a grant taken away since the code or the last
    // refresh lands here.
    let held = app.store.permissions(&user_id).await?;
    if !client.needs().admits(&held) {
        return Ok(bad_grant("This account may no longer log in to this site."));
    }
    let refresh = app
        .store
        .start_refresh(&Refresh {
            client_id: client_id.clone(),
            user_id,
            scope: scope.clone(),
            touched_at,
        })
        .await?;
    let made = Made {
        client_id: &client_id,
        scope: &scope,
        nonce: nonce.as_deref(),
        touched_at,
    };
    let (id_token, access_token) = tokens(&app, &who, held, &made);
    Ok((
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": TOKEN_SECONDS,
            "id_token": id_token,
            "refresh_token": refresh,
            "scope": scope,
        })),
    )
        .into_response())
}

/// What tokens are made for: a site, the scope, the login's nonce and
/// when it had a passkey touched.
struct Made<'a> {
    client_id: &'a str,
    scope: &'a str,
    nonce: Option<&'a str>,
    touched_at: Option<chrono::DateTime<Utc>>,
}

/// The ID token and the access token for `who`, both with the permissions
/// they hold (`held`), the staff ones only while a passkey touch holds.
fn tokens(app: &App, who: &Who, held: iam::Permissions, made: &Made) -> (String, String) {
    let keys = keys(app);
    let issuer = &app.settings.public_url;
    let at = Utc::now();
    let now = at.timestamp();
    let client_id = made.client_id;
    let held = iam::behind_touch(held, made.touched_at, at);
    let permissions: Vec<&String> = held.iter().collect();
    let touched = made
        .touched_at
        .filter(|t| iam::touch_holds(Some(*t), at))
        .map(|t| t.timestamp());
    let mut id = oidc::claims(who);
    id.insert("iss".into(), json!(issuer));
    id.insert("aud".into(), json!(client_id));
    id.insert("azp".into(), json!(client_id));
    id.insert("iat".into(), json!(now));
    id.insert("exp".into(), json!(now + TOKEN_SECONDS));
    id.insert("permissions".into(), json!(permissions));
    if let Some(nonce) = made.nonce {
        id.insert("nonce".into(), json!(nonce));
    }
    let mut access = json!({
        "iss": issuer,
        "sub": who.id.to_string(),
        "aud": client_id,
        "client_id": client_id,
        "token_use": ACCESS,
        "scope": made.scope,
        "permissions": permissions,
        "iat": now,
        "exp": now + TOKEN_SECONDS,
    });
    if let Some(touched) = touched {
        for claims in [&mut id, access.as_object_mut().expect("an object")] {
            claims.insert(PASSKEY_AT.into(), json!(touched));
            claims.insert("acr".into(), json!(PHISHING_RESISTANT));
        }
    }
    (keys.sign(&Value::Object(id)), keys.sign(&access))
}

/// The claims, for an access token.
async fn userinfo(State(app): State<Arc<App>>, headers: HeaderMap) -> AppResult<Response> {
    let unauthorized = || {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")],
            Json(json!({"error": "invalid_token"})),
        )
            .into_response()
    };
    let Some(user_id) = bearer(&headers).and_then(|t| access_token(&app, &t).map(|a| a.user_id))
    else {
        return Ok(unauthorized());
    };
    let Some(who) = app.store.who(&user_id).await? else {
        return Ok(unauthorized());
    };
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(Value::Object(oidc::claims(&who))),
    )
        .into_response())
}

/// What an identity is and holds now, for a site that may ask
/// ([`oidc::Client::subjects`]), with its secret: its email and username,
/// its permissions and its membership. A 404 when there's no such
/// identity, so the site's own credentials for it stop working. Drive's
/// identity may be asked for by its username, [`iam::DRIVE_USERNAME`].
async fn subject(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> AppResult<Response> {
    let client = client_credentials(&headers, &TokenIn::default())
        .and_then(|(client_id, secret)| {
            oidc::client(&app.settings, &client_id)
                .ok()
                .flatten()
                .filter(|c| c.is_secret(&secret))
        })
        .filter(|c| c.subjects);
    if client.is_none() {
        return Ok(oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Unknown client, the wrong secret, or one that may not ask.",
        ));
    }
    // Drive's identity by its name too: its id differs in every IAM, and
    // the site issuing its key (#230) has only the name to go by.
    let who = match id.parse::<Uuid>() {
        Ok(id) => app.store.who(&id).await?,
        Err(_) if id == iam::DRIVE_USERNAME => app.store.who_named(&id).await?,
        Err(_) => None,
    };
    let Some(who) = who else {
        return Err(AppError::not_found("There's no such identity."));
    };
    let grants = iam::grants(&app.store.pool, &who.id).await?;
    let now = Utc::now();
    let membership = grants.membership(now);
    let permissions: Vec<String> = grants.permissions(now).into_keys().collect();
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "id": who.id,
            "email": who.email,
            "username": who.username,
            "permissions": permissions,
            "membership": {
                "state": membership.state,
                "until": membership.until.map(|t| t.to_rfc3339()),
            },
        })),
    )
        .into_response())
}

#[derive(Deserialize, Default)]
struct LogoutIn {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    post_logout_redirect_uri: String,
}

/// Ends the browser's session here, and sends it back to the site when it
/// names an address the site listed for that; else to IAM's login.
async fn logout(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Query(q): Query<LogoutIn>,
) -> AppResult<Response> {
    if let Some(token) = cookie(&headers, SESSION_COOKIE) {
        app.store.end_session(&token).await?;
    }
    let clear = set_cookie(&app.settings, SESSION_COOKIE, "", "/", 0, "Lax");
    let back = oidc::client(&app.settings, &q.client_id)?
        .filter(|c| {
            c.post_logout_redirect_uris
                .contains(&q.post_logout_redirect_uri)
        })
        .map(|_| q.post_logout_redirect_uri.clone())
        .unwrap_or_else(|| "/login".to_string());
    Ok(([(header::SET_COOKIE, clear)], Redirect::to(&back)).into_response())
}
