// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! /auth: the caller's identity, logging out, and API key management.
//! Logging in is the console's email flow (`routes::account`).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;

use crate::App;
use crate::error::{AppError, AppResult};
use crate::extract::{Client, JsonBody, SESSION_COOKIE, credential};
use crate::models::{ApiKeyCreateIn, ApiKeyCreateOut, ApiKeyListOut, ApiKeyOut, MeOut};
use crate::routes::access::{Api, Need};
use crate::routes::account::set_cookie;
use crate::store::Carries;

pub fn routes(api: Api) -> Api {
    api.get("/auth/me", Need::SignedIn, me)
        .post("/auth/logout", Need::SignedIn, logout)
        .post("/auth/api-keys", "api_keys.manage", create_api_key)
        .get("/auth/api-keys", "api_keys.manage", list_api_keys)
        .delete("/auth/api-keys/{key_id}", "api_keys.manage", revoke_api_key)
}

async fn me(Client(client, _): Client) -> Json<MeOut> {
    Json(MeOut {
        email: client.email,
        username: client.username,
        created_at: client.created_at,
    })
}

/// Revoke the caller's key, from the header or the session cookie, and
/// clear the cookie.
async fn logout(State(app): State<Arc<App>>, headers: HeaderMap) -> AppResult<Response> {
    if let Some(api_key) = credential(&headers) {
        app.store.revoke_api_key(&api_key).await?;
    }
    let clear = set_cookie(&app.settings, SESSION_COOKIE, "", "/", 0, "Lax", true);
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, clear)]).into_response())
}

/// A key carrying the permissions asked for, each one the caller has now:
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
        caller.require(permission.name)?;
        permissions.insert(permission.name.to_string());
    }
    Ok(permissions)
}

async fn list_api_keys(
    State(app): State<Arc<App>>,
    Client(client, _): Client,
) -> AppResult<Json<ApiKeyListOut>> {
    let keys = app.store.list_api_keys(&client.user_id).await?;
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
    if !app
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
    use crate::testing::{self, Answer};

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

    /// A key is never asked for more than its maker has: a member can't
    /// give one `catalog.sync`, and a key can't make one that does more
    /// than itself.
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
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);
        assert_eq!(refused.body["missing"], "catalog.sync");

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
