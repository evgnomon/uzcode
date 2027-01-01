// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! For the tests that need Postgres: a database of their own on the server
//! at `UZCODE_AGENT_TEST_DATABASE_URL` (`make test-db`), and the whole app
//! on one. Without that server they skip themselves.

use std::env;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use serde_json::Value;
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use tower::ServiceExt;

use crate::config::{Mail, Settings};
use crate::db::Db;
use crate::environment::EnvironmentId;
use crate::identity::Identity;
use crate::store::Store;
use crate::{App, crypto, migrate, routes};

/// A new, empty database: its URL and its options.
pub async fn fresh_database() -> Option<(String, PgConnectOptions)> {
    let url = env::var("UZCODE_AGENT_TEST_DATABASE_URL").ok()?;
    let options: PgConnectOptions = url.parse().unwrap();
    let mut admin = match PgConnection::connect_with(&options).await {
        Ok(conn) => conn,
        Err(err) => {
            eprintln!("skipped, no test database: {err}");
            return None;
        }
    };
    let name = format!("test_{}", uuid::Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let (base, _) = url.rsplit_once('/').unwrap();
    Some((format!("{base}/{name}"), options.database(&name)))
}

/// The app on a fresh database, with a stand-in for IAM on the same one
/// (see [`Identity::local`]).
pub struct TestApp {
    pub app: Arc<App>,
    db: Arc<Db>,
}

impl TestApp {
    /// Another instance of the API on the same databases, which the others
    /// reach at `internal_url`.
    pub fn sibling(&self, internal_url: &str) -> Arc<App> {
        let settings = self.app.settings.clone();
        Arc::new(App {
            cipher: crypto::Cipher::new(&settings.secret_key),
            store: Store::new(self.db.clone()),
            identity: Identity::local(&settings),
            http: reqwest::Client::new(),
            relay: crate::relay::Hub::new(internal_url.into()),
            settings,
        })
    }
}

pub async fn app(change: impl FnOnce(&mut Settings)) -> Option<TestApp> {
    let (url, _) = fresh_database().await?;
    Some(app_on(url, change).await)
}

/// The app on the database at `url`, which it brings up to date first, as
/// it does when it starts.
pub async fn app_on(url: String, change: impl FnOnce(&mut Settings)) -> TestApp {
    let mut settings = Settings::from_env().unwrap();
    settings.node_name = "test".into();
    settings.database_url = url;
    settings.shards.clear();
    settings.console_url = "http://localhost:8080".into();
    settings.cookie_domain = None;
    settings.iam_url = "http://iam.test".into();
    settings.iam_client_id = "uzcode-console".into();
    // No test mails anyone.
    settings.mail = Mail::Off;
    change(&mut settings);
    migrate::run(&settings).await.unwrap();
    let db = Arc::new(Db::connect(&settings).await.unwrap());
    db.seed_shard_ranges().await.unwrap();
    // As main does: the HTTP client below needs a TLS provider.
    let _ = rustls_graviola::default_provider().install_default();
    let app = Arc::new(App {
        cipher: crypto::Cipher::new(&settings.secret_key),
        store: Store::new(db.clone()),
        identity: Identity::local(&settings),
        http: reqwest::Client::new(),
        relay: crate::relay::Hub::new("http://127.0.0.1:8000".into()),
        settings,
    });
    TestApp { app, db }
}

/// What came back from a request.
pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl Answer {
    /// The `Set-Cookie` values, as `(name, value, max_age)`.
    pub fn cookies(&self) -> Vec<(String, String, Option<i64>)> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| {
                let mut parts = v.split(';').map(str::trim);
                let (name, value) = parts.next()?.split_once('=')?;
                let max_age = parts
                    .find_map(|p| p.strip_prefix("Max-Age="))
                    .and_then(|n| n.parse().ok());
                Some((name.to_string(), value.to_string(), max_age))
            })
            .collect()
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        self.cookies()
            .into_iter()
            .find(|(n, v, age)| n == name && !v.is_empty() && *age != Some(0))
            .map(|(_, v, _)| v)
    }
}

/// A browser of sorts: it keeps cookies and sends them back.
pub struct Browser {
    pub app: Arc<App>,
    pub cookies: Vec<(String, String)>,
    pub origin: Option<String>,
}

impl Browser {
    pub fn new(app: &Arc<App>) -> Self {
        Self {
            app: app.clone(),
            cookies: Vec::new(),
            origin: Some("http://localhost:8080".into()),
        }
    }

    pub async fn send(&mut self, method: Method, path: &str, body: Option<Value>) -> Answer {
        let mut request = Request::builder().method(method).uri(path);
        if let Some(origin) = &self.origin {
            request = request.header(header::ORIGIN, origin);
        }
        if !self.cookies.is_empty() {
            let jar: Vec<String> = self
                .cookies
                .iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect();
            request = request.header(header::COOKIE, jar.join("; "));
        }
        let body = match body {
            Some(json) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let answer = request_app(&self.app, request.body(body).unwrap()).await;
        for (name, value, max_age) in answer.cookies() {
            self.cookies.retain(|(n, _)| *n != name);
            if !value.is_empty() && max_age != Some(0) {
                self.cookies.push((name, value));
            }
        }
        answer
    }

    pub async fn get(&mut self, path: &str) -> Answer {
        self.send(Method::GET, path, None).await
    }

    pub async fn post(&mut self, path: &str, body: Value) -> Answer {
        self.send(Method::POST, path, Some(body)).await
    }
}

pub async fn request_app(app: &Arc<App>, request: Request<Body>) -> Answer {
    let response = routes::router(app.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Answer {
        status,
        headers,
        body,
    }
}

/// A new identity with `email`, holding nothing, as IAM (the tests'
/// stand-in, on this database) has it; its user id.
pub async fn user(store: &Store, email: &str) -> uuid::Uuid {
    let id = uuid::Uuid::new_v4();
    store.mirror(&id, Some(email), None).await.unwrap();
    id
}

/// `browser` logged in to `user_id` the way the console does: off to IAM
/// and back with a code (which, at the stand-in, is the identity's id).
pub async fn log_in(browser: &mut Browser, user_id: &uuid::Uuid) {
    let answer = browser.get("/auth/login?next=/hosts").await;
    assert!(answer.status.is_redirection(), "{}", answer.status);
    let to = url::Url::parse(answer.headers[header::LOCATION].to_str().unwrap()).unwrap();
    let state = to
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    // The cookie is for the callback's path; this browser sends them all.
    let answer = browser
        .get(&format!("/auth/callback?code={user_id}&state={state}"))
        .await;
    assert!(answer.status.is_redirection(), "{}", answer.body);
    assert_eq!(
        answer.headers[header::LOCATION],
        "http://localhost:8080/hosts"
    );
}

/// A browser session for `user_id`, carrying all of its permissions, as
/// an `X-API-Key`.
pub async fn session(store: &Store, user_id: &uuid::Uuid) -> String {
    let expires = chrono::Utc::now() + chrono::Duration::days(1);
    store.issue_session(user_id, expires, None).await.unwrap()
}

/// A browser session for `user_id` whose login had a passkey touched just
/// now: it carries the staff permissions too (#186).
pub async fn touched_session(store: &Store, user_id: &uuid::Uuid) -> String {
    let now = chrono::Utc::now();
    store
        .issue_session(user_id, now + chrono::Duration::days(1), Some(now))
        .await
        .unwrap()
}

/// An API key for `user_id`, for their first environment, carrying
/// `permissions` only.
pub async fn key(store: &Store, user_id: &uuid::Uuid, permissions: &[&str]) -> String {
    let environment = EnvironmentId::first_of(user_id);
    let permissions = permissions.iter().map(|p| p.to_string()).collect();
    store
        .issue_api_key(user_id, &environment, "test", &permissions, None)
        .await
        .unwrap()
}

/// An access token the tests' IAM made out to `client` for `user_id`,
/// carrying `permissions`.
pub fn access_token(user_id: &uuid::Uuid, client: &str, permissions: &[&str]) -> String {
    crate::oidc::Keys::new(crate::identity::LOCAL_SECRET).sign(&serde_json::json!({
        "iss": "http://iam.test", "sub": user_id.to_string(), "aud": client,
        "token_use": "access", "permissions": permissions,
        "exp": chrono::Utc::now().timestamp() + 600,
    }))
}

/// A new account holding role `member`, as a paying user does
/// (ADR-0003); its user id.
pub async fn member(store: &Store, email: &str) -> uuid::Uuid {
    let id = user(store, email).await;
    grant(store, &id, "member").await;
    id
}

/// Give `user_id` role `role`, until it's taken away.
pub async fn grant(store: &Store, user_id: &uuid::Uuid, role: &str) {
    let pool = store.pool_for_user(user_id).await.unwrap();
    iam::grant_role(&pool, user_id, role, None, "test")
        .await
        .unwrap();
}

impl Store {
    /// A new identity's trial: role `member` for 7 days from `from`, as
    /// IAM gives it at the first login to the console; once.
    pub async fn start_trial(
        &self,
        user_id: &uuid::Uuid,
        from: chrono::DateTime<chrono::Utc>,
    ) -> anyhow::Result<bool> {
        let pool = self.pool_for_user(user_id).await?;
        iam::start_trial(&pool, user_id, from).await
    }

    /// Membership runs to at least `until`, paid through `granted_by`, as
    /// IAM's billing moves it.
    pub async fn extend_membership(
        &self,
        user_id: &uuid::Uuid,
        until: chrono::DateTime<chrono::Utc>,
        granted_by: &str,
    ) -> anyhow::Result<bool> {
        let pool = self.pool_for_user(user_id).await?;
        iam::extend_role(&pool, user_id, iam::MEMBER, until, granted_by).await
    }
}

/// Let `user_id` into `environment` as `role`, until `until` if given, as an
/// invitation will; both on one database.
pub async fn let_in(
    store: &Store,
    user_id: &uuid::Uuid,
    environment: &EnvironmentId,
    role: &str,
    until: Option<chrono::DateTime<chrono::Utc>>,
) {
    let pool = store.pool_for_user(user_id).await.unwrap();
    sqlx::query(
        "INSERT INTO environment_grants (environment_id, user_id, role, until, granted_by)
         VALUES ($1, $2, $3, $4, 'test')",
    )
    .bind(environment)
    .bind(user_id)
    .bind(role)
    .bind(until)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO user_environments (user_id, environment_id) VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind(user_id)
    .bind(environment)
    .execute(&pool)
    .await
    .unwrap();
}

/// Move the end of `user_id`'s membership to `ended`, as the iam command
/// does: a trial in the past.
pub async fn lapse(store: &Store, user_id: &uuid::Uuid, ended: chrono::DateTime<chrono::Utc>) {
    let pool = store.pool_for_user(user_id).await.unwrap();
    iam::grant_role(&pool, user_id, iam::MEMBER, Some(ended), "test")
        .await
        .unwrap();
}

/// Take role `role` away from `user_id`.
pub async fn revoke(store: &Store, user_id: &uuid::Uuid, role: &str) {
    let pool = store.pool_for_user(user_id).await.unwrap();
    assert!(iam::revoke_role(&pool, user_id, role).await.unwrap());
}

/// A new account with neither an email nor a username; its user id.
pub async fn bare_user(store: &Store) -> uuid::Uuid {
    let id = uuid::Uuid::new_v4();
    let users = store.pool_for_user(&id).await.unwrap();
    sqlx::query("INSERT INTO users (id, created_at) VALUES ($1, now())")
        .bind(id)
        .execute(&users)
        .await
        .unwrap();
    id
}
