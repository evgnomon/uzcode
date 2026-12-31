// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The whole service on a database of its own, on the Postgres at
//! `UZ_IAM_TEST_DATABASE_URL` (`make -C lib/api test-db`). Without it they
//! skip themselves.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sqlx::postgres::{PgConnectOptions, PgConnection, PgPoolOptions};
use sqlx::{Connection, PgPool};
use tower::ServiceExt;

use super::config::Settings;
use super::mail::{Mailer, Sent};
use super::passkey::{self, soft::Authenticator};
use super::store::Store;
use super::{
    App, accounts, authenticator, break_glass, captcha, command, first_owner, import, routes,
};

const CALLBACK: &str = "https://git.example.com/user/oauth2/clusterlean/callback";
const SECRET: &str = "forgejo-secret";
const CONSOLE_CALLBACK: &str = "https://api.example.com/auth/callback";
const CONSOLE_SECRET: &str = "console-secret";
const CONSOLE_HOME: &str = "https://example.com/";
/// `uz iam`'s client: no secret, back to the loopback address.
const UZ_CALLBACK: &str = "http://127.0.0.1/callback";

/// A new, empty database's URL.
async fn fresh_database() -> Option<String> {
    let url = std::env::var("UZ_IAM_TEST_DATABASE_URL").ok()?;
    let options: PgConnectOptions = url.parse().unwrap();
    let mut admin = match PgConnection::connect_with(&options).await {
        Ok(conn) => conn,
        Err(err) => {
            eprintln!("skipped, no test database: {err}");
            return None;
        }
    };
    let name = format!("iam_test_{}", uuid::Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let (base, _) = url.rsplit_once('/').unwrap();
    Some(format!("{base}/{name}"))
}

struct TestApp {
    app: Arc<App>,
    mail: Arc<Mutex<Vec<Sent>>>,
    /// The secret of each account's authenticator app, by email.
    apps: Mutex<BTreeMap<String, Vec<u8>>>,
}

async fn app() -> Option<TestApp> {
    app_with(|_| {}).await
}

/// The app, with `change` made to its settings.
async fn app_with(change: impl FnOnce(&mut Settings)) -> Option<TestApp> {
    let url = fresh_database().await?;
    let dir = std::env::temp_dir().join(format!("iam-clients-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("forgejo"),
        json!({"secret": SECRET, "redirect_uris": [CALLBACK], "permission": "login.forgejo"})
            .to_string(),
    )
    .unwrap();
    std::fs::write(
        dir.join("console"),
        json!({
            "secret": CONSOLE_SECRET,
            "redirect_uris": [CONSOLE_CALLBACK],
            "anyone": true,
            "starts_trial": true,
            "subjects": true,
            "post_logout_redirect_uris": [CONSOLE_HOME],
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        dir.join("uz"),
        json!({"public": true, "redirect_uris": [UZ_CALLBACK], "permission": "iam.manage"})
            .to_string(),
    )
    .unwrap();
    let mut settings = Settings::from_env().unwrap();
    settings.database_url = url;
    settings.public_url = "http://localhost:8100".into();
    settings.cookie_domain = None;
    settings.smtp = None;
    settings.oidc_clients_dir = dir.display().to_string();
    settings.stripe = None;
    // An easy bot check, as a debug build hashes slowly.
    settings.captcha_max_number = 1000;
    settings.app_required = true;
    change(&mut settings);
    let store = Store::connect(&settings.database_url).await.unwrap();
    store.migrate().await.unwrap();
    let mail = Arc::new(Mutex::new(Vec::new()));
    // As main does: the HTTP client below needs a TLS provider.
    let _ = rustls_graviola::default_provider().install_default();
    let app = Arc::new(App {
        settings,
        store,
        mailer: Mailer::Memory(mail.clone()),
        limits: accounts::Limits::default(),
        http: reqwest::Client::new(),
        price: Default::default(),
    });
    Some(TestApp {
        app,
        mail,
        apps: Mutex::default(),
    })
}

impl TestApp {
    fn last_code(&self, to: &str) -> String {
        let mail = self.mail.lock().unwrap();
        let sent = mail
            .iter()
            .rev()
            .find(|m| m.to == to && m.subject.contains(" is your "))
            .expect("a mail with a code");
        sent.subject[..6].to_string()
    }

    /// The mails `to` got with `says` in the subject.
    fn mails(&self, to: &str, says: &str) -> usize {
        let mail = self.mail.lock().unwrap();
        mail.iter()
            .filter(|m| m.to == to && m.subject.contains(says))
            .count()
    }

    /// What the app of `email` shows `steps` codes from now.
    fn shows(&self, email: &str, steps: i64) -> String {
        let step = authenticator::step_of(chrono::Utc::now()) + steps;
        authenticator::code_at(&self.apps.lock().unwrap()[email], step)
    }

    /// The code of `email`'s app now, one it hasn't used: the tests don't
    /// wait half a minute for the next.
    async fn app_code(&self, email: &str) -> String {
        sqlx::query(
            "UPDATE authenticators SET last_step = 0
              WHERE user_id = (SELECT id FROM users WHERE email = $1)",
        )
        .bind(email)
        .execute(&self.app.store.pool)
        .await
        .unwrap();
        self.shows(email, 0)
    }
}

/// Six digits that are none of the codes `email`'s app shows around now.
fn wrong_code(t: &TestApp, email: &str) -> String {
    let near: Vec<String> = (-2..=2).map(|n| t.shows(email, n)).collect();
    (0..)
        .map(|n| format!("{n:06}"))
        .find(|c| !near.contains(c))
        .unwrap()
}

/// Sets up an app at `base` (`/auth/app` in a login, `/account/app` on the
/// account's page), begun with `code`; the answer to its first code.
async fn set_up_app(
    t: &TestApp,
    browser: &mut Browser,
    base: &str,
    email: &str,
    code: &str,
) -> Answer {
    let shown = browser
        .post(&format!("{base}/setup"), json!({"code": code}))
        .await;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
    let secret = authenticator::secret_of(shown.body["secret"].as_str().unwrap());
    t.apps.lock().unwrap().insert(email.into(), secret);
    browser
        .post(
            &format!("{base}/confirm"),
            json!({"code": t.shows(email, 0)}),
        )
        .await
}

/// The first step of a login: the password.
async fn password(browser: &mut Browser, email: &str, password: &str) -> Answer {
    browser
        .post(
            "/auth/email/login",
            json!({"email": email, "password": password}),
        )
        .await
}

/// Logs in with the password and the app's code.
async fn log_in(t: &TestApp, browser: &mut Browser, email: &str, with: &str) {
    let answer = password(browser, email, with).await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    assert_eq!(answer.body["app"], true, "{}", answer.body);
    let code = t.app_code(email).await;
    let answer = browser.post(APP, json!({"code": code})).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// Whether `browser` is logged in.
async fn logged_in(browser: &mut Browser) -> bool {
    !browser.get("/account").await.body["user"].is_null()
}

const APP: &str = "/auth/app/verify";

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn location(&self) -> String {
        self.headers[header::LOCATION].to_str().unwrap().to_string()
    }
}

/// A browser: it keeps the cookies it's given.
struct Browser {
    app: Arc<App>,
    cookies: BTreeMap<String, String>,
}

impl Browser {
    fn new(t: &TestApp) -> Self {
        Browser {
            app: t.app.clone(),
            cookies: BTreeMap::new(),
        }
    }

    async fn send(&mut self, request: axum::http::request::Builder, body: Body) -> Answer {
        let cookie: Vec<String> = self
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let request = request
            .header(header::COOKIE, cookie.join("; "))
            .body(body)
            .unwrap();
        let answer = request_app(&self.app, request).await;
        for value in answer.headers.get_all(header::SET_COOKIE) {
            let value = value.to_str().unwrap();
            let pair = value.split(';').next().unwrap();
            let (name, v) = pair.split_once('=').unwrap();
            if v.is_empty() || value.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.into(), v.into());
            }
        }
        answer
    }

    async fn get(&mut self, path: &str) -> Answer {
        self.send(Request::get(path), Body::empty()).await
    }

    async fn post(&mut self, path: &str, body: Value) -> Answer {
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        self.send(request, Body::from(body.to_string())).await
    }
}

async fn request_app(app: &Arc<App>, request: Request<Body>) -> Answer {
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

/// A challenge from `/auth/challenge`, solved as the page's worker does.
async fn solved(browser: &mut Browser) -> String {
    let answer = browser.get("/auth/challenge").await;
    assert_eq!(answer.status, StatusCode::OK);
    let challenge: captcha::Challenge = serde_json::from_value(answer.body).unwrap();
    captcha::solve(&challenge).expect("a number that solves it")
}

async fn sign_up(t: &TestApp, browser: &mut Browser, username: &str, email: &str) {
    let altcha = solved(browser).await;
    let answer = browser
        .post(
            "/auth/email/signup",
            json!({"username": username, "email": email, "password": "0123456789", "altcha": altcha}),
        )
        .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    let code = t.last_code(email);
    let answer = browser
        .post("/auth/email/verify", json!({"code": code}))
        .await;
    if t.app.settings.app_required {
        assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
        assert_eq!(answer.body["setup"], true, "{}", answer.body);
        let answer = set_up_app(t, browser, "/auth/app", email, "").await;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
    } else {
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
    }
}

fn claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

async fn swap(t: &TestApp, form: String) -> Answer {
    swap_as(t, "forgejo", SECRET, form).await
}

fn basic(client: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{client}:{secret}")))
}

async fn swap_as(t: &TestApp, client: &str, secret: &str, form: String) -> Answer {
    let request = Request::post("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, basic(client, secret))
        .body(Body::from(form))
        .unwrap();
    request_app(&t.app, request).await
}

/// What `/oauth/subjects/{id}` says, asked as `client`.
async fn subject(t: &TestApp, id: &str, client: Option<(&str, &str)>) -> Answer {
    let mut request = Request::get(format!("/oauth/subjects/{id}"));
    if let Some((client, secret)) = client {
        request = request.header(header::AUTHORIZATION, basic(client, secret));
    }
    request_app(&t.app, request.body(Body::empty()).unwrap()).await
}

/// Adds a new software passkey to `browser`'s account.
async fn add_passkey(t: &TestApp, browser: &mut Browser) -> Authenticator {
    let key = Authenticator::new();
    let challenge = browser
        .post(
            "/account/passkeys/challenge",
            json!({"purpose": "register"}),
        )
        .await;
    assert_eq!(challenge.status, StatusCode::OK, "{}", challenge.body);
    let challenge = challenge.body["challenge"].as_str().unwrap();
    let origin = passkey::origin(&t.app.settings);
    let added = browser
        .post(
            "/account/passkeys",
            key.register(challenge, &passkey::rp_id(&t.app.settings), &origin),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    key
}

/// A touch of `key` in `browser`'s session.
async fn touch(t: &TestApp, browser: &mut Browser, key: &mut Authenticator) -> Answer {
    let challenge = browser
        .post("/account/passkeys/challenge", json!({"purpose": "assert"}))
        .await;
    assert_eq!(challenge.status, StatusCode::OK, "{}", challenge.body);
    let challenge = challenge.body["challenge"].as_str().unwrap();
    let origin = passkey::origin(&t.app.settings);
    let answer = browser
        .post(
            "/auth/passkey",
            key.assert(challenge, &passkey::rp_id(&t.app.settings), &origin),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer
}

fn authorize_path() -> String {
    let callback: String = url::form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect();
    format!(
        "/oauth/authorize?response_type=code&client_id=forgejo&redirect_uri={callback}\
         &scope=openid%20email%20profile&state=xyz&nonce=n-1"
    )
}

#[tokio::test]
async fn a_sign_up_makes_an_identity_with_no_permissions() {
    let Some(t) = app().await else {
        return;
    };
    let mut ada = Browser::new(&t);
    assert_eq!(ada.get("/account").await.body["user"], Value::Null);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    let me = ada.get("/account").await.body;
    assert_eq!(me["user"]["email"], "ada@example.com");
    assert_eq!(me["user"]["username"], "ada");
    assert_eq!(me["permissions"], json!([]), "{me}");
    assert_eq!(me["membership"]["state"], "none", "{me}");

    // A log in elsewhere, then a reset that logs out everywhere.
    let mut other = Browser::new(&t);
    log_in(&t, &mut other, "ada@example.com", "0123456789").await;
    let mut forgot = Browser::new(&t);
    forgot
        .post(
            "/auth/email/reset",
            json!({"email": "ada@example.com", "password": "a new password"}),
        )
        .await;
    let code = t.last_code("ada@example.com");
    let answer = forgot
        .post("/auth/email/verify", json!({"code": code}))
        .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED);
    assert_eq!(answer.body["app"], true);
    let code = t.app_code("ada@example.com").await;
    let answer = forgot.post(APP, json!({"code": code})).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(ada.get("/account").await.body["user"], Value::Null);
    assert_eq!(other.get("/account").await.body["user"], Value::Null);
    assert_eq!(forgot.get("/account").await.body["user"]["username"], "ada");

    // The same email or username can't sign up twice.
    let mut copy = Browser::new(&t);
    let altcha = solved(&mut copy).await;
    let answer = copy
        .post(
            "/auth/email/signup",
            json!({"username": "ada", "email": "bob@example.com", "password": "0123456789", "altcha": altcha}),
        )
        .await;
    assert_eq!(answer.status, StatusCode::CONFLICT);

    // Logging out ends the session.
    forgot.post("/auth/logout", json!({})).await;
    assert_eq!(forgot.get("/account").await.body["user"], Value::Null);
}

/// Sign up refuses a missing, wrong, reused or expired bot check before
/// hashing a password or mailing anything (#202).
#[tokio::test]
async fn signup_needs_a_solved_challenge() {
    let Some(t) = app().await else {
        return;
    };
    let mut browser = Browser::new(&t);
    let form = |email: &str, altcha: &str| {
        json!({"username": email.split('@').next().unwrap(), "email": email,
               "password": "0123456789", "altcha": altcha})
    };
    let refused = |answer: &Answer, what: &str| {
        assert_eq!(
            answer.status,
            StatusCode::FORBIDDEN,
            "{what}: {}",
            answer.body
        );
    };

    // None at all.
    let answer = browser
        .post(
            "/auth/email/signup",
            json!({"username": "ada", "email": "ada@example.com", "password": "0123456789"}),
        )
        .await;
    refused(&answer, "without one");

    // A wrong number, and another key's.
    let answer = browser.get("/auth/challenge").await;
    assert_eq!(answer.headers[header::CACHE_CONTROL], "no-store");
    let challenge: captcha::Challenge = serde_json::from_value(answer.body).unwrap();
    assert_eq!(challenge.maxnumber, 1000);
    let right = captcha::solve(&challenge).unwrap();
    let wrong = (0..=challenge.maxnumber)
        .map(|n| captcha::payload(&challenge, n))
        .find(|p| *p != right)
        .unwrap();
    let answer = browser
        .post("/auth/email/signup", form("ada@example.com", &wrong))
        .await;
    refused(&answer, "a wrong number");
    let theirs = captcha::solve(&captcha::issue("someone else's key", 1000)).unwrap();
    let answer = browser
        .post("/auth/email/signup", form("ada@example.com", &theirs))
        .await;
    refused(&answer, "another key's");
    let answer = browser
        .post("/auth/email/signup", form("ada@example.com", "bm90IGl0"))
        .await;
    refused(&answer, "garbage");

    // Run out.
    let past = chrono::Utc::now() - chrono::Duration::minutes(1);
    let old = captcha::solve(&captcha::make(&t.app.settings.secret_key, 1000, past)).unwrap();
    let answer = browser
        .post("/auth/email/signup", form("ada@example.com", &old))
        .await;
    refused(&answer, "an expired one");
    assert!(t.mail.lock().unwrap().is_empty(), "no mail went out");

    // The right one works, once.
    let answer = browser
        .post("/auth/email/signup", form("ada@example.com", &right))
        .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    assert_eq!(t.mail.lock().unwrap().len(), 1);
    let answer = browser
        .post("/auth/email/signup", form("bob@example.com", &right))
        .await;
    refused(&answer, "a reused one");
    assert_eq!(t.mail.lock().unwrap().len(), 1, "no mail for a reused one");

    // And the code it mailed goes on with the sign up.
    let code = t.last_code("ada@example.com");
    let answer = browser
        .post("/auth/email/verify", json!({"code": code}))
        .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    let answer = set_up_app(&t, &mut browser, "/auth/app", "ada@example.com", "").await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
    assert_eq!(
        browser.get("/account").await.body["user"]["username"],
        "ada"
    );
}

/// Solving the puzzle in bulk still meets a limit per email and per
/// caller's address (#202).
#[tokio::test]
async fn signup_is_limited() {
    let Some(t) = app().await else {
        return;
    };
    let mut browser = Browser::new(&t);
    let mut post = async |email: &str, from: &str| {
        let altcha = solved(&mut browser).await;
        let body =
            json!({"username": "ada", "email": email, "password": "0123456789", "altcha": altcha});
        let request = Request::post("/auth/email/signup")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", from);
        browser
            .send(request, Body::from(body.to_string()))
            .await
            .status
    };
    // Per email: three, then a break.
    for _ in 0..3 {
        assert_eq!(
            post("ada@example.com", "10.0.0.1").await,
            StatusCode::ACCEPTED
        );
    }
    assert_eq!(
        post("ada@example.com", "10.0.0.2").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Per address: twenty, whatever the email.
    for n in 0..17 {
        let email = format!("user{n}@example.com");
        assert_eq!(
            post(&email, "10.0.0.1").await,
            StatusCode::ACCEPTED,
            "{email}"
        );
    }
    assert_eq!(
        post("eve@example.com", "10.0.0.1").await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        post("eve@example.com", "10.0.0.3").await,
        StatusCode::ACCEPTED
    );
}

/// A post as if from `from`, the caller's address as the edge saw it.
async fn post_from(browser: &mut Browser, path: &str, from: &str, body: Value) -> Answer {
    let request = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", from);
    browser.send(request, Body::from(body.to_string())).await
}

/// Nothing a stranger sends keeps the owner from logging in: not wrong
/// passwords for their address, nor resets for it; and a reset for an
/// address without an account keeps no row, with the same answers (#215).
#[tokio::test]
async fn a_stranger_cannot_lock_the_owner_out() {
    let Some(t) = app().await else {
        return;
    };
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    let mut eve = Browser::new(&t);
    let wrong = json!({"email": "ada@example.com", "password": "not her password"});
    for n in 0..10 {
        let answer = post_from(&mut eve, "/auth/email/login", "10.0.0.66", wrong.clone()).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "try {n}");
    }
    let answer = post_from(&mut eve, "/auth/email/login", "10.0.0.66", wrong.clone()).await;
    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);

    // Ada, from her own address, still gets in.
    let right = json!({"email": "ada@example.com", "password": "0123456789"});
    let login = async |browser: &mut Browser| {
        let answer = post_from(browser, "/auth/email/login", "10.0.0.1", right.clone()).await;
        assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
        let code = t.app_code("ada@example.com").await;
        let answer = post_from(browser, APP, "10.0.0.1", json!({"code": code})).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    };
    login(&mut Browser::new(&t)).await;

    // Five resets for her address: a sixth waits, but her login doesn't.
    let reset = json!({"email": "ada@example.com", "password": "eve's new password"});
    for n in 0..5 {
        let answer = post_from(&mut eve, "/auth/email/reset", "10.0.0.66", reset.clone()).await;
        assert_eq!(
            answer.status,
            StatusCode::ACCEPTED,
            "reset {n}: {}",
            answer.body
        );
    }
    let answer = post_from(&mut eve, "/auth/email/reset", "10.0.0.67", reset).await;
    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
    login(&mut Browser::new(&t)).await;

    // A reset for nobody: the same answer, no mail, no row, and its code
    // page says wrong as a live one would.
    let mut nobody = Browser::new(&t);
    let answer = post_from(
        &mut nobody,
        "/auth/email/reset",
        "10.0.0.2",
        json!({"email": "nobody@example.com", "password": "a new password"}),
    )
    .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    assert_eq!(answer.body["email"], "nobody@example.com");
    assert!(nobody.cookies.contains_key("iam_otp"));
    assert_eq!(t.mails("nobody@example.com", ""), 0, "no mail");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM email_codes WHERE email = $1")
        .bind("nobody@example.com")
        .fetch_one(&t.app.store.pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "no row");
    let answer = post_from(&mut nobody, VERIFY, "10.0.0.2", json!({"code": "000000"})).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
}

const VERIFY: &str = "/auth/email/verify";

/// Login and reset from one address meet a limit before any password is
/// hashed or checked, whatever the emails (#215).
#[tokio::test]
async fn login_and_reset_are_limited_per_address_before_hashing() {
    let Some(t) = app().await else {
        return;
    };
    let mut bot = Browser::new(&t);
    let limits = &t.app.limits;
    for n in 0..30 {
        let body = json!({"email": format!("user{n}@example.com"), "password": "a guess at it"});
        let answer = post_from(&mut bot, "/auth/email/login", "10.0.0.9", body).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "login {n}");
    }
    let hashed = limits.hashed();
    let body = json!({"email": "eve@example.com", "password": "a guess at it"});
    let answer = post_from(&mut bot, "/auth/email/login", "10.0.0.9", body.clone()).await;
    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        limits.hashed(),
        hashed,
        "refused before checking a password"
    );
    let answer = post_from(&mut bot, "/auth/email/login", "10.0.0.10", body).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "another address");

    for n in 0..10 {
        let body = json!({"email": format!("user{n}@example.com"), "password": "a new password"});
        let answer = post_from(&mut bot, "/auth/email/reset", "10.0.0.9", body).await;
        assert_eq!(
            answer.status,
            StatusCode::ACCEPTED,
            "reset {n}: {}",
            answer.body
        );
    }
    let hashed = limits.hashed();
    let body = json!({"email": "eve@example.com", "password": "a new password"});
    let answer = post_from(&mut bot, "/auth/email/reset", "10.0.0.9", body.clone()).await;
    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limits.hashed(), hashed, "refused before hashing a password");
    let answer = post_from(&mut bot, "/auth/email/reset", "10.0.0.10", body).await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "another address");
}

#[tokio::test]
async fn discovery_and_keys() {
    let Some(t) = app().await else {
        return;
    };
    let mut anyone = Browser::new(&t);
    let discovery = anyone.get("/.well-known/openid-configuration").await;
    assert_eq!(discovery.status, StatusCode::OK);
    assert_eq!(discovery.body["issuer"], "http://localhost:8100");
    assert_eq!(
        discovery.body["jwks_uri"],
        "http://localhost:8100/oauth/jwks"
    );
    let jwks = anyone.get("/oauth/jwks").await;
    assert_eq!(jwks.body["keys"][0]["alg"], "ES256");
    assert_eq!(anyone.get("/health").await.status, StatusCode::OK);
    let page = anyone.get("/login").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
}

#[tokio::test]
async fn the_membership_page_sends_people_back_only_to_known_sites() {
    let Some(t) = app().await else {
        return;
    };
    let mut anyone = Browser::new(&t);
    assert_eq!(anyone.get("/membership").await.status, StatusCode::OK);
    let logo = anyone.get("/logo.jpeg").await;
    assert_eq!(logo.headers[header::CONTENT_TYPE], "image/jpeg");
    let home = anyone.get("/home").await;
    assert!(home.status.is_redirection());
    assert_eq!(home.location(), format!("{}/", t.app.settings.home_url));
    // The console's front page is a client's site: uzcode.ai's "Upgrade"
    // comes back there.
    let back = anyone
        .get("/back?to=https%3A%2F%2Fexample.com%2Faccount%3Fupgrade%3D1")
        .await;
    assert!(back.status.is_redirection());
    assert_eq!(back.location(), "https://example.com/account?upgrade=1");
    for elsewhere in ["https%3A%2F%2Fevil.example%2F", "%2F%2Fevil.example", ""] {
        let back = anyone.get(&format!("/back?to={elsewhere}")).await;
        assert_eq!(back.location(), "/", "{elsewhere}");
    }
    assert_eq!(anyone.get("/back").await.location(), "/");
    // Without Stripe's settings paying is off: the page says how to ask.
    assert_eq!(
        anyone.post("/billing/checkout", json!({})).await.status,
        StatusCode::UNAUTHORIZED
    );
    sign_up(&t, &mut anyone, "mia", "mia@example.com").await;
    let account = anyone.get("/account").await;
    assert_eq!(account.body["billing"], false);
    assert_eq!(account.body["membership"]["state"], "none");
    assert_eq!(account.body["subscription"], Value::Null);
    let checkout = anyone.post("/billing/checkout", json!({})).await;
    assert_eq!(checkout.status, StatusCode::CONFLICT);
    // And names no amount, in the page or to it.
    let price = anyone.get("/billing/price").await;
    assert_eq!(price.status, StatusCode::OK);
    assert_eq!(price.body, json!({"price": null}));
    assert!(!include_str!("pages/index.html").contains(['€', '$']));
    let portal = anyone.post("/billing/portal", json!({})).await;
    assert_eq!(portal.body["url"], "http://localhost:8100/membership");
}

/// What the fake Stripe answers for a subscription, and what it was asked
/// for a checkout and a portal.
#[derive(Default)]
struct FakeStripe {
    status: String,
    period_end: i64,
    cancel_at_period_end: bool,
    checkout: Vec<(String, String)>,
    portal: Vec<(String, String)>,
    /// The subscriptions cancelled.
    cancelled: Vec<String>,
    /// Cancelling fails, as when Stripe is down.
    refuse_cancel: bool,
    /// The prices asked for.
    prices: Vec<String>,
}

type Stripe = Arc<Mutex<FakeStripe>>;

/// Stripe, as much of it as billing uses.
async fn fake_stripe() -> (String, Stripe) {
    use axum::extract::{Form, Path, State};
    use axum::routing::{get, post};
    let shared = Stripe::default();
    let app = axum::Router::new()
        .route(
            "/customers",
            post(|| async { axum::Json(json!({"id": "cus_1"})) }),
        )
        .route(
            "/checkout/sessions",
            post(
                |State(s): State<Stripe>, Form(form): Form<Vec<(String, String)>>| async move {
                    s.lock().unwrap().checkout = form;
                    axum::Json(json!({"url": "https://checkout.stripe.test/s"}))
                },
            ),
        )
        .route(
            "/billing_portal/sessions",
            post(
                |State(s): State<Stripe>, Form(form): Form<Vec<(String, String)>>| async move {
                    s.lock().unwrap().portal = form;
                    axum::Json(json!({"url": "https://billing.stripe.test/p"}))
                },
            ),
        )
        .route(
            "/prices/{id}",
            get(
                |State(s): State<Stripe>, Path(id): Path<String>| async move {
                    s.lock().unwrap().prices.push(id.clone());
                    axum::Json(json!({
                        "id": id, "unit_amount": 700, "currency": "eur",
                        "recurring": {"interval": "month", "interval_count": 1},
                    }))
                },
            ),
        )
        .route(
            "/subscriptions/{id}",
            get(
                |State(s): State<Stripe>, Path(id): Path<String>| async move {
                    let s = s.lock().unwrap();
                    axum::Json(json!({
                        "id": id, "customer": "cus_1", "status": s.status,
                        "cancel_at_period_end": s.cancel_at_period_end,
                        "items": {"data": [{"current_period_end": s.period_end}]},
                    }))
                },
            )
            .delete(
                |State(s): State<Stripe>, Path(id): Path<String>| async move {
                    let mut s = s.lock().unwrap();
                    if s.refuse_cancel {
                        let down = json!({"error": {"message": "down"}});
                        return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(down));
                    }
                    s.status = "canceled".into();
                    s.cancelled.push(id.clone());
                    (
                        StatusCode::OK,
                        axum::Json(json!({"id": id, "status": "canceled"})),
                    )
                },
            ),
        )
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}"), shared)
}

fn stripe_signed(payload: &str, secret: &str) -> String {
    use hmac::{Hmac, Mac};
    let t = chrono::Utc::now().timestamp();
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

fn form_value(form: &[(String, String)], key: &str) -> String {
    form.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

/// A trial, then a checkout during it: the first period starts when the
/// trial ends and the identity is `paid` to each period's end; cancelling
/// lets it run to the end of what was paid for.
#[tokio::test]
async fn paying_through_stripe() {
    let (base, stripe) = fake_stripe().await;
    let Some(t) = app_with(|s| {
        s.stripe_api_base = base;
        s.stripe = Some(super::config::Stripe {
            secret_key: "sk_test".into(),
            price_id: "price_1".into(),
            webhook_secret: "whsec_1".into(),
        });
    })
    .await
    else {
        return;
    };
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    let me = ada.get("/account").await.body;
    assert_eq!(me["billing"], true, "{me}");
    // What it costs is what the price it charges says, asked for once.
    for _ in 0..2 {
        let price = ada.get("/billing/price").await.body;
        assert_eq!(
            price["price"],
            json!({"amount": 700, "currency": "EUR", "interval": "month", "every": 1})
        );
    }
    assert_eq!(stripe.lock().unwrap().prices, ["price_1"]);
    let id: uuid::Uuid = me["user"]["id"].as_str().unwrap().parse().unwrap();
    assert!(t.app.store.start_trial(&id).await.unwrap());
    let me = ada.get("/account").await.body;
    assert_eq!(me["membership"]["state"], "trial", "{me}");
    assert_eq!(me["subscribed"], false);
    let trial_end: chrono::DateTime<chrono::Utc> =
        me["membership"]["until"].as_str().unwrap().parse().unwrap();

    // From uzcode.ai's account page: back there once paid.
    let checkout = ada
        .post(
            "/billing/checkout",
            json!({"next": "https://example.com/account"}),
        )
        .await;
    assert_eq!(checkout.status, StatusCode::OK, "{}", checkout.body);
    assert_eq!(checkout.body["url"], "https://checkout.stripe.test/s");
    let form = stripe.lock().unwrap().checkout.clone();
    assert_eq!(form_value(&form, "line_items[0][price]"), "price_1");
    assert_eq!(form_value(&form, "client_reference_id"), id.to_string());
    assert_eq!(
        form_value(&form, "subscription_data[trial_end]"),
        trial_end.timestamp().to_string()
    );
    assert_eq!(
        form_value(&form, "success_url"),
        "http://localhost:8100/membership?paid=1&next=https%3A%2F%2Fexample.com%2Faccount"
    );
    assert_eq!(
        form_value(&form, "cancel_url"),
        "http://localhost:8100/membership?next=https%3A%2F%2Fexample.com%2Faccount"
    );
    // Nowhere IAM doesn't know: back to the membership page.
    ada.post(
        "/billing/checkout",
        json!({"next": "https://evil.example/"}),
    )
    .await;
    let form = stripe.lock().unwrap().checkout.clone();
    assert_eq!(
        form_value(&form, "success_url"),
        "http://localhost:8100/membership?paid=1"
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
        Request::post("/stripe/webhook")
            .header("stripe-signature", signature)
            .body(Body::from(event.to_string()))
            .unwrap()
    };
    let send = |event: String| {
        let app = t.app.clone();
        async move {
            let signature = stripe_signed(&event, "whsec_1");
            let ok = request_app(&app, hook(&event, signature)).await;
            assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
        }
    };

    let first = event("trialing", trial_end.timestamp(), false);
    let bad = request_app(&t.app, hook(&first, "t=1,v1=00".into())).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    send(first.clone()).await;
    let now = ada.get("/account").await.body["membership"].clone();
    assert_eq!(now["state"], "paid", "{now}");
    assert_eq!(now["until"], trial_end.to_rfc3339(), "{now}");

    // The first charge, then a month on.
    send(event("active", 1_900_000_000, false)).await;
    let me = ada.get("/account").await.body;
    assert_eq!(me["membership"]["state"], "paid");
    assert_eq!(
        me["membership"]["until"], "2030-03-17T17:46:40+00:00",
        "{me}"
    );
    assert_eq!(me["subscribed"], true);
    assert_eq!(me["subscription"]["status"], "active");
    assert_eq!(me["subscription"]["cancelAtPeriodEnd"], false);
    // What the console's API sees.
    let subject = subject(&t, &id.to_string(), Some(("console", CONSOLE_SECRET))).await;
    assert_eq!(
        subject.body["membership"]["state"], "paid",
        "{}",
        subject.body
    );
    // Sent again, it's the same event.
    send(first).await;
    // Paid already: straight back.
    let checkout = ada
        .post("/billing/checkout", json!({"next": "/membership"}))
        .await;
    assert_eq!(checkout.body["url"], "http://localhost:8100/membership");
    // The portal, back to the membership page and on to uzcode.ai.
    let portal = ada
        .post(
            "/billing/portal",
            json!({"next": "https://example.com/account"}),
        )
        .await;
    assert_eq!(portal.body["url"], "https://billing.stripe.test/p");
    let form = stripe.lock().unwrap().portal.clone();
    assert_eq!(form_value(&form, "customer"), "cus_1");
    assert_eq!(
        form_value(&form, "return_url"),
        "http://localhost:8100/membership?next=https%3A%2F%2Fexample.com%2Faccount"
    );

    // Cancelling, and Stripe ending it: it runs to the period's end.
    send(event("active", 1_900_000_000, true)).await;
    send(event("canceled", 1_900_000_000, true)).await;
    // A renewal that didn't pay moves nothing either.
    send(event("past_due", 1_910_000_000, false)).await;
    let me = ada.get("/account").await.body;
    assert_eq!(me["membership"]["state"], "paid");
    assert_eq!(
        me["membership"]["until"], "2030-03-17T17:46:40+00:00",
        "{me}"
    );
    assert_eq!(me["subscription"]["status"], "past_due");
}

#[tokio::test]
async fn a_site_gets_a_login_only_with_its_permission_and_tokens_carry_them() {
    let Some(t) = app().await else {
        return;
    };
    let mut ada = Browser::new(&t);
    // Not logged in: off to log in, and back here after.
    let answer = ada.get(&authorize_path()).await;
    assert!(answer.status.is_redirection());
    assert!(
        answer
            .location()
            .starts_with("/login?next=%2Foauth%2Fauthorize")
    );

    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    // Holding nothing: the "you need access" page, and no code.
    let answer = ada.get(&authorize_path()).await;
    assert_eq!(
        answer.location(),
        "/access?missing=login.forgejo&site=git.example.com"
    );

    let id = t
        .app
        .store
        .find_email_user("ada@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    iam::join_group(&t.app.store.pool, &id, "staff", "test")
        .await
        .unwrap();
    let answer = ada.get(&authorize_path()).await;
    let back = url::Url::parse(&answer.location()).unwrap();
    assert!(back.as_str().starts_with(CALLBACK), "{back}");
    let param = |name: &str| {
        back.query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    assert_eq!(param("state").as_deref(), Some("xyz"));
    let code = param("code").expect("a code");

    let redirect: String = url::form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect();
    let tokens = swap(
        &t,
        format!("grant_type=authorization_code&code={code}&redirect_uri={redirect}"),
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    let id_token = claims(tokens.body["id_token"].as_str().unwrap());
    assert_eq!(id_token["sub"], id.to_string());
    assert_eq!(id_token["aud"], "forgejo");
    assert_eq!(id_token["nonce"], "n-1");
    assert_eq!(id_token["preferred_username"], "ada");
    let held = id_token["permissions"].as_array().unwrap();
    assert!(held.contains(&json!("login.forgejo")), "{id_token}");
    // Staff powers only after a passkey touch (#186).
    assert!(!held.contains(&json!("iam.manage")), "{id_token}");
    assert!(id_token.get("passkey_at").is_none(), "{id_token}");
    assert!(id_token["exp"].as_i64().unwrap() - id_token["iat"].as_i64().unwrap() <= 600);
    // A code is good once.
    let again = swap(
        &t,
        format!("grant_type=authorization_code&code={code}&redirect_uri={redirect}"),
    )
    .await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);

    // The access token reads userinfo, and calls IAM's own API.
    let access = tokens.body["access_token"].as_str().unwrap();
    let info = request_app(
        &t.app,
        Request::get("/oauth/userinfo")
            .header(header::AUTHORIZATION, format!("Bearer {access}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(info.body["email"], "ada@example.com");
    // An ID token isn't an access token.
    let id_raw = tokens.body["id_token"].as_str().unwrap();
    let info = request_app(
        &t.app,
        Request::get("/oauth/userinfo")
            .header(header::AUTHORIZATION, format!("Bearer {id_raw}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(info.status, StatusCode::UNAUTHORIZED);

    // A refresh gets new tokens, once; taking the grant away stops it.
    let refresh = tokens.body["refresh_token"].as_str().unwrap().to_string();
    let renewed = swap(
        &t,
        format!("grant_type=refresh_token&refresh_token={refresh}"),
    )
    .await;
    assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
    let used = swap(
        &t,
        format!("grant_type=refresh_token&refresh_token={refresh}"),
    )
    .await;
    assert_eq!(used.status, StatusCode::BAD_REQUEST);
    iam::leave_group(&t.app.store.pool, &id, "staff")
        .await
        .unwrap();
    let next = renewed.body["refresh_token"].as_str().unwrap();
    let denied = swap(&t, format!("grant_type=refresh_token&refresh_token={next}")).await;
    assert_eq!(denied.status, StatusCode::BAD_REQUEST);
    assert_eq!(denied.body["error"], "invalid_grant");
}

#[tokio::test]
async fn managing_needs_iam_manage() {
    let Some(t) = app().await else {
        return;
    };
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    let mut bob = Browser::new(&t);
    sign_up(&t, &mut bob, "bob", "bob@example.com").await;
    let answer = bob.get("/iam/users/ada@example.com").await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.body["missing"], "iam.manage");

    let ada_id = t
        .app
        .store
        .find_email_user("ada@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    iam::join_group(&t.app.store.pool, &ada_id, "staff", "test")
        .await
        .unwrap();
    let request = |method: Method, path: &str| {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
    };
    // Holding it isn't enough: it takes a passkey touch.
    let answer = ada.get("/iam/roles").await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.body["missing"], "iam.manage");
    assert_eq!(answer.body["passkey"], true);
    let mut key = add_passkey(&t, &mut ada).await;
    touch(&t, &mut ada, &mut key).await;
    let answer = ada
        .send(
            request(Method::PUT, "/iam/users/bob@example.com/roles/member"),
            Body::from(json!({"until": "2099-01-01T00:00:00Z"}).to_string()),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let shown = ada.get("/iam/users/bob@example.com").await.body;
    assert_eq!(shown["roles"][0]["role"], "member");
    assert_eq!(shown["roles"][0]["granted_by"], "ada@example.com (iam api)");
    assert!(shown["permissions"]["hosts.enroll"].is_array(), "{shown}");
    let answer = ada
        .send(
            request(Method::DELETE, "/iam/users/bob@example.com/roles/member"),
            Body::empty(),
        )
        .await;
    assert_eq!(answer.body["held"], true);
    let answer = ada
        .send(
            request(Method::PUT, "/iam/users/bob@example.com/roles/emperor"),
            Body::empty(),
        )
        .await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    // Another site's page can't post with ada's cookie.
    let answer = ada
        .send(
            request(Method::PUT, "/iam/users/bob@example.com/groups/staff")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::HOST, "localhost:8100"),
            Body::empty(),
        )
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

async fn user_id(t: &TestApp, email: &str) -> uuid::Uuid {
    t.app
        .store
        .find_email_user(email)
        .await
        .unwrap()
        .unwrap()
        .id
}

/// #206's done: staff can't give staff or owner, an owner can, and nobody
/// gives what they don't hold.
#[tokio::test]
async fn only_owners_make_staff_and_nobody_climbs() {
    let Some(t) = app().await else {
        return;
    };
    let pool = &t.app.store.pool;
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    for (name, email) in [("bob", "bob@example.com"), ("carol", "carol@example.com")] {
        sign_up(&t, &mut Browser::new(&t), name, email).await;
    }
    let ada_id = user_id(&t, "ada@example.com").await;
    iam::join_group(pool, &ada_id, "staff", "test")
        .await
        .unwrap();
    let mut key = add_passkey(&t, &mut ada).await;
    touch(&t, &mut ada, &mut key).await;
    let put = |path: &str| {
        Request::builder()
            .method(Method::PUT)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
    };
    let delete = |path: &str| Request::builder().method(Method::DELETE).uri(path);

    // Staff: everyday grants, but not staff or owner.
    for path in [
        "/iam/users/bob@example.com/roles/staff",
        "/iam/users/bob@example.com/roles/owner",
        "/iam/users/bob@example.com/groups/staff",
    ] {
        let answer = ada.send(put(path), Body::empty()).await;
        assert_eq!(
            answer.status,
            StatusCode::FORBIDDEN,
            "{path}: {}",
            answer.body
        );
        assert_eq!(answer.body["missing"], "iam.grant_privileged", "{path}");
    }
    let answer = ada
        .send(
            delete("/iam/users/ada@example.com/groups/staff"),
            Body::empty(),
        )
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    let answer = ada
        .send(
            put("/iam/users/bob@example.com/roles/member"),
            Body::empty(),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    // An owner can.
    iam::grant_role(pool, &ada_id, "owner", None, "test")
        .await
        .unwrap();
    for path in [
        "/iam/users/bob@example.com/groups/staff",
        "/iam/users/carol@example.com/roles/owner",
    ] {
        let answer = ada.send(put(path), Body::empty()).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.body);
    }
    let answer = ada
        .send(
            delete("/iam/users/carol@example.com/roles/owner"),
            Body::empty(),
        )
        .await;
    assert_eq!(answer.body["held"], true, "{}", answer.body);

    // Holding iam.manage alone gives nothing it doesn't hold: not member.
    sqlx::query(
        "INSERT INTO roles VALUES ('manager', ARRAY['iam.manage'], 'test: managing alone')",
    )
    .execute(pool)
    .await
    .unwrap();
    let mut dave = Browser::new(&t);
    sign_up(&t, &mut dave, "dave", "dave@example.com").await;
    let dave_id = user_id(&t, "dave@example.com").await;
    iam::grant_role(pool, &dave_id, "manager", None, "test")
        .await
        .unwrap();
    let mut key = add_passkey(&t, &mut dave).await;
    touch(&t, &mut dave, &mut key).await;
    let answer = dave
        .send(
            put("/iam/users/carol@example.com/roles/member"),
            Body::empty(),
        )
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    assert_eq!(answer.body["missing"], "api_keys.manage", "{}", answer.body);
    let answer = dave
        .send(
            put("/iam/users/carol@example.com/roles/manager"),
            Body::empty(),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// The API's tables, as far as the import reads them.
const API_TABLES: &str = "
CREATE TABLE users (id UUID PRIMARY KEY, phone VARCHAR, email VARCHAR, username VARCHAR,
                    password_hash VARCHAR, created_at TIMESTAMPTZ NOT NULL);
CREATE TABLE user_roles (user_id UUID, role VARCHAR, until TIMESTAMPTZ, granted_by TEXT,
                         granted_at TIMESTAMPTZ);
CREATE TABLE group_members (user_id UUID, group_name VARCHAR, granted_by TEXT,
                            granted_at TIMESTAMPTZ);
CREATE TABLE subscriptions (user_id UUID PRIMARY KEY, stripe_customer_id VARCHAR NOT NULL,
                            stripe_subscription_id VARCHAR, status VARCHAR NOT NULL,
                            current_period_end TIMESTAMPTZ,
                            cancel_at_period_end BOOLEAN NOT NULL, updated_at TIMESTAMPTZ NOT NULL);
";

#[tokio::test]
async fn the_apis_accounts_come_over_with_their_ids() {
    let Some(t) = app().await else {
        return;
    };
    let Some(api_url) = fresh_database().await else {
        return;
    };
    let api: PgPool = PgPoolOptions::new().connect(&api_url).await.unwrap();
    sqlx::raw_sql(API_TABLES).execute(&api).await.unwrap();
    let hamed = uuid::Uuid::new_v4();
    let carol = uuid::Uuid::new_v4();
    let phone = uuid::Uuid::new_v4();
    let clash = uuid::Uuid::new_v4();
    let hash = accounts::hash_password("correct horse battery").unwrap();
    for (id, email, username) in [
        (hamed, Some("hamed@example.com"), Some("hamed")),
        (carol, Some("carol@example.com"), None),
        (phone, None, None),
        (clash, Some("ada@example.com"), Some("ada2")),
    ] {
        sqlx::query(
            "INSERT INTO users (id, email, username, password_hash, created_at)
             VALUES ($1, $2, $3, $4, now())",
        )
        .bind(id)
        .bind(email)
        .bind(username)
        .bind(&hash)
        .execute(&api)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO group_members VALUES ($1, 'staff', 'test', now());
         ",
    )
    .bind(hamed)
    .execute(&api)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO user_roles VALUES ($1, 'member', now() + interval '3 days', 'trial', now())",
    )
    .bind(carol)
    .execute(&api)
    .await
    .unwrap();
    // ada signed up at IAM first.
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;

    let done = import::import(&t.app.store, &api).await.unwrap();
    assert_eq!(done.new, 2);
    assert_eq!(done.no_email, 1);
    assert_eq!(done.conflicts, vec![format!("ada@example.com ({clash})")]);
    let held = t.app.store.permissions(&hamed).await.unwrap();
    assert!(held.contains("iam.manage"));
    assert!(
        t.app
            .store
            .permissions(&carol)
            .await
            .unwrap()
            .contains("hosts.enroll")
    );

    // Its password logs in here.
    let mut browser = Browser::new(&t);
    let answer = browser
        .post(
            "/auth/email/login",
            json!({"email": "hamed@example.com", "password": "correct horse battery"}),
        )
        .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED);

    // Again: what changed on the API comes over, and nothing doubles.
    sqlx::query("UPDATE users SET username = 'carol' WHERE id = $1")
        .bind(carol)
        .execute(&api)
        .await
        .unwrap();
    sqlx::query("DELETE FROM group_members")
        .execute(&api)
        .await
        .unwrap();
    let done = import::import(&t.app.store, &api).await.unwrap();
    assert_eq!((done.new, done.updated), (0, 2));
    assert_eq!(
        t.app
            .store
            .who(&carol)
            .await
            .unwrap()
            .unwrap()
            .username
            .as_deref(),
        Some("carol")
    );
    assert!(t.app.store.permissions(&hamed).await.unwrap().is_empty());
    api.close().await;
}

/// uzcode.ai's console: anyone with an identity logs in to it, a first
/// login starts the trial, it may ask what an identity holds, and logging
/// out at IAM sends the browser back to it.
#[tokio::test]
async fn the_console_logs_anyone_in_and_asks_what_they_hold() {
    let Some(t) = app().await else {
        return;
    };
    let callback: String =
        url::form_urlencoded::byte_serialize(CONSOLE_CALLBACK.as_bytes()).collect();
    let authorize = format!(
        "/oauth/authorize?response_type=code&client_id=console&redirect_uri={callback}\
         &scope=openid%20email%20profile&state=s"
    );
    let mut ada = Browser::new(&t);
    // The console's "Sign up" lands on the sign-up page, and back after.
    let answer = ada.get(&format!("{authorize}&prompt=create")).await;
    assert!(
        answer
            .location()
            .starts_with("/signup?next=%2Foauth%2Fauthorize"),
        "{}",
        answer.location()
    );
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    let id = t
        .app
        .store
        .find_email_user("ada@example.com")
        .await
        .unwrap()
        .unwrap()
        .id
        .to_string();
    // Holding nothing, and asked about by a client that may: nothing.
    let console = Some(("console", CONSOLE_SECRET));
    let before = subject(&t, &id, console).await;
    assert_eq!(before.status, StatusCode::OK, "{}", before.body);
    assert_eq!(before.body["permissions"], json!([]));
    assert_eq!(before.body["membership"]["state"], "none");

    // Holding nothing still gets a code, and the swap starts the trial.
    let answer = ada.get(&authorize).await;
    let back = url::Url::parse(&answer.location()).unwrap();
    assert!(back.as_str().starts_with(CONSOLE_CALLBACK), "{back}");
    let code = back
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("a code");
    let tokens = swap_as(
        &t,
        "console",
        CONSOLE_SECRET,
        format!("grant_type=authorization_code&code={code}&redirect_uri={callback}"),
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    let id_token = claims(tokens.body["id_token"].as_str().unwrap());
    assert_eq!(id_token["sub"], id);
    assert_eq!(id_token["aud"], "console");
    assert!(
        id_token["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("hosts.list")),
        "{id_token}"
    );
    let after = subject(&t, &id, console).await.body;
    assert_eq!(after["membership"]["state"], "trial");
    assert_eq!(after["email"], "ada@example.com");
    assert_eq!(after["username"], "ada");
    assert!(
        after["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("hosts.enroll"))
    );

    // Only a client that may ask, with its secret, and only of someone.
    let forgejo = subject(&t, &id, Some(("forgejo", SECRET))).await;
    assert_eq!(forgejo.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        subject(&t, &id, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let wrong = subject(&t, &id, Some(("console", "nope"))).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let nobody = subject(&t, &uuid::Uuid::new_v4().to_string(), console).await;
    assert_eq!(nobody.status, StatusCode::NOT_FOUND);
    // Drive's identity by its name too (#230), and nobody else's.
    let drive = subject(&t, iam::DRIVE_USERNAME, console).await;
    assert_eq!(drive.status, StatusCode::OK, "{}", drive.body);
    assert_eq!(drive.body["username"], iam::DRIVE_USERNAME);
    assert_eq!(drive.body["permissions"], json!(["work.read", "work.run"]));
    assert_eq!(
        subject(&t, "ada", console).await.status,
        StatusCode::NOT_FOUND
    );
    let drive_without = subject(&t, iam::DRIVE_USERNAME, None).await;
    assert_eq!(drive_without.status, StatusCode::UNAUTHORIZED);

    // Logging out at IAM goes back to the console, and only to an
    // address it listed.
    let home: String = url::form_urlencoded::byte_serialize(CONSOLE_HOME.as_bytes()).collect();
    let answer = ada
        .get(&format!(
            "/oauth/logout?client_id=console&post_logout_redirect_uri={home}"
        ))
        .await;
    assert_eq!(answer.location(), CONSOLE_HOME);
    assert_eq!(ada.get("/account").await.body["user"], Value::Null);
    let answer = Browser::new(&t)
        .get("/oauth/logout?client_id=console&post_logout_redirect_uri=https%3A%2F%2Fevil.example")
        .await;
    assert_eq!(answer.location(), "/login");
}

/// `uz iam`'s login: the authorize path for the public client `uz`, back to
/// the loopback address on `port`, asking for a touch.
fn uz_authorize(port: u16, challenge: &str) -> String {
    let back = format!("http://127.0.0.1:{port}/callback");
    let back: String = url::form_urlencoded::byte_serialize(back.as_bytes()).collect();
    format!(
        "/oauth/authorize?response_type=code&client_id=uz&redirect_uri={back}&scope=openid\
         &state=s&code_challenge={challenge}&code_challenge_method=S256&acr_values=phr"
    )
}

/// The code a login was sent back with.
fn code_of(location: &str) -> String {
    url::Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| panic!("no code in {location}"))
}

/// `uz iam`'s swap: a code and a PKCE verifier, and no secret.
async fn uz_swap(t: &TestApp, form: String) -> Answer {
    let request = Request::post("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    request_app(&t.app, request).await
}

async fn with_bearer(t: &TestApp, path: &str, token: &str) -> Answer {
    let request = Request::get(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    request_app(&t.app, request).await
}

/// #186's done: a staff token made without a passkey touch gets 403
/// `missing: iam.manage`, and one made after a touch works.
#[tokio::test]
async fn staff_tokens_need_a_passkey_touch() {
    let Some(t) = app().await else {
        return;
    };
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    let id = t
        .app
        .store
        .find_email_user("ada@example.com")
        .await
        .unwrap()
        .unwrap()
        .id;
    iam::join_group(&t.app.store.pool, &id, "staff", "test")
        .await
        .unwrap();
    let verifier = "a-verifier-long-enough-for-pkce-0123456789";
    let challenge = super::oidc::s256(verifier);

    // A login without a touch, as a password and a mailed code give: a
    // token that may not manage.
    let code = t
        .app
        .store
        .start_oauth_code(&super::oidc::Grant {
            client_id: "uz".into(),
            user_id: id,
            redirect_uri: "http://127.0.0.1:40123/callback".into(),
            scope: "openid".into(),
            nonce: None,
            code_challenge: Some(challenge.clone()),
            touched_at: None,
        })
        .await
        .unwrap();
    let back: String =
        url::form_urlencoded::byte_serialize(b"http://127.0.0.1:40123/callback").collect();
    let tokens = uz_swap(
        &t,
        format!(
            "grant_type=authorization_code&code={code}&redirect_uri={back}&client_id=uz\
             &code_verifier={verifier}"
        ),
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    let untouched = tokens.body["access_token"].as_str().unwrap();
    let answer = with_bearer(&t, "/iam/roles", untouched).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.body["missing"], "iam.manage");

    // Asking for a touch: off to the passkey page first.
    let answer = ada.get(&uz_authorize(40123, &challenge)).await;
    assert!(
        answer
            .location()
            .starts_with("/passkey?next=%2Foauth%2Fauthorize"),
        "{}",
        answer.location()
    );
    let mut key = add_passkey(&t, &mut ada).await;
    // A second passkey takes a touch of the first.
    let refused = ada
        .post(
            "/account/passkeys/challenge",
            json!({"purpose": "register"}),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let touched = touch(&t, &mut ada, &mut key).await;
    assert!(touched.body["touch_until"].is_string(), "{}", touched.body);

    // Now the login goes back, on whatever port, with a code for a token
    // that manages.
    let answer = ada.get(&uz_authorize(40124, &challenge)).await;
    assert!(
        answer
            .location()
            .starts_with("http://127.0.0.1:40124/callback?code="),
        "{}",
        answer.location()
    );
    let code = code_of(&answer.location());
    let back: String =
        url::form_urlencoded::byte_serialize(b"http://127.0.0.1:40124/callback").collect();
    // No secret means PKCE or nothing.
    let without = uz_swap(
        &t,
        format!("grant_type=authorization_code&code={code}&redirect_uri={back}&client_id=uz"),
    )
    .await;
    assert_eq!(without.status, StatusCode::BAD_REQUEST);
    let answer = ada.get(&uz_authorize(40124, &challenge)).await;
    let code = code_of(&answer.location());
    let tokens = uz_swap(
        &t,
        format!(
            "grant_type=authorization_code&code={code}&redirect_uri={back}&client_id=uz\
             &code_verifier={verifier}"
        ),
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    let access = tokens.body["access_token"].as_str().unwrap();
    assert_eq!(claims(access)["acr"], "phr");
    let answer = with_bearer(&t, "/iam/roles", access).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    // Its refresh keeps the touch, and so the power, for its hours.
    let refresh = tokens.body["refresh_token"].as_str().unwrap();
    let renewed = uz_swap(
        &t,
        format!("grant_type=refresh_token&refresh_token={refresh}&client_id=uz"),
    )
    .await;
    assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
    let access = renewed.body["access_token"].as_str().unwrap();
    assert_eq!(
        with_bearer(&t, "/iam/roles", access).await.status,
        StatusCode::OK
    );

    // A loopback address on another path, or another host, isn't ours.
    let elsewhere = ada
        .get(&uz_authorize(40124, &challenge).replace("callback", "other"))
        .await;
    assert_eq!(elsewhere.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_break_glass_way_leaves_a_trace() {
    let Some(t) = app().await else {
        return;
    };
    let store = &t.app.store;
    let pool = &store.pool;
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    sign_up(&t, &mut Browser::new(&t), "bob", "bob@example.com").await;
    let who = "uz-iam (kubectl exec) as uid 65532 in pod iam-0";
    // What the migrations put in the trace (#220) is logged and left out.
    break_glass::log_pending(pool).await.unwrap();
    let migrated = migrated_trace(pool).await;

    // The first owner, made on the database.
    let grant = command::parse(&["grant", "ada@example.com", "role", "owner"]).unwrap();
    let out = command::execute(store, &grant, who).await.unwrap();
    assert!(out.contains("break-glass"), "{out}");
    // One that can't go is in the trace too.
    let wrong = command::parse(&["grant", "nobody@example.com", "group", "staff"]).unwrap();
    assert!(command::execute(store, &wrong, who).await.is_err());
    // Reading isn't a change.
    let show = command::parse(&["show", "ada@example.com"]).unwrap();
    let shown = command::execute(store, &show, who).await.unwrap();
    assert!(shown.contains("owner, given "), "{shown}");
    assert!(shown.contains(&format!("by {who}")), "{shown}");
    assert!(
        shown.contains(&format!(
            "grant role owner, by {who}: ada@example.com holds role owner"
        )),
        "{shown}"
    );

    let rows: Vec<(String, String, Option<uuid::Uuid>, String)> = sqlx::query_as(
        "SELECT who, what, user_id, outcome FROM break_glass WHERE id > $1 ORDER BY id",
    )
    .bind(migrated)
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].0, who);
    assert_eq!(rows[0].1, "grant role owner");
    assert_eq!(rows[0].2, Some(user_id(&t, "ada@example.com").await));
    assert_eq!(rows[1].1, "grant group staff");
    assert_eq!(rows[1].2, None);
    assert!(rows[1].3.starts_with("failed: "), "{}", rows[1].3);

    // The server logs each row once.
    assert_eq!(break_glass::log_pending(pool).await.unwrap(), 2);
    assert_eq!(break_glass::log_pending(pool).await.unwrap(), 0);

    // The management API shows it with the account.
    let mut key = add_passkey(&t, &mut ada).await;
    touch(&t, &mut ada, &mut key).await;
    let answer = ada.get("/iam/users/ada@example.com").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["break_glass"][0]["what"], "grant role owner");
    assert_eq!(answer.body["break_glass"][0]["who"], who);
}

/// The last row the migrations put in the break-glass trace (#220).
async fn migrated_trace(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COALESCE(max(id), 0) FROM break_glass")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Whether `email` holds `owner` directly.
async fn owns(t: &TestApp, email: &str) -> bool {
    let id = user_id(t, email).await;
    iam::grants(&t.app.store.pool, &id)
        .await
        .unwrap()
        .roles
        .iter()
        .any(|r| r.role == first_owner::ROLE)
}

#[tokio::test]
async fn a_new_iams_first_owner_is_the_person_it_is_for() {
    let Some(t) = app_with(|s| s.first_owner = Some(" Ada@Example.com ".into())).await else {
        return;
    };
    let store = &t.app.store;
    let pool = &store.pool;
    let migrated = migrated_trace(pool).await;

    // Someone else signing up first gets nothing.
    sign_up(&t, &mut Browser::new(&t), "bob", "bob@example.com").await;
    assert!(!owns(&t, "bob@example.com").await);
    // Their sign up makes them owner, through the audited path.
    sign_up(&t, &mut Browser::new(&t), "ada", "ada@example.com").await;
    assert!(owns(&t, "ada@example.com").await);
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT who, what, email FROM break_glass WHERE id > $1 ORDER BY id")
            .bind(migrated)
            .fetch_all(pool)
            .await
            .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows[0].0.starts_with("uz-iam first owner"), "{rows:?}");
    assert_eq!(rows[0].1, "grant role owner");
    assert_eq!(rows[0].2, "ada@example.com");
    // And work-owner with it (#220), so someone approves what drive runs.
    assert_eq!(rows[1].1, "grant role work-owner");
    assert_eq!(rows[1].2, "ada@example.com");

    // Once someone owns it, the setting does nothing: not at the next start,
    // and not for anyone else it might name later.
    let who = first_owner::operator();
    assert_eq!(
        first_owner::make(store, "ada@example.com", &who)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        first_owner::make(store, "bob@example.com", &who)
            .await
            .unwrap(),
        None
    );
    assert!(!owns(&t, "bob@example.com").await);
    // An account that was there before is made owner at the start, when
    // nobody is.
    let ada = user_id(&t, "ada@example.com").await;
    assert!(
        iam::revoke_role(pool, &ada, first_owner::ROLE)
            .await
            .unwrap()
    );
    let done = first_owner::make(store, "bob@example.com", &who)
        .await
        .unwrap();
    assert!(done.unwrap().contains("bob@example.com holds role owner"));
    assert!(owns(&t, "bob@example.com").await);
    // Nobody with that email yet: nothing to do, and nothing in the trace.
    sqlx::query("DELETE FROM user_roles")
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(
        first_owner::make(store, "carol@example.com", &who)
            .await
            .unwrap(),
        None
    );
    let traced: i64 = sqlx::query_scalar("SELECT count(*) FROM break_glass WHERE id > $1")
        .bind(migrated)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(traced, 4);
}

/// #220: the work roles are the ones the code names; drive's identity
/// holds `work-agent` alone and can't be given approving, answering or
/// accepting, on any path; and nobody hands `work-agent` out.
#[tokio::test]
async fn drive_runs_work_and_never_approves_answers_or_accepts_it() {
    let Some(t) = app().await else {
        return;
    };
    let store = &t.app.store;
    let pool = &store.pool;
    let roles = iam::roles(pool).await.unwrap();
    for (name, permissions) in iam::WORK_ROLES {
        let def = roles.iter().find(|r| r.name == *name).expect(name);
        assert_eq!(def.permissions, *permissions, "{name}");
    }

    let drive = store
        .find_email_user(iam::DRIVE_EMAIL)
        .await
        .unwrap()
        .unwrap();
    let (username, hash): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT username, password_hash FROM users WHERE id = $1")
            .bind(drive.id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(username.as_deref(), Some(iam::DRIVE_USERNAME));
    // No password: nothing logs in as drive.
    assert_eq!(hash, None);
    let only_run: iam::Permissions = ["work.read", "work.run"].map(String::from).into();
    assert_eq!(iam::permissions(pool, &drive.id).await.unwrap(), only_run);
    let grants = iam::grants(pool, &drive.id).await.unwrap();
    assert_eq!(grants.roles.len(), 1);
    assert!(
        grants.roles[0].granted_by.contains("#220"),
        "{:?}",
        grants.roles
    );
    let trace = store.changes_on(&drive.id).await.unwrap();
    assert_eq!(trace[0].what, "grant role work-agent");

    // Not on the database straight, nor through the break-glass command.
    for role in [iam::WORK_OWNER, iam::WORK_REVIEWER] {
        let err = iam::grant_role(pool, &drive.id, role, None, "test")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("work.run"), "{err}");
        let grant = command::Command::GrantRole {
            email: iam::DRIVE_EMAIL.into(),
            role: role.into(),
            until: None,
        };
        assert!(command::execute(store, &grant, "test").await.is_err());
    }
    assert_eq!(iam::permissions(pool, &drive.id).await.unwrap(), only_run);

    // Nor through the management API, by an owner holding every person's
    // work power; and they can't make anyone drive.
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    let mut bob = Browser::new(&t);
    sign_up(&t, &mut bob, "bob", "bob@example.com").await;
    let ada_id = user_id(&t, "ada@example.com").await;
    for role in [iam::OWNER, iam::WORK_OWNER] {
        iam::grant_role(pool, &ada_id, role, None, "test")
            .await
            .unwrap();
    }
    let mut key = add_passkey(&t, &mut ada).await;
    touch(&t, &mut ada, &mut key).await;
    let put = |path: String| {
        Request::builder()
            .method(Method::PUT)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
    };
    let answer = ada
        .send(
            put(format!(
                "/iam/users/{}/roles/work-reviewer",
                iam::DRIVE_EMAIL
            )),
            Body::from("{}"),
        )
        .await;
    assert_eq!(answer.status, StatusCode::CONFLICT, "{}", answer.body);
    let answer = ada
        .send(
            put("/iam/users/bob@example.com/roles/work-agent".into()),
            Body::from("{}"),
        )
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    let answer = ada
        .send(
            put("/iam/users/bob@example.com/roles/work-reviewer".into()),
            Body::from("{}"),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    // A person with a work role can't be given drive's either.
    let bob_id = user_id(&t, "bob@example.com").await;
    assert!(
        iam::grant_role(pool, &bob_id, iam::WORK_AGENT, None, "test")
            .await
            .is_err()
    );
}

/// #220's decision: the migration gives `work-owner` to whoever owns the
/// IAM when it runs, in the trace, and to nobody else.
#[tokio::test]
async fn the_owners_at_the_migration_get_work_owner() {
    let Some(url) = fresh_database().await else {
        return;
    };
    let store = Store::connect(&url).await.unwrap();
    let pool = &store.pool;
    super::store::MIGRATOR.run_to(6, pool).await.unwrap();
    for (email, role) in [
        ("ada@example.com", Some("owner")),
        ("bob@example.com", None),
    ] {
        let id = uuid::Uuid::new_v4();
        sqlx::query("INSERT INTO users (id, email, created_at) VALUES ($1, $2, now())")
            .bind(id)
            .bind(email)
            .execute(pool)
            .await
            .unwrap();
        if let Some(role) = role {
            iam::grant_role(pool, &id, role, None, "test")
                .await
                .unwrap();
        }
    }
    store.migrate().await.unwrap();
    let holders: Vec<String> = sqlx::query_scalar(
        "SELECT u.email FROM user_roles ur JOIN users u ON u.id = ur.user_id
          WHERE ur.role = 'work-owner'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(holders, ["ada@example.com"]);
    let traced: Vec<String> =
        sqlx::query_scalar("SELECT email FROM break_glass WHERE what = 'grant role work-owner'")
            .fetch_all(pool)
            .await
            .unwrap();
    assert_eq!(traced, ["ada@example.com"]);
}

/// The console's login for `browser`: its tokens (an access token, and a
/// refresh token IAM keeps a record of).
async fn console_tokens(t: &TestApp, browser: &mut Browser) -> Value {
    let callback: String =
        url::form_urlencoded::byte_serialize(CONSOLE_CALLBACK.as_bytes()).collect();
    let answer = browser
        .get(&format!(
            "/oauth/authorize?response_type=code&client_id=console&redirect_uri={callback}\
             &scope=openid%20email%20profile&state=s"
        ))
        .await;
    let code = code_of(&answer.location());
    let tokens = swap_as(
        t,
        "console",
        CONSOLE_SECRET,
        format!("grant_type=authorization_code&code={code}&redirect_uri={callback}"),
    )
    .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    tokens.body
}

/// A user sees what IAM holds on them on the account page, and downloads
/// all of it as one file; only from IAM's own pages, never with a token a
/// site holds.
#[tokio::test]
async fn a_user_sees_and_exports_what_is_held_on_them() {
    let Some(t) = app().await else {
        return;
    };
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    add_passkey(&t, &mut ada).await;
    let tokens = console_tokens(&t, &mut ada).await;

    let me = ada.get("/account").await.body;
    assert_eq!(me["passkeys"].as_array().unwrap().len(), 1, "{me}");
    assert!(me["passkeys"][0].get("public_key").is_none(), "{me}");
    // The console's login started the trial.
    assert_eq!(me["grants"]["roles"][0]["role"], "member", "{me}");
    assert_eq!(me["sessions"].as_array().unwrap().len(), 1, "{me}");
    assert_eq!(me["sessions"][0]["current"], true, "{me}");
    assert!(me["sessions"][0].get("token_hash").is_none(), "{me}");
    assert_eq!(me["authorizations"][0]["client_id"], "console", "{me}");

    let export = ada.get("/account/export").await;
    assert_eq!(export.status, StatusCode::OK, "{}", export.body);
    let disposition = export.headers[header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"account-"),
        "{disposition}"
    );
    let all = &export.body;
    assert_eq!(all["account"]["email"], "ada@example.com", "{all}");
    assert_eq!(all["account"]["username"], "ada");
    assert_eq!(all["account"]["has_password"], true);
    assert_eq!(all["membership"]["state"], "trial");
    assert!(all["permissions"]["hosts.list"].is_array(), "{all}");
    assert!(all["passkeys"][0]["public_key"].is_string(), "{all}");
    assert_eq!(all["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(all["authorizations"][0]["client_id"], "console");
    assert_eq!(all["authenticator"]["recovery_codes_left"], 10, "{all}");
    assert_eq!(all["mail_code"], false);
    assert!(all["not_included"].is_string());
    // Nothing that would let anyone in.
    let text = all.to_string();
    for secret in ["password_hash", "token_hash", "code_hash", "$argon2"] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
    // The app's secret least of all, as it is or as it's kept.
    let secret = t.apps.lock().unwrap()["ada@example.com"].clone();
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT secret FROM authenticators")
        .fetch_one(&t.app.store.pool)
        .await
        .unwrap();
    assert!(!sealed.windows(secret.len()).any(|w| w == secret));
    for bytes in [&secret, &sealed] {
        let base32 = data_encoding::BASE32_NOPAD.encode(bytes);
        for shown in [STANDARD.encode(bytes), base32, format!("{bytes:?}")] {
            assert!(!text.contains(&shown), "the app's secret in {text}");
            assert!(!me.to_string().contains(&shown), "the app's secret in {me}");
        }
    }

    // A site's token doesn't export, and nobody logged out does.
    let access = tokens["access_token"].as_str().unwrap();
    let with_token = with_bearer(&t, "/account/export", access).await;
    assert_eq!(with_token.status, StatusCode::UNAUTHORIZED);
    let nobody = Browser::new(&t).get("/account/export").await;
    assert_eq!(nobody.status, StatusCode::UNAUTHORIZED);
}

async fn count(t: &TestApp, table: &str, id: uuid::Uuid) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE user_id = $1"
    )))
    .bind(id)
    .fetch_one(&t.app.store.pool)
    .await
    .unwrap()
}

/// Makes `browser`'s session as old as `minutes`.
async fn age_session(t: &TestApp, browser: &Browser, minutes: i64) {
    let token = &browser.cookies["iam_session"];
    sqlx::query("UPDATE sessions SET created_at = now() - make_interval(mins => $2::int) WHERE token_hash = $1")
        .bind(super::store::hash(token))
        .bind(minutes as i32)
        .execute(&t.app.store.pool)
        .await
        .unwrap();
}

/// Deleting the account takes the identity and all that hangs off it, in
/// every browser and site; it needs the email or username typed in again
/// and a fresh login or passkey touch.
#[tokio::test]
async fn deleting_an_account_takes_everything_and_needs_a_fresh_login() {
    let Some(t) = app().await else {
        return;
    };
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    let id = user_id(&t, "ada@example.com").await;
    let tokens = console_tokens(&t, &mut ada).await;
    // Logged in on a second browser too.
    let mut phone = Browser::new(&t);
    log_in(&t, &mut phone, "ada@example.com", "0123456789").await;
    // And a login that waits for the app's code.
    password(&mut Browser::new(&t), "ada@example.com", "0123456789").await;
    // Someone else, who stays.
    let mut bob = Browser::new(&t);
    sign_up(&t, &mut bob, "bob", "bob@example.com").await;

    // Not their own name.
    let wrong = ada.post("/account/delete", json!({"confirm": "bob"})).await;
    assert_eq!(
        wrong.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        wrong.body
    );
    let none = ada.post("/account/delete", json!({})).await;
    assert_eq!(none.status, StatusCode::UNPROCESSABLE_ENTITY);
    // A site's token can't.
    let request = Request::post("/account/delete")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
        )
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"confirm": "ada"}).to_string()))
        .unwrap();
    assert_eq!(
        request_app(&t.app, request).await.status,
        StatusCode::UNAUTHORIZED
    );

    // An hour-old login, without a passkey: log in again.
    age_session(&t, &ada, 60).await;
    let stale = ada.post("/account/delete", json!({"confirm": "ada"})).await;
    assert_eq!(stale.status, StatusCode::FORBIDDEN, "{}", stale.body);
    assert_eq!(stale.body["fresh"], false);
    assert_eq!(stale.body["passkey"], false);
    // With a passkey: touch it.
    let mut key = add_passkey(&t, &mut ada).await;
    let stale = ada.post("/account/delete", json!({"confirm": "ada"})).await;
    assert_eq!(stale.status, StatusCode::FORBIDDEN, "{}", stale.body);
    assert_eq!(stale.body["passkey"], true);
    touch(&t, &mut ada, &mut key).await;
    for table in [
        "sessions",
        "passkeys",
        "user_roles",
        "refresh_tokens",
        "authenticators",
        "recovery_codes",
        "login_steps",
    ] {
        assert!(count(&t, table, id).await > 0, "{table}");
    }

    let gone = ada
        .post("/account/delete", json!({"confirm": " Ada@Example.com "}))
        .await;
    assert_eq!(gone.status, StatusCode::OK, "{}", gone.body);
    assert_eq!(gone.body["deleted"], true);
    assert_eq!(gone.body["billing_cancelled"], false);
    assert!(gone.body["kept"].as_str().unwrap().contains("invoices"));
    assert!(!ada.cookies.contains_key("iam_session"));

    for table in [
        "sessions",
        "passkeys",
        "user_roles",
        "refresh_tokens",
        "email_codes",
        "authenticators",
        "authenticator_setups",
        "recovery_codes",
        "login_steps",
    ] {
        assert_eq!(count(&t, table, id).await, 0, "{table}");
    }
    assert!(t.app.store.who(&id).await.unwrap().is_none());
    assert!(phone.get("/account").await.body["user"].is_null());
    // The console hears it's gone.
    let asked = subject(&t, &id.to_string(), Some(("console", CONSOLE_SECRET))).await;
    assert_eq!(asked.status, StatusCode::NOT_FOUND, "{}", asked.body);
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let refreshed = swap_as(
        &t,
        "console",
        CONSOLE_SECRET,
        format!("grant_type=refresh_token&refresh_token={refresh}"),
    )
    .await;
    assert_ne!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    // Bob's still here.
    assert_eq!(bob.get("/account").await.body["user"]["username"], "bob");
    // The address is free again.
    sign_up(&t, &mut Browser::new(&t), "ada", "ada@example.com").await;
}

/// Deleting a paying member's account cancels the subscription at Stripe
/// first; should Stripe not take it, nothing is deleted.
#[tokio::test]
async fn deleting_an_account_cancels_billing_first() {
    let (base, stripe) = fake_stripe().await;
    let Some(t) = app_with(|s| {
        s.stripe_api_base = base;
        s.stripe = Some(super::config::Stripe {
            secret_key: "sk_test".into(),
            price_id: "price_1".into(),
            webhook_secret: "whsec_1".into(),
        });
    })
    .await
    else {
        return;
    };
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", "ada@example.com").await;
    let id = user_id(&t, "ada@example.com").await;
    let store = &t.app.store;
    store.save_stripe_customer(&id, "cus_1").await.unwrap();
    let paid = super::billing::Subscription {
        status: "active".into(),
        current_period_end: Some(chrono::Utc::now() + chrono::Duration::days(20)),
        cancel_at_period_end: false,
    };
    store
        .update_subscription(&id, "cus_1", "sub_1", &paid)
        .await
        .unwrap();
    stripe.lock().unwrap().status = "active".into();
    let export = ada.get("/account/export").await.body;
    assert_eq!(export["billing"]["stripe_customer_id"], "cus_1", "{export}");

    stripe.lock().unwrap().refuse_cancel = true;
    let down = ada.post("/account/delete", json!({"confirm": "ada"})).await;
    assert_eq!(
        down.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        down.body
    );
    assert!(store.who(&id).await.unwrap().is_some());

    stripe.lock().unwrap().refuse_cancel = false;
    let gone = ada.post("/account/delete", json!({"confirm": "ada"})).await;
    assert_eq!(gone.status, StatusCode::OK, "{}", gone.body);
    assert_eq!(gone.body["billing_cancelled"], true);
    assert_eq!(stripe.lock().unwrap().cancelled, vec!["sub_1".to_string()]);
    assert!(store.who(&id).await.unwrap().is_none());
}

/// A reset for `email` as far as its mailed code; the answer to that.
async fn reset_by_mail(t: &TestApp, browser: &mut Browser, email: &str, new: &str) -> Answer {
    let answer = browser
        .post(
            "/auth/email/reset",
            json!({"email": email, "password": new}),
        )
        .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    let code = t.last_code(email);
    browser.post(VERIFY, json!({"code": code})).await
}

/// Makes an account as one from before there were apps.
async fn without_app(t: &TestApp, email: &str) {
    let id = user_id(t, email).await;
    assert!(t.app.store.remove_authenticator(&id).await.unwrap());
}

/// Waits for `to` to have been mailed something with `says` in its subject:
/// such mails go out beside the answer.
async fn told(t: &TestApp, to: &str, says: &str) -> bool {
    for _ in 0..100 {
        if t.mails(to, says) > 0 {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

/// The password alone, the password with a mailed code, and a reset with
/// only the mailed code: none is a session, and such a reset leaves the old
/// password as it was (#300).
#[tokio::test]
async fn the_mailbox_and_the_password_arent_enough() {
    let Some(t) = app().await else {
        return;
    };
    const ADA: &str = "ada@example.com";
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", ADA).await;

    // The password alone: nothing is mailed, and it opens nothing.
    let codes = t.mails(ADA, " is your ");
    let mut eve = Browser::new(&t);
    let answer = password(&mut eve, ADA, "0123456789").await;
    assert_eq!(answer.status, StatusCode::ACCEPTED);
    assert_eq!(answer.body, json!({"app": true, "email": ADA}));
    assert!(!eve.cookies.contains_key("iam_session"));
    assert_eq!(t.mails(ADA, " is your "), codes, "no mailed code");
    assert!(!logged_in(&mut eve).await);
    let authorize = eve.get(&authorize_path()).await;
    assert!(authorize.location().starts_with("/login"), "no code either");
    // Nor can it set up an app of its own.
    let answer = eve.post("/auth/app/setup", json!({})).await;
    assert_eq!(answer.status, StatusCode::GONE, "{}", answer.body);

    // The mailed code isn't one the app shows, whoever asked for it.
    let mut eve = Browser::new(&t);
    let answer = reset_by_mail(&t, &mut eve, ADA, "eve's password").await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    assert_eq!(answer.body["app"], true);
    assert!(!logged_in(&mut eve).await);
    // Every try fails, and after five it has to start again.
    for _ in 0..5 {
        let answer = eve.post(APP, json!({"code": wrong_code(&t, ADA)})).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    }
    let answer = eve.post(APP, json!({"code": t.shows(ADA, 0)})).await;
    assert_eq!(answer.status, StatusCode::GONE, "{}", answer.body);
    assert!(!logged_in(&mut eve).await);

    // The old password is still the one, and Ada is still logged in.
    assert!(logged_in(&mut ada).await);
    let answer = password(&mut Browser::new(&t), ADA, "eve's password").await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    log_in(&t, &mut Browser::new(&t), ADA, "0123456789").await;

    // The password and a mailed code, begun before Ada had her app.
    without_app(&t, ADA).await;
    let mut eve = Browser::new(&t);
    let answer = password(&mut eve, ADA, "0123456789").await;
    assert_eq!(answer.body["code"], true, "{}", answer.body);
    let code = t.last_code(ADA);
    sqlx::query(
        "INSERT INTO authenticators (user_id, secret, last_step, set_up_at)
         SELECT id, '\\x00', 0, now() FROM users WHERE email = $1",
    )
    .bind(ADA)
    .execute(&t.app.store.pool)
    .await
    .unwrap();
    let answer = eve.post(VERIFY, json!({"code": code})).await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    assert_eq!(answer.body["app"], true, "{}", answer.body);
    assert!(!logged_in(&mut eve).await);
}

/// A code of the app works once, a recovery code too; wrong ones are
/// limited per account, whichever login they come through.
#[tokio::test]
async fn codes_work_once_and_wrong_ones_are_limited() {
    let Some(t) = app().await else {
        return;
    };
    const ADA: &str = "ada@example.com";
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", ADA).await;
    assert!(told(&t, ADA, "is set up").await);

    // The app's.
    let code = t.app_code(ADA).await;
    let mut one = Browser::new(&t);
    password(&mut one, ADA, "0123456789").await;
    let answer = one.post(APP, json!({"code": code})).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let mut two = Browser::new(&t);
    password(&mut two, ADA, "0123456789").await;
    let answer = two.post(APP, json!({"code": code})).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    assert!(
        answer.body["detail"].as_str().unwrap().contains("used"),
        "{}",
        answer.body
    );
    assert!(!logged_in(&mut two).await);

    // New recovery codes take a code: the session isn't enough.
    let answer = ada.post("/account/app/recovery-codes", json!({})).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    let code = t.app_code(ADA).await;
    let answer = ada
        .post("/account/app/recovery-codes", json!({"code": code}))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let codes: Vec<String> = serde_json::from_value(answer.body["recovery_codes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);
    // Kept only as hashes.
    let kept: Vec<String> = sqlx::query_scalar("SELECT code_hash FROM recovery_codes")
        .fetch_all(&t.app.store.pool)
        .await
        .unwrap();
    assert_eq!(kept.len(), 10);
    for code in &codes {
        let plain = code.replace('-', "");
        assert!(!kept.iter().any(|k| k.contains(&plain)));
        assert!(!kept.contains(&super::store::hash(&plain)), "keyed");
    }

    // A recovery code stands in for the app's, once.
    let mut two = Browser::new(&t);
    password(&mut two, ADA, "0123456789").await;
    let answer = two.post(APP, json!({"code": codes[0]})).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(told(&t, ADA, "recovery code was used").await);
    let me = two.get("/account").await.body;
    assert_eq!(me["authenticator"]["recovery_codes_left"], 9, "{me}");
    let mut three = Browser::new(&t);
    password(&mut three, ADA, "0123456789").await;
    let answer = three.post(APP, json!({"code": codes[0]})).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);

    // Three were wrong so far (one used code, one empty, one used recovery
    // code); seven more and it's closed to the right one too.
    for n in 0..7 {
        let mut eve = Browser::new(&t);
        password(&mut eve, ADA, "0123456789").await;
        let answer = eve.post(APP, json!({"code": wrong_code(&t, ADA)})).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{n}");
    }
    let mut late = Browser::new(&t);
    password(&mut late, ADA, "0123456789").await;
    for code in [t.app_code(ADA).await, codes[1].clone()] {
        let answer = late.post(APP, json!({"code": code})).await;
        assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
    }
    assert!(!logged_in(&mut late).await);
    // Until the hour is over.
    sqlx::query("UPDATE authenticators SET wrong_since = now() - interval '61 minutes'")
        .execute(&t.app.store.pool)
        .await
        .unwrap();
    log_in(&t, &mut Browser::new(&t), ADA, "0123456789").await;
}

/// A new account confirms its address and then has to set up its app; until
/// then it has no session, and its next login brings it back there.
#[tokio::test]
async fn a_new_account_cant_go_on_without_an_app() {
    let Some(t) = app().await else {
        return;
    };
    const ADA: &str = "ada@example.com";
    let mut ada = Browser::new(&t);
    let altcha = solved(&mut ada).await;
    ada.post(
        "/auth/email/signup",
        json!({"username": "ada", "email": ADA, "password": "0123456789", "altcha": altcha}),
    )
    .await;
    let answer = ada.post(VERIFY, json!({"code": t.last_code(ADA)})).await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    assert_eq!(answer.body, json!({"setup": true, "email": ADA}));
    assert!(!ada.cookies.contains_key("iam_session"));
    assert!(!logged_in(&mut ada).await);
    for path in ["/account/passkeys", "/account/export"] {
        assert_eq!(ada.get(path).await.status, StatusCode::UNAUTHORIZED);
    }
    assert!(
        ada.get(&authorize_path())
            .await
            .location()
            .starts_with("/login")
    );
    // Its token isn't an app's code either.
    let answer = ada.post(APP, json!({"code": "000000"})).await;
    assert_eq!(answer.status, StatusCode::GONE);

    // Left there, it logs in later: password, mailed code, and here again.
    let mut later = Browser::new(&t);
    let answer = password(&mut later, ADA, "0123456789").await;
    assert_eq!(answer.body["code"], true, "{}", answer.body);
    let answer = later.post(VERIFY, json!({"code": t.last_code(ADA)})).await;
    assert_eq!(answer.body["setup"], true, "{}", answer.body);
    assert!(!logged_in(&mut later).await);
    // A wrong first code doesn't turn it on.
    let shown = later.post("/auth/app/setup", json!({})).await;
    assert_eq!(shown.headers[header::CACHE_CONTROL], "no-store");
    assert!(shown.body["qr"]["path"].is_string());
    let secret = authenticator::secret_of(shown.body["secret"].as_str().unwrap());
    t.apps.lock().unwrap().insert(ADA.into(), secret);
    let wrong = wrong_code(&t, ADA);
    let answer = later
        .post("/auth/app/confirm", json!({"code": wrong}))
        .await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert!(!logged_in(&mut later).await);
    // The login left behind can't finish what this one began.
    let answer = ada
        .post("/auth/app/confirm", json!({"code": t.shows(ADA, 0)}))
        .await;
    assert_eq!(answer.status, StatusCode::GONE, "{}", answer.body);
    // The right one does, shows ten recovery codes, and logs in.
    let answer = later
        .post("/auth/app/confirm", json!({"code": t.shows(ADA, 0)}))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["recovery_codes"].as_array().unwrap().len(), 10);
    assert!(logged_in(&mut later).await);
    // The code that proved it is used up, and the login left behind is over.
    let mut again = Browser::new(&t);
    password(&mut again, ADA, "0123456789").await;
    let answer = again.post(APP, json!({"code": t.shows(ADA, -1)})).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    let answer = ada.post("/auth/app/setup", json!({})).await;
    assert_eq!(answer.status, StatusCode::GONE);
}

/// The mailed code is off by default, asked for once the account turns it
/// on, and never instead of the app's.
#[tokio::test]
async fn a_mailed_code_is_an_extra_step() {
    let Some(t) = app().await else {
        return;
    };
    const ADA: &str = "ada@example.com";
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", ADA).await;
    let codes = t.mails(ADA, " is your ");
    log_in(&t, &mut Browser::new(&t), ADA, "0123456789").await;
    assert_eq!(t.mails(ADA, " is your "), codes, "no mailed code");

    // It takes a code to change how the account logs in.
    let answer = ada
        .post("/account/app/mail-code", json!({"on": true, "code": "1"}))
        .await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    let code = t.app_code(ADA).await;
    let answer = ada
        .post("/account/app/mail-code", json!({"on": true, "code": code}))
        .await;
    assert_eq!(answer.body["mail_code"], true, "{}", answer.body);

    let mut two = Browser::new(&t);
    let answer = password(&mut two, ADA, "0123456789").await;
    assert_eq!(answer.body["app"], true, "{}", answer.body);
    let code = t.app_code(ADA).await;
    let answer = two.post(APP, json!({"code": code})).await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    assert_eq!(answer.body["code"], true, "{}", answer.body);
    assert!(!logged_in(&mut two).await);
    let answer = two.post(VERIFY, json!({"code": t.last_code(ADA)})).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(logged_in(&mut two).await);

    // And off again.
    let code = t.app_code(ADA).await;
    ada.post("/account/app/mail-code", json!({"on": false, "code": code}))
        .await;
    log_in(&t, &mut Browser::new(&t), ADA, "0123456789").await;
}

/// Another app takes a code of the one there is, and the old one works
/// until the new one does.
#[tokio::test]
async fn an_app_is_replaced_only_with_a_code() {
    let Some(t) = app().await else {
        return;
    };
    const ADA: &str = "ada@example.com";
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", ADA).await;
    let answer = ada.post("/account/app/setup", json!({})).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{}", answer.body);
    // Nothing was begun, so there's nothing to finish.
    let answer = ada
        .post("/account/app/confirm", json!({"code": t.shows(ADA, 0)}))
        .await;
    assert_eq!(answer.status, StatusCode::GONE, "{}", answer.body);

    // Begun and left: the old one still logs in.
    let code = t.app_code(ADA).await;
    let answer = ada.post("/account/app/setup", json!({"code": code})).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let mut phone = Browser::new(&t);
    log_in(&t, &mut phone, ADA, "0123456789").await;
    // Another session can't finish it.
    let theirs = authenticator::secret_of(answer.body["secret"].as_str().unwrap());
    let first = authenticator::code_at(&theirs, authenticator::step_of(chrono::Utc::now()));
    let answer = phone
        .post("/account/app/confirm", json!({"code": first}))
        .await;
    assert_eq!(answer.status, StatusCode::GONE, "{}", answer.body);

    let old = t.apps.lock().unwrap()[ADA].clone();
    let code = t.app_code(ADA).await;
    let answer = set_up_app(&t, &mut ada, "/account/app", ADA, &code).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["recovery_codes"].as_array().unwrap().len(), 10);
    assert!(told(&t, ADA, "was replaced").await);
    // Sessions there are stay; the old app's codes don't work.
    assert!(logged_in(&mut phone).await);
    let mut two = Browser::new(&t);
    password(&mut two, ADA, "0123456789").await;
    let stale = authenticator::code_at(&old, authenticator::step_of(chrono::Utc::now()));
    let answer = two.post(APP, json!({"code": stale})).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    log_in(&t, &mut two, ADA, "0123456789").await;

    // A token a site holds changes nothing here.
    let tokens = console_tokens(&t, &mut ada).await;
    let request = Request::post("/account/app/setup")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
        )
        .body(Body::from(
            json!({"code": t.app_code(ADA).await}).to_string(),
        ))
        .unwrap();
    assert_eq!(
        request_app(&t.app, request).await.status,
        StatusCode::UNAUTHORIZED
    );
}

/// An account from before apps sets one up at its next login or reset; one
/// with staff powers not after a reset, unless the break-glass way lets it.
#[tokio::test]
async fn accounts_from_before_set_up_an_app() {
    let Some(t) = app().await else {
        return;
    };
    const ADA: &str = "ada@example.com";
    const BOB: &str = "bob@example.com";
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", ADA).await;
    let mut bob = Browser::new(&t);
    sign_up(&t, &mut bob, "bob", BOB).await;
    without_app(&t, ADA).await;
    without_app(&t, BOB).await;
    // The sessions there are keep working.
    assert!(logged_in(&mut ada).await && logged_in(&mut bob).await);

    // Bob, with no powers: his new password waits for his app.
    let mut two = Browser::new(&t);
    let answer = reset_by_mail(&t, &mut two, BOB, "bob's new one").await;
    assert_eq!(answer.body["setup"], true, "{}", answer.body);
    assert!(!logged_in(&mut two).await);
    let answer = password(&mut Browser::new(&t), BOB, "0123456789").await;
    assert_eq!(answer.status, StatusCode::ACCEPTED, "the old one works");
    let answer = set_up_app(&t, &mut two, "/auth/app", BOB, "").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(logged_in(&mut two).await);
    assert!(!logged_in(&mut bob).await, "logged out everywhere");
    log_in(&t, &mut Browser::new(&t), BOB, "bob's new one").await;

    // Ada approves work: her mailbox alone changes nothing.
    let id = user_id(&t, ADA).await;
    let pool = &t.app.store.pool;
    for (role, group) in [(Some(iam::WORK_OWNER), None), (None, Some("staff"))] {
        if let Some(role) = role {
            iam::grant_role(pool, &id, role, None, "test")
                .await
                .unwrap();
        }
        if let Some(group) = group {
            iam::join_group(pool, &id, group, "test").await.unwrap();
        }
        let mut eve = Browser::new(&t);
        let answer = reset_by_mail(&t, &mut eve, ADA, "eve's password").await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
        assert!(!logged_in(&mut eve).await);
        let answer = eve.post("/auth/app/setup", json!({})).await;
        assert_eq!(answer.status, StatusCode::GONE);
        let answer = password(&mut Browser::new(&t), ADA, "eve's password").await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        if let Some(role) = role {
            iam::revoke_role(pool, &id, role).await.unwrap();
        }
    }
    // A reset begun before she got her powers can't finish either.
    iam::leave_group(pool, &id, "staff").await.unwrap();
    let mut eve = Browser::new(&t);
    let answer = reset_by_mail(&t, &mut eve, ADA, "eve's password").await;
    assert_eq!(answer.body["setup"], true);
    iam::join_group(pool, &id, "staff", "test").await.unwrap();
    let answer = set_up_app(&t, &mut eve, "/auth/app", ADA, "").await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);

    // The break-glass way lets her, once, and it's in the trace.
    let who = "uz-iam (kubectl exec)";
    let run = async |what: &str| {
        let command = command::parse(&["app", ADA, what]).unwrap();
        command::execute(&t.app.store, &command, who).await
    };
    run("allow-reset").await.unwrap();
    t.app.limits.reset_mailed.clear(ADA);
    let mut back = Browser::new(&t);
    let answer = reset_by_mail(&t, &mut back, ADA, "ada's new one").await;
    assert_eq!(answer.body["setup"], true, "{}", answer.body);
    let answer = set_up_app(&t, &mut back, "/auth/app", ADA, "").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    log_in(&t, &mut Browser::new(&t), ADA, "ada's new one").await;
    assert!(run("allow-reset").await.is_err(), "she has an app now");

    // Lost with its recovery codes: taken away, she logs in with the
    // password and a mailed code, and sets up another.
    run("remove").await.unwrap();
    let mut eve = Browser::new(&t);
    let answer = reset_by_mail(&t, &mut eve, ADA, "eve's password").await;
    assert_eq!(
        answer.status,
        StatusCode::FORBIDDEN,
        "once: {}",
        answer.body
    );
    let mut back = Browser::new(&t);
    password(&mut back, ADA, "ada's new one").await;
    let answer = back.post(VERIFY, json!({"code": t.last_code(ADA)})).await;
    assert_eq!(answer.body["setup"], true, "{}", answer.body);
    let answer = set_up_app(&t, &mut back, "/auth/app", ADA, "").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let trace: Vec<String> =
        sqlx::query_scalar("SELECT what FROM break_glass WHERE who = $1 ORDER BY id")
            .bind(who)
            .fetch_all(pool)
            .await
            .unwrap();
    assert_eq!(
        trace,
        [
            "allow a reset without an authenticator app",
            "allow a reset without an authenticator app",
            "remove authenticator app"
        ]
    );
}

/// Where it isn't mandatory (`UZ_IAM_APP_REQUIRED=0`) an account logs in as
/// before until it sets up its app, and from then on with it; the reset
/// that opens a staff account by its mailbox is closed already.
#[tokio::test]
async fn an_app_is_possible_where_it_isnt_mandatory() {
    let Some(t) = app_with(|s| s.app_required = false).await else {
        return;
    };
    const ADA: &str = "ada@example.com";
    let mut ada = Browser::new(&t);
    sign_up(&t, &mut ada, "ada", ADA).await;
    let me = ada.get("/account").await.body;
    assert_eq!(me["authenticator"], Value::Null, "{me}");
    assert_eq!(me["authenticator_required"], false);
    let mut two = Browser::new(&t);
    let answer = password(&mut two, ADA, "0123456789").await;
    assert_eq!(answer.body["code"], true);
    let answer = two.post(VERIFY, json!({"code": t.last_code(ADA)})).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    // A session found open isn't enough for the first app: a fresh login is.
    age_session(&t, &ada, 60).await;
    let answer = ada.post("/account/app/setup", json!({})).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    assert_eq!(answer.body["fresh"], false);
    let answer = set_up_app(&t, &mut two, "/account/app", ADA, "").await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    log_in(&t, &mut Browser::new(&t), ADA, "0123456789").await;
    let mut eve = Browser::new(&t);
    let answer = reset_by_mail(&t, &mut eve, ADA, "eve's password").await;
    assert_eq!(answer.body["app"], true, "{}", answer.body);

    let mut bob = Browser::new(&t);
    sign_up(&t, &mut bob, "bob", "bob@example.com").await;
    let id = user_id(&t, "bob@example.com").await;
    iam::join_group(&t.app.store.pool, &id, "staff", "test")
        .await
        .unwrap();
    let mut eve = Browser::new(&t);
    let answer = reset_by_mail(&t, &mut eve, "bob@example.com", "eve's password").await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    assert!(logged_in(&mut bob).await);
}
