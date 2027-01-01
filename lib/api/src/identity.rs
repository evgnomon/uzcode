// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! iam.clusterlean.com, where every identity lives (ADR-0003, #171). The
//! API keeps no accounts of its own: no passwords, no sign up, no roles.
//!
//! - A browser logs in at IAM as the OpenID Connect client
//!   `uzcode-console` (`routes::auth`): IAM sends it back with a code, the
//!   API swaps the code for an ID token, checks that against IAM's keys
//!   (its jwks), and starts a session of its own for the token's `sub`, the
//!   `uz_session` cookie as before.
//! - What a session or an API key may do is what IAM says the identity
//!   holds now (`/oauth/subjects/{id}`, asked with the client's secret),
//!   kept for [`Settings::iam_cache_seconds`]: a grant taken away lands
//!   within that, and an identity IAM no longer has can't do anything.
//! - An access token IAM made out to the client (`Authorization: Bearer`)
//!   carries its permissions, and is checked against IAM's keys alone.
//! - Each identity that logs in has a row in `users`, with its id, email
//!   and username as IAM says them: what every other row's `user_id`
//!   points at, and what a workspace names its owner by. Nothing in it
//!   logs anyone in.

use std::collections::HashMap;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use p256::ecdsa::VerifyingKey;
use serde::Deserialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::config::Settings;
use crate::oidc;
use crate::store::Store;

/// What IAM says an identity is and holds now.
#[derive(Debug, Clone, Deserialize)]
pub struct Subject {
    pub id: Uuid,
    pub email: Option<String>,
    pub username: Option<String>,
    #[serde(default)]
    pub permissions: iam::Permissions,
    pub membership: iam::MembershipStatus,
}

/// Who an ID token says has logged in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedIn {
    pub id: Uuid,
    pub email: Option<String>,
    pub username: Option<String>,
    /// When the login had a passkey touched, as the token says
    /// (`passkey_at`, #186).
    pub touched_at: Option<chrono::DateTime<Utc>>,
}

/// What a live access token IAM made out to this client says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub user_id: Uuid,
    /// The client it was made out to: the console, or a program on
    /// someone's own machine (`uz-work`).
    pub client: String,
    pub permissions: iam::Permissions,
}

/// How long IAM's keys are kept before they're read again, and how soon a
/// token signed with a key we don't know may make us read them again.
const KEYS_FOR: Duration = Duration::from_secs(3600);
const KEYS_AGAIN_AFTER: Duration = Duration::from_secs(30);

/// IAM, as the API asks it.
pub struct Identity {
    source: Source,
    /// The issuer: IAM's address.
    issuer: String,
    client_id: String,
    /// The public clients of programs on people's own machines whose
    /// access tokens count as ours too (`uz-work`, `uz-kube`).
    cli_clients: Vec<String>,
    ttl: Duration,
    subjects: Mutex<HashMap<Uuid, (Instant, Option<Subject>)>>,
    /// For the tests: the identities deleted at the stand-in IAM.
    #[cfg(test)]
    deleted: Mutex<std::collections::HashSet<Uuid>>,
    /// For the tests: drive's identity at the stand-in IAM.
    #[cfg(test)]
    drive: Mutex<Option<Uuid>>,
}

enum Source {
    Iam(Iam),
    /// For the tests: the API's own database stands in for IAM's. Its
    /// `users`, roles and groups (lib/iam's tables, as the API's
    /// migrations made them before #171) are what IAM would say, a code is
    /// the id of the identity it logs in, and tokens are signed with
    /// [`LOCAL_SECRET`]'s key.
    #[cfg(test)]
    Local,
}

/// The key the stand-in IAM of the tests signs with.
#[cfg(test)]
pub const LOCAL_SECRET: &str = "the tests' IAM";

/// IAM's keys by `kid`, and when they were read.
type Keys = Option<(Instant, Vec<(String, VerifyingKey)>)>;

struct Iam {
    secret: String,
    http: reqwest::Client,
    keys: RwLock<Keys>,
}

impl Identity {
    pub fn new(settings: &Settings, http: reqwest::Client) -> Identity {
        Identity {
            source: Source::Iam(Iam {
                secret: settings.iam_client_secret.clone(),
                http,
                keys: RwLock::new(None),
            }),
            issuer: settings.iam_url.clone(),
            client_id: settings.iam_client_id.clone(),
            cli_clients: settings.iam_cli_clients.clone(),
            ttl: Duration::from_secs(settings.iam_cache_seconds),
            subjects: Mutex::new(HashMap::new()),
            #[cfg(test)]
            deleted: Mutex::default(),
            #[cfg(test)]
            drive: Mutex::default(),
        }
    }

    /// The stand-in IAM of the tests, which keeps nothing.
    #[cfg(test)]
    pub fn local(settings: &Settings) -> Identity {
        Identity {
            source: Source::Local,
            issuer: settings.iam_url.clone(),
            client_id: settings.iam_client_id.clone(),
            cli_clients: settings.iam_cli_clients.clone(),
            ttl: Duration::ZERO,
            subjects: Mutex::new(HashMap::new()),
            deleted: Mutex::default(),
            drive: Mutex::default(),
        }
    }

    /// Make `id` drive's identity at the tests' stand-in IAM.
    #[cfg(test)]
    pub fn set_drive(&self, id: &Uuid) {
        *self.drive.lock().unwrap() = Some(*id);
    }

    /// Delete `id` at the tests' stand-in IAM: from now on it has no such
    /// identity, as after `POST /account/delete`.
    #[cfg(test)]
    pub fn delete_at_iam(&self, id: &Uuid) {
        self.deleted.lock().unwrap().insert(*id);
    }

    /// Where a browser logs in: IAM's authorization endpoint, coming back
    /// to `redirect_uri` with a code. `signup` lands on IAM's sign up
    /// rather than its log in (`prompt=create`).
    pub fn authorize_url(
        &self,
        redirect_uri: &str,
        state: &str,
        challenge: &str,
        nonce: &str,
        signup: bool,
        passkey: bool,
    ) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", "openid email profile")
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256");
        if signup {
            query.append_pair("prompt", "create");
        }
        // A passkey touch at IAM first (OpenID's phishing-resistant ACR),
        // for a session that carries the staff permissions (#186).
        if passkey {
            query.append_pair("acr_values", "phr");
        }
        format!("{}/oauth/authorize?{}", self.issuer, query.finish())
    }

    /// Where a browser ends its session at IAM, and comes back to `back`
    /// (one of the client's `post_logout_redirect_uris`).
    pub fn logout_url(&self, back: &str) -> String {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &self.client_id)
            .append_pair("post_logout_redirect_uri", back)
            .finish();
        format!("{}/oauth/logout?{query}", self.issuer)
    }

    /// The page at `path` on IAM (`/`, `/delete`).
    pub fn page_url(&self, path: &str) -> String {
        format!("{}{path}", self.issuer)
    }

    /// IAM's membership page (at clusterlean.com, where people pay), coming
    /// back to `back`, an address on one of IAM's clients' sites.
    pub fn membership_url(&self, back: &str) -> String {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("next", back)
            .finish();
        format!("{}/membership?{query}", self.issuer)
    }

    /// Who the code IAM sent the browser back with logs in, once IAM has
    /// swapped it and its ID token checks out; `None` for a code IAM
    /// won't swap, or a token that doesn't hold.
    pub async fn exchange(
        &self,
        store: &Store,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
        nonce: &str,
    ) -> Result<Option<LoggedIn>> {
        let iam = match &self.source {
            Source::Iam(iam) => iam,
            #[cfg(test)]
            Source::Local => {
                let _ = (verifier, redirect_uri, nonce);
                let Ok(id) = code.parse::<Uuid>() else {
                    return Ok(None);
                };
                let users = store.pool_for_user(&id).await?;
                let who: Option<(Option<String>, Option<String>)> =
                    sqlx::query_as("SELECT email, username FROM users WHERE id = $1")
                        .bind(id)
                        .fetch_optional(&users)
                        .await?;
                return Ok(who.map(|(email, username)| LoggedIn {
                    id,
                    email,
                    username,
                    touched_at: None,
                }));
            }
        };
        let _ = store;
        let answer = iam
            .http
            .post(format!("{}/oauth/token", self.issuer))
            .basic_auth(&self.client_id, Some(&iam.secret))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", verifier),
            ])
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .context("swapping a login's code at IAM")?;
        if !answer.status().is_success() {
            let status = answer.status();
            let body = answer.text().await.unwrap_or_default();
            tracing::warn!(%status, %body, "IAM wouldn't swap a login's code");
            return Ok(None);
        }
        let tokens: Value = answer.json().await.context("IAM's tokens")?;
        let Some(id_token) = tokens["id_token"].as_str() else {
            bail!("IAM's answer has no ID token");
        };
        let Some(claims) = self.verify(id_token).await? else {
            tracing::warn!("IAM's ID token doesn't check out");
            return Ok(None);
        };
        if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
            tracing::warn!("IAM's ID token is for another login (nonce)");
            return Ok(None);
        }
        Ok(logged_in(&claims))
    }

    /// What IAM says `id` is and holds now, or `None` when it has no such
    /// identity: kept for a while, so not every request asks. Each answer
    /// IAM gives is noted on the identity's row ([`Store::vouched`]), and
    /// an identity IAM no longer has is erased here ([`Store::erase_identity`]).
    pub async fn subject(&self, store: &Store, id: &Uuid) -> Result<Option<Subject>> {
        if !self.ttl.is_zero()
            && let Some((at, subject)) = self.subjects.lock().unwrap().get(id)
            && at.elapsed() < self.ttl
        {
            return Ok(subject.clone());
        }
        let subject = match &self.source {
            Source::Iam(iam) => self.ask(iam, id).await?,
            #[cfg(test)]
            Source::Local => {
                let deleted = self.deleted.lock().unwrap().contains(id);
                match deleted {
                    true => None,
                    false => local_subject(store, id).await?,
                }
            }
        };
        self.heard(store, id, subject.as_ref()).await;
        if !self.ttl.is_zero() {
            let mut subjects = self.subjects.lock().unwrap();
            subjects.retain(|_, (at, _)| at.elapsed() < self.ttl);
            subjects.insert(*id, (Instant::now(), subject.clone()));
        }
        Ok(subject)
    }

    /// What IAM says drive's identity ([`iam::DRIVE_USERNAME`]) is and
    /// holds now, asked by its name, since its id differs in every IAM;
    /// `None` when IAM has no drive.
    pub async fn drive(&self, store: &Store) -> Result<Option<Subject>> {
        let subject = match &self.source {
            Source::Iam(iam) => self.ask(iam, iam::DRIVE_USERNAME).await?,
            #[cfg(test)]
            Source::Local => {
                let id = *self.drive.lock().unwrap();
                match id {
                    Some(id) => local_subject(store, &id).await?,
                    None => None,
                }
            }
        };
        if let Some(subject) = &subject {
            self.heard(store, &subject.id, Some(subject)).await;
        }
        Ok(subject)
    }

    async fn ask(&self, iam: &Iam, id: impl std::fmt::Display) -> Result<Option<Subject>> {
        let answer = iam
            .http
            .get(format!("{}/oauth/subjects/{id}", self.issuer))
            .basic_auth(&self.client_id, Some(&iam.secret))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .context("asking IAM what an identity holds")?;
        match answer.status() {
            // Only IAM's own answer, its JSON `detail`, says it has no such
            // identity: a 404 from something else in front of it (a wrong
            // `iam_url`, a proxy) is an error, since an identity gone at
            // IAM is erased here.
            reqwest::StatusCode::NOT_FOUND => {
                let body = answer.text().await.unwrap_or_default();
                match serde_json::from_str::<Value>(&body) {
                    Ok(said) if said.get("detail").is_some() => Ok(None),
                    _ => bail!(
                        "{}/oauth/subjects answered 404 but not as IAM: {body}",
                        self.issuer
                    ),
                }
            }
            status if status.is_success() => Ok(Some(
                answer.json().await.context("IAM's word on an identity")?,
            )),
            status => {
                let body = answer.text().await.unwrap_or_default();
                bail!("IAM answered {status} when asked what {id} holds: {body}")
            }
        }
    }

    /// What a live access token IAM made out to this client says; `None`
    /// for any other token.
    pub async fn access(&self, token: &str) -> Result<Option<Access>> {
        let Some(claims) = self.verify_for(token, true).await? else {
            return Ok(None);
        };
        if claims.get("token_use").and_then(Value::as_str) != Some("access") {
            return Ok(None);
        }
        let Some(user_id) = claims
            .get("sub")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
        else {
            return Ok(None);
        };
        let permissions = claims
            .get("permissions")
            .and_then(Value::as_array)
            .map(|held| {
                held.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let Some(client) = self.audience(&claims, true) else {
            return Ok(None);
        };
        Ok(Some(Access {
            user_id,
            client: client.into(),
            permissions,
        }))
    }

    /// The claims of a token IAM signed for this client that hasn't run
    /// out: its key one of IAM's, its issuer IAM and its audience us.
    async fn verify(&self, token: &str) -> Result<Option<Map<String, Value>>> {
        self.verify_for(token, false).await
    }

    /// The same, with `cli` an access token made out to one of the
    /// programs people run on their own machines (`uz work`, as the public
    /// client `uz-work`, #222) counting too. Only for access tokens: a
    /// login to the console takes an ID token for the console alone.
    async fn verify_for(&self, token: &str, cli: bool) -> Result<Option<Map<String, Value>>> {
        let Some(kid) = oidc::kid(token) else {
            return Ok(None);
        };
        let Some(key) = self.key(&kid).await? else {
            return Ok(None);
        };
        let Some(claims) = oidc::verify_with(&key, token) else {
            return Ok(None);
        };
        let now = Utc::now().timestamp();
        let live = claims.get("exp").and_then(Value::as_i64) > Some(now);
        let ours = claims.get("iss").and_then(Value::as_str) == Some(&self.issuer);
        let for_us = self.audience(&claims, cli).is_some();
        Ok((live && ours && for_us).then_some(claims))
    }

    /// The client of ours `claims` are made out to, one of the programs
    /// people run on their own machines counting with `cli`.
    fn audience<'a>(&self, claims: &'a Map<String, Value>, cli: bool) -> Option<&'a str> {
        let ours = |aud: &'a Value| {
            aud.as_str().filter(|aud| {
                *aud == self.client_id || (cli && self.cli_clients.iter().any(|c| c == aud))
            })
        };
        match claims.get("aud")? {
            Value::Array(auds) => auds.iter().find_map(ours),
            aud => ours(aud),
        }
    }

    /// IAM's key `kid`, read from its jwks when we don't have it.
    async fn key(&self, kid: &str) -> Result<Option<VerifyingKey>> {
        let iam = match &self.source {
            Source::Iam(iam) => iam,
            #[cfg(test)]
            Source::Local => {
                let keys = oidc::Keys::new(LOCAL_SECRET);
                return Ok(oidc::jwk_key(&keys.jwk()));
            }
        };
        let known = |keys: &Keys| {
            keys.as_ref().map(|(at, keys)| {
                (
                    *at,
                    keys.iter().find(|(k, _)| k == kid).map(|(_, key)| *key),
                )
            })
        };
        let have = known(&iam.keys.read().unwrap());
        match have {
            Some((at, Some(key))) if at.elapsed() < KEYS_FOR => return Ok(Some(key)),
            Some((at, None)) if at.elapsed() < KEYS_AGAIN_AFTER => return Ok(None),
            _ => {}
        }
        let jwks: Value = iam
            .http
            .get(format!("{}/oauth/jwks", self.issuer))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .context("reading IAM's keys")?
            .error_for_status()
            .context("reading IAM's keys")?
            .json()
            .await
            .context("IAM's keys")?;
        let keys: Vec<(String, VerifyingKey)> = jwks["keys"]
            .as_array()
            .map(|keys| {
                keys.iter()
                    .filter_map(|jwk| Some((jwk["kid"].as_str()?.to_string(), oidc::jwk_key(jwk)?)))
                    .collect()
            })
            .unwrap_or_default();
        let found = keys.iter().find(|(k, _)| k == kid).map(|(_, key)| *key);
        *iam.keys.write().unwrap() = Some((Instant::now(), keys));
        Ok(found)
    }

    /// Forget what's kept of `id`, so the next request asks IAM again.
    pub fn forget(&self, id: &Uuid) {
        self.subjects.lock().unwrap().remove(id);
    }
}

/// Who verified ID token claims name.
fn logged_in(claims: &Map<String, Value>) -> Option<LoggedIn> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str).map(str::to_string);
    Some(LoggedIn {
        id: text("sub")?.parse().ok()?,
        email: text("email"),
        username: text("preferred_username"),
        touched_at: claims
            .get("passkey_at")
            .and_then(Value::as_i64)
            .and_then(|t| chrono::DateTime::from_timestamp(t, 0)),
    })
}

/// What the tests' stand-in IAM says of `id`.
#[cfg(test)]
async fn local_subject(store: &Store, id: &Uuid) -> Result<Option<Subject>> {
    let pool = store.pool_for_user(id).await?;
    let who: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT email, username FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&pool)
            .await?;
    let Some((email, username)) = who else {
        return Ok(None);
    };
    let grants = iam::grants(&pool, id).await?;
    let now = Utc::now();
    Ok(Some(Subject {
        id: *id,
        email,
        username,
        permissions: grants.permissions(now).into_keys().collect(),
        membership: grants.membership(now),
    }))
}

/// How long since IAM last vouched for an identity before the sweep asks
/// about it again: at most this, and an hour of [`Identity::sweep`]'s
/// round, after an account is deleted at IAM, its rows here go too.
pub const UNSEEN_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// How many identities one sweep asks IAM about, at most, per database.
const SWEEP_BATCH: i64 = 500;

/// The tables with a `user_id` that don't go with the `users` row by its
/// foreign keys: the ones hashed on a key of their own, and its grants in
/// environments, so on any database. Erasing an identity deletes its rows
/// in them on every one.
/// Most only old builds wrote (accounts, mail codes and billing were the
/// API's before IAM, #171); a test checks no table is left out.
const ELSEWHERE_WITH_USER_ID: &[&str] = &[
    crate::schema::ENVIRONMENT_GRANTS,
    crate::schema::API_KEYS,
    crate::schema::TASKS,
    crate::schema::EMAIL_DIRECTORY,
    crate::schema::EMAIL_CODES,
    crate::schema::USERNAME_DIRECTORY,
    crate::schema::OAUTH_CODES,
    crate::schema::STRIPE_CUSTOMERS,
];

/// What one sweep found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Identities IAM still has.
    pub there: u64,
    /// Identities IAM no longer has, whose rows went.
    pub gone: u64,
}

impl Identity {
    /// Ask IAM about the identities it hasn't vouched for since
    /// [`UNSEEN_FOR`] before `now`: the ones it still has are noted as
    /// seen, the rows of the ones it no longer has are erased (see
    /// [`Identity::subject`]). Stops at the first question IAM doesn't
    /// answer, for the next round.
    pub async fn sweep(&self, store: &Store, now: chrono::DateTime<Utc>) -> Result<Swept> {
        let since = now - chrono::Duration::from_std(UNSEEN_FOR)?;
        let mut swept = Swept::default();
        for id in store.unseen_since(since, SWEEP_BATCH).await? {
            self.forget(&id);
            match self.subject(store, &id).await? {
                Some(_) => swept.there += 1,
                None => swept.gone += 1,
            }
        }
        Ok(swept)
    }

    /// Note what IAM said of `id`, asked just now: the identity's row
    /// keeps its email and username and when IAM last vouched for it, and
    /// an identity IAM no longer has is erased here too. Neither fails the
    /// request asking: a sweep comes back to it.
    async fn heard(&self, store: &Store, id: &Uuid, subject: Option<&Subject>) {
        match subject {
            Some(who) => {
                if let Err(err) = store.vouched(who).await {
                    tracing::warn!(%id, "Noting that IAM vouched for an identity: {err:#}");
                }
            }
            None => match store.erase_identity(id).await {
                Ok(0) => {}
                Ok(rows) => tracing::info!(%id, rows, "Erased an identity IAM no longer has"),
                Err(err) => tracing::error!(%id, "Erasing an identity IAM no longer has: {err:#}"),
            },
        }
    }
}

impl Store {
    /// The row in `users` for an identity IAM vouched for: made the first
    /// time, and its email and username kept as IAM says them.
    pub async fn mirror(
        &self,
        id: &Uuid,
        email: Option<&str>,
        username: Option<&str>,
    ) -> Result<()> {
        let users = self.pool_for_user(id).await?;
        sqlx::query(
            "INSERT INTO users (id, email, username, created_at, seen_at)
             VALUES ($1, $2, $3, now(), now())
             ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email, username = EXCLUDED.username,
                                            seen_at = EXCLUDED.seen_at
              WHERE users.email IS DISTINCT FROM EXCLUDED.email
                 OR users.username IS DISTINCT FROM EXCLUDED.username
                 OR users.seen_at < EXCLUDED.seen_at - INTERVAL '1 hour'",
        )
        .bind(id)
        .bind(email)
        .bind(username)
        .execute(&users)
        .await
        .with_context(|| format!("keeping {id}'s row in users"))?;
        Ok(())
    }

    /// Note that IAM vouched for `who` just now, on its row in `users` if
    /// it has one: its email and username as IAM says them, and when. At
    /// most one write an hour when nothing changed.
    pub async fn vouched(&self, who: &Subject) -> Result<()> {
        let users = self.pool_for_user(&who.id).await?;
        sqlx::query(
            "UPDATE users SET email = $2, username = $3, seen_at = now()
              WHERE id = $1
                AND (email IS DISTINCT FROM $2 OR username IS DISTINCT FROM $3
                     OR seen_at < now() - INTERVAL '1 hour')",
        )
        .bind(who.id)
        .bind(&who.email)
        .bind(&who.username)
        .execute(&users)
        .await
        .with_context(|| format!("noting IAM vouched for {}", who.id))?;
        Ok(())
    }

    /// Up to `limit` identities per database IAM hasn't vouched for since
    /// `since`, the longest unseen first.
    pub async fn unseen_since(
        &self,
        since: chrono::DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<Uuid>> {
        let mut ids = Vec::new();
        for pool in self.db().every_pool().await? {
            let found: Vec<Uuid> = sqlx::query_scalar(
                "SELECT id FROM users WHERE seen_at < $1 ORDER BY seen_at LIMIT $2",
            )
            .bind(since)
            .bind(limit)
            .fetch_all(&pool)
            .await
            .context("finding identities IAM hasn't vouched for lately")?;
            ids.extend(found);
        }
        // The main database can be one of the shards too.
        ids.sort_unstable();
        ids.dedup();
        Ok(ids)
    }

    /// Delete every row about `id`, an identity IAM no longer has: its rows
    /// in [`ELSEWHERE_WITH_USER_ID`], on every database, then its row in
    /// `users`, which takes what hangs off it (its keys' index, passkeys,
    /// roles) and its first environment with all that's in it (provider
    /// keys, servers, hosts, enrolments, tasks' index), by a trigger of
    /// migration 0047.
    /// `users` goes last, so one stopped halfway is still found and done
    /// again. How many rows it deleted, not counting what went with them.
    pub async fn erase_identity(&self, id: &Uuid) -> Result<u64> {
        let mut rows = 0;
        for pool in self.db().every_pool().await? {
            for table in ELSEWHERE_WITH_USER_ID {
                rows += sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DELETE FROM {table} WHERE user_id = $1"
                )))
                .bind(id)
                .execute(&pool)
                .await
                .with_context(|| format!("erasing {id}'s rows in {table}"))?
                .rows_affected();
            }
        }
        let users = self.pool_for_user(id).await?;
        rows += sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&users)
            .await
            .with_context(|| format!("erasing {id}'s row in users"))?
            .rows_affected();
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::environment::EnvironmentId;

    fn local() -> Identity {
        let mut settings = Settings::from_env().unwrap();
        settings.iam_url = "http://iam.test".into();
        settings.iam_client_id = "uzcode-console".into();
        Identity::local(&settings)
    }

    #[tokio::test]
    async fn an_access_token_counts_only_from_iam_for_us_and_live() {
        let iam = local();
        let keys = oidc::Keys::new(LOCAL_SECRET);
        let ada = Uuid::new_v4();
        let now = Utc::now().timestamp();
        let token = |change: &dyn Fn(&mut Value)| {
            let mut claims = json!({
                "iss": "http://iam.test", "sub": ada.to_string(), "aud": "uzcode-console",
                "token_use": "access", "permissions": ["hosts.list"], "exp": now + 600,
            });
            change(&mut claims);
            keys.sign(&claims)
        };
        let access = iam.access(&token(&|_| {})).await.unwrap().unwrap();
        assert_eq!(access.user_id, ada);
        assert_eq!(access.client, "uzcode-console");
        assert_eq!(
            access.permissions,
            iam::Permissions::from(["hosts.list".to_string()])
        );
        // uz work's own client (#222) counts for an access token, not for
        // a login to the console.
        let cli = token(&|c| c["aud"] = json!("uz-work"));
        let by_cli = iam.access(&cli).await.unwrap().unwrap();
        assert_eq!((by_cli.user_id, by_cli.client.as_str()), (ada, "uz-work"));
        assert!(iam.verify(&cli).await.unwrap().is_none());
        for wrong in [
            &(|c: &mut Value| c["iss"] = json!("https://elsewhere")) as &dyn Fn(&mut Value),
            &|c| c["aud"] = json!("forgejo"),
            &|c| c["aud"] = json!("uz"),
            &|c| c["aud"] = json!(["forgejo", "uz"]),
            &|c| c["token_use"] = json!("id"),
            &|c| c["exp"] = json!(now - 1),
        ] {
            assert!(iam.access(&token(wrong)).await.unwrap().is_none());
        }
        let forged = oidc::Keys::new("someone else").sign(&json!({
            "iss": "http://iam.test", "sub": ada.to_string(), "aud": "uzcode-console",
            "token_use": "access", "exp": now + 600,
        }));
        assert!(iam.access(&forged).await.unwrap().is_none());
        assert!(iam.access("not a token").await.unwrap().is_none());
    }

    /// How many rows on every database are about `id`: its row in `users`,
    /// its first environment, and every row with its `user_id`, in any
    /// table.
    async fn rows_about(store: &Store, id: &Uuid) -> i64 {
        let mut rows = 0;
        for pool in store.db().every_pool().await.unwrap() {
            let tables: Vec<String> = sqlx::query_scalar(
                "SELECT table_name::text FROM information_schema.columns
                  WHERE table_schema = current_schema() AND column_name = 'user_id'",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            for table in tables {
                let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT count(*) FROM {table} WHERE user_id = $1"
                )))
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
                rows += n;
            }
            let n: i64 = sqlx::query_scalar(
                "SELECT (SELECT count(*) FROM users WHERE id = $1)
                      + (SELECT count(*) FROM environments WHERE id = $1)",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            rows += n;
        }
        rows
    }

    /// An identity with a bit of everything: a key, a provider key, a
    /// server, a host coming up, a task, a grant, and a row an old build
    /// wrote in a directory; its key.
    async fn busy(store: &Store, id: &Uuid) -> String {
        crate::testing::grant(store, id, "member").await;
        let key = crate::testing::key(store, id, &["hosts.list"]).await;
        crate::testing::session(store, id).await;
        let environment = EnvironmentId::first_of(id);
        store
            .set_provider_credentials(&environment, "hetzner", "sealed")
            .await
            .unwrap();
        let server_id = id.simple().to_string();
        let server = crate::store::NewServer {
            provider: "hetzner",
            provider_server_id: &server_id,
            r#type: "x1-fsn",
            name: "edge",
            status: "running",
            public_ip4: None,
            public_ip6: None,
        };
        store.create_server(&environment, server).await.unwrap();
        store
            .issue_host_enrollment(&environment, Utc::now() + chrono::Duration::hours(1), None)
            .await
            .unwrap();
        store
            .create_task(
                &environment,
                "delete_server",
                "test",
                "requested",
                &json!({}),
                &json!({}),
            )
            .await
            .unwrap();
        let email = format!("{id}@example.com");
        let directory = store
            .pool_for_key(crate::schema::EMAIL_DIRECTORY, &email)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO email_directory (email, user_id, created_at) VALUES ($1, $2, now())",
        )
        .bind(email)
        .bind(id)
        .execute(&directory)
        .await
        .unwrap();
        key
    }

    /// Deleting an account at IAM leaves no row about it here: the first
    /// time its key is used after, IAM's 404 erases it, and someone
    /// else's rows stay.
    #[tokio::test]
    async fn an_identity_deleted_at_iam_is_erased_when_next_used() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let (app, store) = (&t.app, &t.app.store);
        let ada = crate::testing::user(store, "ada@example.com").await;
        let bob = crate::testing::user(store, "bob@example.com").await;
        let ada_key = busy(store, &ada).await;
        let bob_key = busy(store, &bob).await;
        let bobs = rows_about(store, &bob).await;
        assert!(rows_about(store, &ada).await >= 10);

        app.identity.delete_at_iam(&ada);
        let caller = crate::extract::Client::authenticate(app, &ada_key)
            .await
            .unwrap();
        assert!(caller.is_none(), "a deleted identity's key works no more");
        assert_eq!(rows_about(store, &ada).await, 0);

        let caller = crate::extract::Client::authenticate(app, &bob_key)
            .await
            .unwrap();
        assert!(caller.is_some());
        assert_eq!(rows_about(store, &bob).await, bobs);
    }

    /// An account deleted while nobody calls goes too: the sweep asks IAM
    /// about the identities it hasn't vouched for lately, and notes the
    /// ones still there as seen.
    #[tokio::test]
    async fn the_sweep_erases_identities_iam_no_longer_has() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let (app, store) = (&t.app, &t.app.store);
        let gone = crate::testing::user(store, "gone@example.com").await;
        let there = crate::testing::user(store, "there@example.com").await;
        let fresh = crate::testing::user(store, "fresh@example.com").await;
        busy(store, &gone).await;
        app.identity.delete_at_iam(&gone);
        app.identity.delete_at_iam(&fresh);

        // Just seen: not asked about yet, even though IAM no longer has it.
        assert_eq!(
            app.identity.sweep(store, Utc::now()).await.unwrap(),
            Swept::default()
        );

        let long_ago = Utc::now() - chrono::Duration::from_std(UNSEEN_FOR).unwrap();
        for id in [&gone, &there] {
            let pool = store.pool_for_user(id).await.unwrap();
            sqlx::query("UPDATE users SET seen_at = $2 WHERE id = $1")
                .bind(id)
                .bind(long_ago - chrono::Duration::hours(1))
                .execute(&pool)
                .await
                .unwrap();
        }
        let swept = app.identity.sweep(store, Utc::now()).await.unwrap();
        assert_eq!(swept, Swept { there: 1, gone: 1 });
        assert_eq!(rows_about(store, &gone).await, 0);
        // Its row in `users`, its environment, and its grant there, listed.
        assert_eq!(rows_about(store, &fresh).await, 4, "not asked about yet");
        let pool = store.pool_for_user(&there).await.unwrap();
        let seen: chrono::DateTime<Utc> =
            sqlx::query_scalar("SELECT seen_at FROM users WHERE id = $1")
                .bind(there)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(
            Utc::now() - seen < chrono::Duration::minutes(1),
            "noted as seen"
        );
        assert_eq!(
            app.identity.sweep(store, Utc::now()).await.unwrap(),
            Swept::default()
        );
    }

    /// Every table with a `user_id` either goes with the `users` row by a
    /// foreign key that cascades, or is one erasing deletes from itself.
    #[tokio::test]
    async fn erasing_reaches_every_table_with_a_user_id() {
        let Some(t) = crate::testing::app(|_| {}).await else {
            return;
        };
        let pool = t.app.store.db().every_pool().await.unwrap().remove(0);
        let left_out: Vec<String> = sqlx::query_scalar(
            "SELECT c.table_name::text FROM information_schema.columns c
              WHERE c.table_schema = current_schema() AND c.column_name = 'user_id'
                AND NOT EXISTS (
                    SELECT 1 FROM pg_constraint k
                      JOIN pg_class t ON t.oid = k.conrelid
                      JOIN pg_class p ON p.oid = k.confrelid
                      JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = ANY(k.conkey)
                     WHERE k.contype = 'f' AND k.confdeltype = 'c' AND t.relname = c.table_name
                       AND p.relname = 'users' AND a.attname = 'user_id')
              ORDER BY 1",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        let mut ours: Vec<&str> = ELSEWHERE_WITH_USER_ID.to_vec();
        ours.sort_unstable();
        assert_eq!(left_out, ours);
    }

    #[test]
    fn logging_in_and_out_go_to_iam_as_the_console() {
        let iam = local();
        let url = url::Url::parse(&iam.authorize_url(
            "https://api.example.com/auth/callback",
            "st",
            "ch",
            "no",
            true,
            false,
        ))
        .unwrap();
        assert_eq!(url.host_str(), Some("iam.test"));
        assert_eq!(url.path(), "/oauth/authorize");
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["client_id"], "uzcode-console");
        assert_eq!(q["redirect_uri"], "https://api.example.com/auth/callback");
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["prompt"], "create");
        assert_eq!((&*q["state"], &*q["nonce"]), ("st", "no"));
        assert!(
            !iam.authorize_url("x", "s", "c", "n", false, false)
                .contains("prompt")
        );
        assert!(!q.contains_key("acr_values"));
        assert!(
            iam.authorize_url("x", "s", "c", "n", false, true)
                .contains("acr_values=phr"),
            "a staff login asks for a passkey touch"
        );
        assert_eq!(
            iam.logout_url("https://example.com/"),
            "http://iam.test/oauth/logout?client_id=uzcode-console\
             &post_logout_redirect_uri=https%3A%2F%2Fexample.com%2F"
        );
    }
}
