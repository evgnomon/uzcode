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
    ttl: Duration,
    subjects: Mutex<HashMap<Uuid, (Instant, Option<Subject>)>>,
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
            ttl: Duration::from_secs(settings.iam_cache_seconds),
            subjects: Mutex::new(HashMap::new()),
        }
    }

    /// The stand-in IAM of the tests, which keeps nothing.
    #[cfg(test)]
    pub fn local(settings: &Settings) -> Identity {
        Identity {
            source: Source::Local,
            issuer: settings.iam_url.clone(),
            client_id: settings.iam_client_id.clone(),
            ttl: Duration::ZERO,
            subjects: Mutex::new(HashMap::new()),
        }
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
    /// identity: kept for a while, so not every request asks.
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
            Source::Local => local_subject(store, id).await?,
        };
        let _ = store;
        if !self.ttl.is_zero() {
            let mut subjects = self.subjects.lock().unwrap();
            subjects.retain(|_, (at, _)| at.elapsed() < self.ttl);
            subjects.insert(*id, (Instant::now(), subject.clone()));
        }
        Ok(subject)
    }

    async fn ask(&self, iam: &Iam, id: &Uuid) -> Result<Option<Subject>> {
        let answer = iam
            .http
            .get(format!("{}/oauth/subjects/{id}", self.issuer))
            .basic_auth(&self.client_id, Some(&iam.secret))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .context("asking IAM what an identity holds")?;
        match answer.status() {
            reqwest::StatusCode::NOT_FOUND => Ok(None),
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
        let Some(claims) = self.verify(token).await? else {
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
        Ok(Some(Access {
            user_id,
            permissions,
        }))
    }

    /// The claims of a token IAM signed for this client that hasn't run
    /// out: its key one of IAM's, its issuer IAM and its audience us.
    async fn verify(&self, token: &str) -> Result<Option<Map<String, Value>>> {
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
        let for_us = match claims.get("aud") {
            Some(Value::String(aud)) => *aud == self.client_id,
            Some(Value::Array(auds)) => auds.iter().any(|a| *a == *self.client_id),
            _ => false,
        };
        Ok((live && ours && for_us).then_some(claims))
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
            "INSERT INTO users (id, email, username, created_at) VALUES ($1, $2, $3, now())
             ON CONFLICT (id) DO UPDATE SET email = EXCLUDED.email, username = EXCLUDED.username
              WHERE users.email IS DISTINCT FROM EXCLUDED.email
                 OR users.username IS DISTINCT FROM EXCLUDED.username",
        )
        .bind(id)
        .bind(email)
        .bind(username)
        .execute(&users)
        .await
        .with_context(|| format!("keeping {id}'s row in users"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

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
        assert_eq!(
            access.permissions,
            iam::Permissions::from(["hosts.list".to_string()])
        );
        for wrong in [
            &(|c: &mut Value| c["iss"] = json!("https://elsewhere")) as &dyn Fn(&mut Value),
            &|c| c["aud"] = json!("forgejo"),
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
