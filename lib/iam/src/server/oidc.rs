// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! OpenID Connect: IAM as the login of every component.
//!
//! The routes are in `routes/oidc.rs`; this is what they stand on: the
//! clients, the key tokens are signed with, the tokens, and the codes.
//!
//! - A client is a file in [`Settings::oidc_clients_dir`] named by its id
//!   (on the cluster, a key of the iam/oidc-clients secret): its secret,
//!   the addresses it may be sent back to, and the permission a person
//!   needs to log in to it (`forgejo` needs `login.forgejo`). Read on each
//!   use, so a new one works without a restart. A client naming no
//!   permission, or one lib/iam doesn't know, logs nobody in.
//! - Tokens are ES256 JWTs, signed with a key made from IAM's secret key,
//!   so every instance signs with the same one and nothing new is kept.
//! - The ID token and the access token carry the user's permissions as
//!   they were when they were made (`permissions`), so a service checks a
//!   request with the token alone. They live [`TOKEN_SECONDS`]; a site
//!   gets new ones with its refresh token, which reads the permissions
//!   again, so a grant taken away lands within that.

use std::path::Path;

use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::config::Settings;
use super::store::{Store, Who, hash, token_urlsafe};

/// How long a code works: only for the site's server to swap it, at once.
pub const CODE_SECONDS: i64 = 120;
/// How long the ID and access tokens work, and so how long a grant taken
/// away may still show in one.
pub const TOKEN_SECONDS: i64 = 600;
/// How long a refresh token works unused. Each use replaces it.
pub const REFRESH_DAYS: i64 = 30;

/// A site that logs in with IAM.
#[derive(Debug, Clone, Deserialize)]
pub struct Client {
    /// What it swaps codes with; a public client has none.
    #[serde(default)]
    pub secret: String,
    pub redirect_uris: Vec<String>,
    /// What a person needs to log in to it.
    #[serde(default)]
    pub permission: Option<String>,
    /// Anyone with an identity may log in to it, one holding nothing too:
    /// for a site whose own pages say what's missing and how to get it,
    /// as uzcode.ai's account page does (ADR-0003). Instead of
    /// `permission`.
    #[serde(default)]
    pub anyone: bool,
    /// A first login to it starts the identity's trial (once per
    /// identity, as `iam::start_trial` has it): signing up through
    /// uzcode.ai gives the 7 days (#165).
    #[serde(default)]
    pub starts_trial: bool,
    /// It may ask what an identity holds now (`/oauth/subjects/{id}`): a
    /// service that checks credentials of its own, like uz-agent-api's
    /// API keys, without a token from the person at hand.
    #[serde(default)]
    pub subjects: bool,
    /// Where IAM may send the browser once it has logged out there.
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// A program on someone's own machine, like `uz iam`, which can keep no
    /// secret (RFC 8252): it swaps its codes with PKCE alone, and a
    /// redirect URI on the loopback address (`http://127.0.0.1/callback`)
    /// stands for that path on any port. Its `secret` is never used.
    #[serde(default)]
    pub public: bool,
}

/// Who may log in to a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// It names no permission, or one lib/iam doesn't know.
    Nobody,
    /// Anyone with an identity.
    Anyone,
    /// Who holds this.
    Permission(&'static str),
}

impl Needs {
    /// Whether someone holding `held` may log in.
    pub fn admits(&self, held: &iam::Permissions) -> bool {
        match self {
            Needs::Nobody => false,
            Needs::Anyone => true,
            Needs::Permission(p) => held.contains(*p),
        }
    }
}

impl Client {
    /// Whether `secret` is this client's, in constant time. A public
    /// client has none.
    pub fn is_secret(&self, secret: &str) -> bool {
        !self.public
            && !self.secret.is_empty()
            && bool::from(self.secret.as_bytes().ct_eq(secret.as_bytes()))
    }

    /// Whether a login may be sent back to `uri`: one of its
    /// `redirect_uris`, or for a public client, one of them on the
    /// loopback address with any port, as RFC 8252 has it.
    pub fn may_redirect_to(&self, uri: &str) -> bool {
        if self.redirect_uris.iter().any(|r| r == uri) {
            return true;
        }
        if !self.public {
            return false;
        }
        let Ok(mut given) = url::Url::parse(uri) else {
            return false;
        };
        let loopback = given.scheme() == "http"
            && matches!(given.host_str(), Some("127.0.0.1") | Some("[::1]"));
        if !loopback || given.set_port(None).is_err() {
            return false;
        }
        self.redirect_uris.iter().any(|r| r == given.as_str())
    }

    /// Who may log in to it: `anyone`, else who holds its permission as
    /// lib/iam knows it; nobody when it names none, or one lib/iam doesn't
    /// know.
    pub fn needs(&self) -> Needs {
        if self.anyone {
            return Needs::Anyone;
        }
        match self.permission.as_deref().and_then(iam::permission) {
            Some(p) => Needs::Permission(p.name),
            None => Needs::Nobody,
        }
    }
}

/// The client `id`, if there is one.
pub fn client(settings: &Settings, id: &str) -> Result<Option<Client>> {
    // A key of a Kubernetes secret: letters, digits, `-`, `_` and `.`; and
    // never the volume's own `..data` and the like.
    let fine = !id.is_empty()
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !fine {
        return Ok(None);
    }
    let path = Path::new(&settings.oidc_clients_dir).join(id);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => bail!("reading {}: {err}", path.display()),
    };
    match serde_json::from_str(&text) {
        Ok(client) => Ok(Some(client)),
        Err(err) => bail!("{} isn't a client: {err}", path.display()),
    }
}

/// The origin of an address (`https://uzcode.ai` of
/// `https://uzcode.ai/account`), for http and https only.
fn origin(address: &str) -> Option<String> {
    let url = url::Url::parse(address).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

/// Where IAM's pages may send a browser on to: the sites of its clients
/// (the origins of the addresses each may be sent back to, after a login
/// and after a logout) and the brand's own site.
pub fn origins(settings: &Settings) -> Vec<String> {
    let mut origins: Vec<String> = origin(&settings.home_url).into_iter().collect();
    let entries = std::fs::read_dir(&settings.oidc_clients_dir)
        .into_iter()
        .flatten()
        .flatten();
    for entry in entries {
        let Some(id) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(Some(client)) = client(settings, &id) else {
            continue;
        };
        let addresses = client
            .redirect_uris
            .iter()
            .chain(&client.post_logout_redirect_uris);
        origins.extend(addresses.filter_map(|a| origin(a)));
    }
    origins.sort();
    origins.dedup();
    origins
}

/// `to`, when it's an address on one of [`origins`]; never anywhere else,
/// so a link to IAM can't send someone on to a site of an attacker's.
pub fn back_to(settings: &Settings, to: &str) -> Option<String> {
    let at = origin(to)?;
    origins(settings).contains(&at).then(|| to.to_string())
}

/// The key tokens are signed with.
pub struct Keys {
    signing: SigningKey,
    verifying: VerifyingKey,
    kid: String,
}

impl Keys {
    /// The key made from IAM's secret key: the same on every instance.
    pub fn new(secret_key: &str) -> Keys {
        for counter in 0u32.. {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret_key.as_bytes())
                .expect("HMAC takes a key of any length");
            mac.update(b"iam.clusterlean.com OpenID Connect signing key");
            mac.update(&counter.to_be_bytes());
            // Only a value of 0 or past the curve's order isn't a key: next
            // to never, so the next counter is there for it.
            if let Ok(signing) = SigningKey::from_slice(&mac.finalize().into_bytes()) {
                let verifying = *signing.verifying_key();
                let point = verifying.to_encoded_point(false);
                let kid = URL_SAFE_NO_PAD.encode(&Sha256::digest(point.as_bytes())[..12]);
                return Keys {
                    signing,
                    verifying,
                    kid,
                };
            }
        }
        unreachable!("a 32 bit counter runs out first")
    }

    /// The public key, as a JWK.
    pub fn jwk(&self) -> Value {
        let point = self.verifying.to_encoded_point(false);
        let coordinate =
            |c: Option<&p256::FieldBytes>| URL_SAFE_NO_PAD.encode(c.expect("uncompressed"));
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": coordinate(point.x()),
            "y": coordinate(point.y()),
            "use": "sig",
            "alg": "ES256",
            "kid": self.kid,
        })
    }

    /// `claims`, as a signed JWT.
    pub fn sign(&self, claims: &Value) -> String {
        let header = json!({"alg": "ES256", "typ": "JWT", "kid": self.kid});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature: Signature = self.signing.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    /// The claims of a JWT this key signed, or `None`. Whether they still
    /// hold (`exp`, `aud`) is the caller's to check.
    pub fn verify(&self, token: &str) -> Option<Map<String, Value>> {
        let (input, signature) = token.rsplit_once('.')?;
        let (header, payload) = input.split_once('.')?;
        let decode = |part: &str| -> Option<Value> {
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
        };
        if decode(header)?["alg"] != "ES256" {
            return None;
        }
        let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?).ok()?;
        self.verifying.verify(input.as_bytes(), &signature).ok()?;
        match decode(payload)? {
            Value::Object(claims) => Some(claims),
            _ => None,
        }
    }
}

/// What the person is, as the tokens and userinfo say it. Every client is
/// one we set up, so each gets the email and the username whatever scope it
/// asked for: Forgejo can't make an account without them.
pub fn claims(who: &Who) -> Map<String, Value> {
    let mut claims = Map::new();
    claims.insert("sub".into(), json!(who.id.to_string()));
    claims.insert("email".into(), json!(who.email));
    // An account is only made once a code mailed to it is typed in.
    claims.insert("email_verified".into(), json!(true));
    if let Some(username) = &who.username {
        for claim in ["preferred_username", "nickname", "name"] {
            claims.insert(claim.into(), json!(username));
        }
    }
    claims
}

/// What PKCE's S256 makes of a verifier.
pub fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// A login on its way back to a client: what the code stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub client_id: String,
    pub user_id: Uuid,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    /// When the session it came from last had a passkey touched.
    pub touched_at: Option<DateTime<Utc>>,
}

/// What a refresh token stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refresh {
    pub client_id: String,
    pub user_id: Uuid,
    pub scope: String,
    /// When the login it carries on had a passkey touched.
    pub touched_at: Option<DateTime<Utc>>,
}

impl Store {
    /// A code for `grant`, good for [`CODE_SECONDS`] and one swap.
    pub async fn start_oauth_code(&self, grant: &Grant) -> Result<String> {
        let code = token_urlsafe();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO oauth_codes
                 (code_hash, client_id, user_id, redirect_uri, scope, nonce, code_challenge,
                  expires_at, created_at, touched_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(hash(&code))
        .bind(&grant.client_id)
        .bind(grant.user_id)
        .bind(&grant.redirect_uri)
        .bind(&grant.scope)
        .bind(&grant.nonce)
        .bind(&grant.code_challenge)
        .bind(now + chrono::Duration::seconds(CODE_SECONDS))
        .bind(now)
        .bind(grant.touched_at)
        .execute(&self.pool)
        .await?;
        Ok(code)
    }

    /// The grant behind `code`, used up: a second swap finds nothing.
    pub async fn take_oauth_code(&self, code: &str) -> Result<Option<Grant>> {
        if code.is_empty() {
            return Ok(None);
        }
        type Row = (
            String,
            Uuid,
            String,
            String,
            Option<String>,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let row: Option<Row> = sqlx::query_as(
            "DELETE FROM oauth_codes WHERE code_hash = $1
             RETURNING client_id, user_id, redirect_uri, scope, nonce, code_challenge, expires_at,
                       touched_at",
        )
        .bind(hash(code))
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.and_then(
            |(
                client_id,
                user_id,
                redirect_uri,
                scope,
                nonce,
                code_challenge,
                expires_at,
                touched_at,
            )| {
                (expires_at > Utc::now()).then_some(Grant {
                    client_id,
                    user_id,
                    redirect_uri,
                    scope,
                    nonce,
                    code_challenge,
                    touched_at,
                })
            },
        ))
    }

    /// A refresh token for `refresh`, good for [`REFRESH_DAYS`] and one use.
    pub async fn start_refresh(&self, refresh: &Refresh) -> Result<String> {
        let token = token_urlsafe();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO refresh_tokens
                 (token_hash, client_id, user_id, scope, expires_at, created_at, touched_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(hash(&token))
        .bind(&refresh.client_id)
        .bind(refresh.user_id)
        .bind(&refresh.scope)
        .bind(now + chrono::Duration::days(REFRESH_DAYS))
        .bind(now)
        .bind(refresh.touched_at)
        .execute(&self.pool)
        .await?;
        Ok(token)
    }

    /// What `token` stands for, used up.
    pub async fn take_refresh(&self, token: &str) -> Result<Option<Refresh>> {
        if token.is_empty() {
            return Ok(None);
        }
        type Row = (String, Uuid, String, DateTime<Utc>, Option<DateTime<Utc>>);
        let row: Option<Row> = sqlx::query_as(
            "DELETE FROM refresh_tokens WHERE token_hash = $1
             RETURNING client_id, user_id, scope, expires_at, touched_at",
        )
        .bind(hash(token))
        .fetch_optional(&self.pool)
        .await?;
        Ok(
            row.and_then(|(client_id, user_id, scope, expires_at, touched_at)| {
                (expires_at > Utc::now()).then_some(Refresh {
                    client_id,
                    user_id,
                    scope,
                    touched_at,
                })
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_check_with_the_key_that_signed_them() {
        let keys = Keys::new("a secret");
        let token = keys.sign(&json!({"sub": "ada", "n": 1}));
        let claims = keys.verify(&token).expect("it checks");
        assert_eq!(claims["sub"], "ada");
        assert!(Keys::new("a secret").verify(&token).is_some());
        assert_eq!(Keys::new("a secret").jwk(), keys.jwk());
        assert!(Keys::new("another secret").verify(&token).is_none());
        let (header, rest) = token.split_once('.').unwrap();
        let (_, signature) = rest.split_once('.').unwrap();
        let forged = URL_SAFE_NO_PAD.encode(json!({"sub": "bob", "n": 1}).to_string());
        assert!(
            keys.verify(&format!("{header}.{forged}.{signature}"))
                .is_none()
        );
        assert!(keys.verify("not.a.token").is_none());
    }

    #[test]
    fn pkce_s256() {
        // RFC 7636, appendix B.
        assert_eq!(
            s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_client_id_is_a_file_name_and_nothing_more() {
        let dir = std::env::temp_dir().join(format!("iam-oidc-clients-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("forgejo"),
            r#"{"secret": "s3cret", "redirect_uris": ["https://git.example.com/cb"],
                "permission": "login.forgejo"}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("unguarded"),
            r#"{"secret": "s3cret", "redirect_uris": ["https://x.example.com/cb"]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("console"),
            r#"{"secret": "s3cret", "redirect_uris": ["https://api.example.com/cb"],
                "anyone": true}"#,
        )
        .unwrap();
        let mut settings = Settings::from_env().unwrap();
        settings.oidc_clients_dir = dir.display().to_string();
        let forgejo = client(&settings, "forgejo").unwrap().unwrap();
        assert!(forgejo.is_secret("s3cret"));
        assert!(!forgejo.is_secret(""));
        assert_eq!(forgejo.needs(), Needs::Permission("login.forgejo"));
        assert!(!forgejo.needs().admits(&iam::Permissions::new()));
        assert_eq!(
            client(&settings, "unguarded").unwrap().unwrap().needs(),
            Needs::Nobody
        );
        let console = client(&settings, "console").unwrap().unwrap();
        assert_eq!(console.needs(), Needs::Anyone);
        assert!(console.needs().admits(&iam::Permissions::new()));
        for id in ["", "nobody", "..data", "../forgejo", "a/b"] {
            assert!(client(&settings, id).unwrap().is_none(), "{id}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_pages_send_browsers_on_only_to_the_clients_sites_and_home() {
        let dir = std::env::temp_dir().join(format!("iam-oidc-origins-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("console"),
            r#"{"secret": "s3cret", "redirect_uris": ["https://api.example.com/auth/callback"],
                "post_logout_redirect_uris": ["https://example.com/"], "anyone": true}"#,
        )
        .unwrap();
        std::fs::write(dir.join("broken"), "not json").unwrap();
        let mut settings = Settings::from_env().unwrap();
        settings.oidc_clients_dir = dir.display().to_string();
        settings.home_url = "https://clusterlean.example".into();
        assert_eq!(
            origins(&settings),
            [
                "https://api.example.com",
                "https://clusterlean.example",
                "https://example.com"
            ]
        );
        for fine in [
            "https://example.com/account",
            "https://example.com/account?upgrade=1",
            "https://api.example.com/auth/login?next=/hosts",
            "https://clusterlean.example/uzcode",
        ] {
            assert_eq!(back_to(&settings, fine).as_deref(), Some(fine), "{fine}");
        }
        for not in [
            "https://evil.example/account",
            "https://example.com.evil.example/",
            "http://example.com/",
            "https://example.com:8443/",
            "javascript:alert(1)",
            "//example.com/",
            "/account",
            "",
        ] {
            assert_eq!(back_to(&settings, not), None, "{not}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
