// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Passkeys (WebAuthn): what stands behind staff powers (#186, ADR-0001's
//! `staff` zone). A YubiKey, or any authenticator that signs with ES256.
//!
//! - **Adding one**: IAM gives the logged-in browser a challenge, the
//!   browser has the authenticator make a key pair for IAM's name, and
//!   sends back the public key (as SPKI, `getPublicKey()`), the
//!   authenticator data and the client data, which name the challenge and
//!   the page's origin. Attestation isn't asked for: what matters is that
//!   this account holds the key from now on, not who made it. An account's
//!   first passkey comes with its session alone; every later one only after
//!   a touch of one it has, so a password doesn't add keys to an account
//!   that has some.
//! - **A touch** (an assertion): IAM gives a challenge, the authenticator
//!   signs it with the key for IAM's origin and the person touches it. The
//!   session then carries `iam.manage` and `catalog.sync` (when it holds
//!   them) for [`iam::TOUCH_HOURS`], and so do the codes, tokens and
//!   refresh tokens it gets in that time. A page on any other origin can't
//!   get a signature IAM takes: the browser puts the origin in what's
//!   signed, which is what makes it phishing-resistant.

use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::config::Settings;
use super::store::{Store, hash, token_urlsafe};

/// How long a challenge may wait for its touch.
pub const CHALLENGE_MINUTES: i64 = 5;

/// COSE's number for ES256, the one algorithm taken.
pub const ES256: i64 = -7;

/// What a challenge is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    /// Adding a passkey.
    Register,
    /// A touch of one.
    Assert,
}

impl Purpose {
    fn name(self) -> &'static str {
        match self {
            Purpose::Register => "register",
            Purpose::Assert => "assert",
        }
    }

    /// The `type` the browser puts in the client data for it.
    fn client_type(self) -> &'static str {
        match self {
            Purpose::Register => "webauthn.create",
            Purpose::Assert => "webauthn.get",
        }
    }
}

/// The relying party's id: IAM's host name. A passkey made for it works
/// on that name and nowhere else.
pub fn rp_id(settings: &Settings) -> String {
    url::Url::parse(&settings.public_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default()
}

/// The origin IAM's pages are on, which the browser names in what's signed.
pub fn origin(settings: &Settings) -> String {
    url::Url::parse(&settings.public_url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_default()
}

fn decode(field: &str, text: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| anyhow::anyhow!("{field} isn't base64url"))
}

/// The challenge named in `client_data` (the browser's JSON), once it's
/// for `purpose` and from IAM's own `origin`.
pub fn client_challenge(client_data: &[u8], purpose: Purpose, origin: &str) -> Result<String> {
    let data: Value = serde_json::from_slice(client_data)
        .map_err(|_| anyhow::anyhow!("the client data isn't JSON"))?;
    if data["type"] != purpose.client_type() {
        bail!("the client data is for another ceremony");
    }
    if data["origin"] != origin {
        bail!("the client data is from another site");
    }
    if data["crossOrigin"] == true {
        bail!("the client data is from a frame of another site");
    }
    match data["challenge"].as_str() {
        Some(challenge) if !challenge.is_empty() => Ok(challenge.to_string()),
        _ => bail!("the client data names no challenge"),
    }
}

/// What the authenticator says, as far as IAM reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthData {
    /// The person touched it.
    pub user_present: bool,
    pub sign_count: u32,
    /// The new key's credential id, when it made one.
    pub credential_id: Option<Vec<u8>>,
}

/// The authenticator data, once it's for `rp_id`.
pub fn auth_data(bytes: &[u8], rp_id: &str) -> Result<AuthData> {
    if bytes.len() < 37 {
        bail!("the authenticator data is too short");
    }
    if bytes[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        bail!("the authenticator data is for another site");
    }
    let flags = bytes[32];
    let sign_count = u32::from_be_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]);
    let credential_id = if flags & 0x40 != 0 {
        // The attested credential data: the AAGUID, the id's length, the id.
        let rest = &bytes[37..];
        if rest.len() < 18 {
            bail!("the authenticator data's credential is cut short");
        }
        let len = u16::from_be_bytes([rest[16], rest[17]]) as usize;
        let id = rest
            .get(18..18 + len)
            .ok_or_else(|| anyhow::anyhow!("the authenticator data's credential is cut short"))?;
        Some(id.to_vec())
    } else {
        None
    };
    Ok(AuthData {
        user_present: flags & 0x01 != 0,
        sign_count,
        credential_id,
    })
}

/// A new passkey, as the browser sends it (`navigator.credentials.create`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Registration {
    /// The credential id, base64url.
    pub id: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    /// The public key as SPKI, base64url.
    pub public_key: String,
    pub public_key_algorithm: i64,
    #[serde(default)]
    pub name: String,
}

/// A touch, as the browser sends it (`navigator.credentials.get`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assertion {
    pub id: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    /// ECDSA, DER.
    pub signature: String,
}

/// A checked new passkey: its id and key, before IAM knows the challenge
/// was its own.
#[derive(Debug, Clone)]
pub struct NewKey {
    pub id: String,
    /// SEC1, uncompressed.
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub challenge: String,
}

/// Checks a new passkey's every part but the challenge, which the caller
/// takes from the store.
pub fn check_registration(reg: &Registration, rp_id: &str, origin: &str) -> Result<NewKey> {
    if reg.public_key_algorithm != ES256 {
        bail!("only passkeys that sign with ES256 work here");
    }
    let client_data = decode("clientDataJSON", &reg.client_data_json)?;
    let challenge = client_challenge(&client_data, Purpose::Register, origin)?;
    let data = auth_data(
        &decode("authenticatorData", &reg.authenticator_data)?,
        rp_id,
    )?;
    if !data.user_present {
        bail!("the passkey wasn't touched");
    }
    let id = decode("id", &reg.id)?;
    if id.is_empty() || data.credential_id.as_deref() != Some(&id[..]) {
        bail!("the authenticator data is for another passkey");
    }
    let key = p256::PublicKey::from_public_key_der(&decode("publicKey", &reg.public_key)?)
        .map_err(|_| anyhow::anyhow!("the public key isn't a P-256 one"))?;
    Ok(NewKey {
        id: URL_SAFE_NO_PAD.encode(&id),
        public_key: key.to_sec1_bytes().to_vec(),
        sign_count: data.sign_count,
        challenge,
    })
}

/// A checked touch: the challenge it signed and its count.
#[derive(Debug, Clone)]
pub struct Touch {
    pub challenge: String,
    pub sign_count: u32,
}

/// Checks a touch was signed by `public_key` (SEC1) for IAM, and was a
/// touch. Whether the challenge and the key are the account's is the
/// caller's.
pub fn check_assertion(
    assertion: &Assertion,
    public_key: &[u8],
    rp_id: &str,
    origin: &str,
) -> Result<Touch> {
    let client_data = decode("clientDataJSON", &assertion.client_data_json)?;
    let challenge = client_challenge(&client_data, Purpose::Assert, origin)?;
    let auth = decode("authenticatorData", &assertion.authenticator_data)?;
    let data = auth_data(&auth, rp_id)?;
    if !data.user_present {
        bail!("the passkey wasn't touched");
    }
    let key = VerifyingKey::from_sec1_bytes(public_key)
        .map_err(|_| anyhow::anyhow!("the kept public key doesn't read"))?;
    let signature = Signature::from_der(&decode("signature", &assertion.signature)?)
        .map_err(|_| anyhow::anyhow!("the signature isn't ECDSA"))?;
    let mut signed = auth;
    signed.extend_from_slice(&Sha256::digest(&client_data));
    key.verify(&signed, &signature)
        .map_err(|_| anyhow::anyhow!("the signature doesn't check out"))?;
    Ok(Touch {
        challenge,
        sign_count: data.sign_count,
    })
}

/// A passkey of an account, as the account page lists it.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Passkey {
    pub id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

impl Store {
    /// A challenge for `user_id` to sign for `purpose`.
    pub async fn start_passkey_challenge(
        &self,
        user_id: &Uuid,
        purpose: Purpose,
    ) -> Result<String> {
        let challenge = token_urlsafe();
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO passkey_challenges (challenge_hash, purpose, user_id, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(hash(&challenge))
        .bind(purpose.name())
        .bind(user_id)
        .bind(now + chrono::Duration::minutes(CHALLENGE_MINUTES))
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(challenge)
    }

    /// Whether `challenge` was given to `user_id` for `purpose`, and is
    /// live; used up either way.
    pub async fn take_passkey_challenge(
        &self,
        challenge: &str,
        user_id: &Uuid,
        purpose: Purpose,
    ) -> Result<bool> {
        let row: Option<(String, Uuid, DateTime<Utc>)> = sqlx::query_as(
            "DELETE FROM passkey_challenges WHERE challenge_hash = $1
             RETURNING purpose, user_id, expires_at",
        )
        .bind(hash(challenge))
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some_and(|(p, u, expires)| {
            p == purpose.name() && u == *user_id && expires > Utc::now()
        }))
    }

    /// `user_id`'s passkeys, the oldest first.
    pub async fn passkeys(&self, user_id: &Uuid) -> Result<Vec<Passkey>> {
        Ok(sqlx::query_as(
            "SELECT id, name, created_at, last_used_at FROM passkeys
              WHERE user_id = $1 ORDER BY created_at, id",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Keep `key` as `user_id`'s; false when that credential is kept
    /// already.
    pub async fn add_passkey(&self, user_id: &Uuid, key: &NewKey, name: &str) -> Result<bool> {
        let done = sqlx::query(
            "INSERT INTO passkeys (id, user_id, public_key, sign_count, name, created_at)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO NOTHING",
        )
        .bind(&key.id)
        .bind(user_id)
        .bind(&key.public_key)
        .bind(i64::from(key.sign_count))
        .bind(name)
        .bind(Utc::now())
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// The public key and last count of `user_id`'s passkey `id`.
    pub async fn passkey_key(&self, user_id: &Uuid, id: &str) -> Result<Option<(Vec<u8>, i64)>> {
        Ok(sqlx::query_as(
            "SELECT public_key, sign_count FROM passkeys WHERE id = $1 AND user_id = $2",
        )
        .bind(id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Passkey `id` was used, with `sign_count`.
    pub async fn passkey_used(&self, id: &str, sign_count: u32) -> Result<()> {
        sqlx::query("UPDATE passkeys SET sign_count = $2, last_used_at = $3 WHERE id = $1")
            .bind(id)
            .bind(i64::from(sign_count))
            .bind(Utc::now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Take `user_id`'s passkey `id` away; whether there was one.
    pub async fn remove_passkey(&self, user_id: &Uuid, id: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM passkeys WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }
}

/// Whether a count of `new` after `kept` is one a copy of the key would
/// give: authenticators that count (most don't, and say 0) only go up.
pub fn cloned(kept: i64, new: u32) -> bool {
    (kept != 0 || new != 0) && i64::from(new) <= kept
}

/// A software authenticator, for the tests: what a YubiKey does.
#[cfg(test)]
pub mod soft {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;
    use p256::pkcs8::EncodePublicKey;
    use serde_json::json;

    pub struct Authenticator {
        pub key: SigningKey,
        pub id: Vec<u8>,
        pub count: u32,
    }

    impl Authenticator {
        pub fn new() -> Self {
            let mut seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
            let key = SigningKey::from_slice(&seed).expect("a key");
            let mut id = vec![0u8; 16];
            rand::RngCore::fill_bytes(&mut rand::rng(), &mut id);
            Authenticator { key, id, count: 0 }
        }

        fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
            json!({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false})
                .to_string()
                .into_bytes()
        }

        fn auth_data(&self, rp_id: &str, flags: u8, with_credential: bool) -> Vec<u8> {
            let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
            data.push(flags);
            data.extend_from_slice(&self.count.to_be_bytes());
            if with_credential {
                data.extend_from_slice(&[0u8; 16]);
                data.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
                data.extend_from_slice(&self.id);
            }
            data
        }

        /// What the browser sends to add this key.
        pub fn register(&self, challenge: &str, rp_id: &str, origin: &str) -> Value {
            let spki = self
                .key
                .verifying_key()
                .to_public_key_der()
                .expect("SPKI")
                .into_vec();
            json!({
                "id": URL_SAFE_NO_PAD.encode(&self.id),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(Self::client_data("webauthn.create", challenge, origin)),
                "authenticatorData": URL_SAFE_NO_PAD.encode(self.auth_data(rp_id, 0x41, true)),
                "publicKey": URL_SAFE_NO_PAD.encode(spki),
                "publicKeyAlgorithm": ES256,
                "name": "test key",
            })
        }

        /// What the browser sends for a touch.
        pub fn assert(&mut self, challenge: &str, rp_id: &str, origin: &str) -> Value {
            self.count += 1;
            let client_data = Self::client_data("webauthn.get", challenge, origin);
            let auth = self.auth_data(rp_id, 0x01, false);
            let mut signed = auth.clone();
            signed.extend_from_slice(&Sha256::digest(&client_data));
            let signature: Signature = self.key.sign(&signed);
            json!({
                "id": URL_SAFE_NO_PAD.encode(&self.id),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "authenticatorData": URL_SAFE_NO_PAD.encode(auth),
                "signature": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::soft::Authenticator;
    use super::*;

    const RP: &str = "iam.example.com";
    const ORIGIN: &str = "https://iam.example.com";

    fn reg(value: serde_json::Value) -> Registration {
        serde_json::from_value(value).unwrap()
    }

    fn assertion(value: serde_json::Value) -> Assertion {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn a_key_registers_and_its_touch_checks_out() {
        let mut yubikey = Authenticator::new();
        let new = check_registration(&reg(yubikey.register("c-1", RP, ORIGIN)), RP, ORIGIN)
            .expect("it registers");
        assert_eq!(new.challenge, "c-1");
        assert_eq!(new.id, URL_SAFE_NO_PAD.encode(&yubikey.id));
        let touch = check_assertion(
            &assertion(yubikey.assert("c-2", RP, ORIGIN)),
            &new.public_key,
            RP,
            ORIGIN,
        )
        .expect("the touch checks out");
        assert_eq!(touch.challenge, "c-2");
        assert_eq!(touch.sign_count, 1);
    }

    #[test]
    fn a_touch_for_another_site_or_key_is_refused() {
        let mut yubikey = Authenticator::new();
        let new = check_registration(&reg(yubikey.register("c", RP, ORIGIN)), RP, ORIGIN).unwrap();
        // A phishing page: its origin is in what's signed.
        let phished = assertion(yubikey.assert("c", RP, "https://iam.example.com.evil.example"));
        assert!(check_assertion(&phished, &new.public_key, RP, ORIGIN).is_err());
        // Signed for another relying party.
        let other = assertion(yubikey.assert("c", "evil.example", ORIGIN));
        assert!(check_assertion(&other, &new.public_key, RP, ORIGIN).is_err());
        // Another key's signature.
        let mut stranger = Authenticator::new();
        let forged = assertion(stranger.assert("c", RP, ORIGIN));
        assert!(check_assertion(&forged, &new.public_key, RP, ORIGIN).is_err());
        // A registration isn't a touch.
        let mut wrong = yubikey.register("c", RP, ORIGIN);
        wrong["signature"] = wrong["publicKey"].clone();
        assert!(check_assertion(&assertion(wrong), &new.public_key, RP, ORIGIN).is_err());
    }

    #[test]
    fn registration_takes_only_es256_and_a_touch() {
        let yubikey = Authenticator::new();
        let mut rsa = yubikey.register("c", RP, ORIGIN);
        rsa["publicKeyAlgorithm"] = (-257).into();
        assert!(check_registration(&reg(rsa), RP, ORIGIN).is_err());
        let mut other_id = yubikey.register("c", RP, ORIGIN);
        other_id["id"] = URL_SAFE_NO_PAD.encode(b"another").into();
        assert!(check_registration(&reg(other_id), RP, ORIGIN).is_err());
        assert!(
            check_registration(
                &reg(yubikey.register("c", RP, ORIGIN)),
                "evil.example",
                ORIGIN
            )
            .is_err()
        );
    }

    #[test]
    fn counts_only_go_up_when_they_count() {
        assert!(!cloned(0, 0));
        assert!(!cloned(4, 5));
        assert!(cloned(5, 5));
        assert!(cloned(5, 0));
        assert!(!cloned(0, 1));
    }
}
