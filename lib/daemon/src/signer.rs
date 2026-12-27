// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The admins' token signer, on the controllers (#152).
//!
//! An admin's kubectl logs in to the cluster with an ID token. It used to
//! be signed by the uzcode API with a key made from its own secret, so
//! whoever read that secret, got into an API pod or into the owner's
//! mailbox could be cluster-admin. Now the controllers sign it, with a
//! key of their own that never leaves them, and only for a fresh passkey
//! assertion from an admin, on a challenge they issued:
//!
//! 1. The API asks a controller for a challenge over its relay socket
//!    (`{"type": "signer", "do": "challenge"}`) and the console has the
//!    admin's passkey sign it (WebAuthn, on uzcode.ai).
//! 2. The API carries the assertion back (`"do": "sign"`). The signer
//!    checks it against the admins' passkeys ([`Passkeys`], which come
//!    from the user config through `uz kube passkeys apply`, never from
//!    the API), and answers with an ID token good for
//!    [`TOKEN_SECONDS`] and a session good for [`SESSION_SECONDS`] from
//!    the touch.
//! 3. While the shell is open, the API trades the session for a fresh
//!    token (`"do": "refresh"`), with no new touch.
//!
//! The key is made on a controller and kept in the kube-system Secret
//! [`SECRET`], so every controller signs with the same one. The API server
//! reads its public half from the signer on its own controller
//! ([`discovery`], [`Signer::jwks`], served on [`PORT`] of the loopback by
//! the daemon's signer module).

use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::rand_core::{OsRng, RngCore};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::error::{Context, Result};

/// The Secret in [`NAMESPACE`] the signing key is kept in (`key`, PKCS#8
/// DER in base64), made by the first controller that needs it.
pub const SECRET: &str = "uzcode-signer";
/// The Secret in [`NAMESPACE`] with the admins' passkeys ([`Passkeys`] as
/// JSON under [`PASSKEYS_KEY`]), written by `uz kube passkeys apply` from
/// the user config.
pub const PASSKEYS_SECRET: &str = "uzcode-admin-passkeys";
pub const PASSKEYS_KEY: &str = "passkeys.json";
pub const NAMESPACE: &str = "kube-system";
/// On [`SECRET`]: when a token of the signer's first worked against the
/// API server. From then on the API server takes admin tokens from the
/// signer only, not from the issuer the controllers group's `oidc` names.
pub const PROVEN_ANNOTATION: &str = "uzcode.ai/proven";

/// What the signer's tokens say issued them. The API server never fetches
/// it: it reads the keys from [`DISCOVERY_URL`], on its own controller.
pub const ISSUER: &str = "https://uzcode-signer.kube-system";
/// Where the signer serves its keys, on each controller's loopback.
pub const PORT: u16 = 6449;
pub const DISCOVERY_URL: &str = "https://127.0.0.1:6449/.well-known/openid-configuration";
pub const JWKS_URL: &str = "https://127.0.0.1:6449/keys";

/// The signer's own files on a controller: its TLS certificate (made
/// there, which the API server trusts for [`DISCOVERY_URL`]) and what the
/// kube module needs to point the API server at it ([`Local`]).
pub const DIR: &str = "/var/lib/uzcode/signer";
pub const TLS_CERT_PATH: &str = "/var/lib/uzcode/signer/tls.crt";
pub const TLS_KEY_PATH: &str = "/var/lib/uzcode/signer/tls.key";
pub const LOCAL_PATH: &str = "/var/lib/uzcode/signer/issuer.json";

/// What an admin token is made out to: what the API server's
/// authentication config takes ([`crate::kube::OIDC_CLIENT_ID`]).
pub const CLIENT_ID: &str = crate::kube::OIDC_CLIENT_ID;
/// How long a token works, and how long a session trades for fresh ones
/// after the touch it began with.
pub const TOKEN_SECONDS: i64 = 900;
pub const SESSION_SECONDS: i64 = 12 * 3600;
/// How long a challenge waits for its assertion.
pub const CHALLENGE_SECONDS: i64 = 120;
/// What a session is made out to, so the API server never takes one.
const SESSION_AUDIENCE: &str = "uzcode-signer/session";
/// The most challenges waiting at once.
const MAX_CHALLENGES: usize = 64;

/// The admins' passkeys, as `uz kube passkeys apply` writes them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passkeys {
    /// The site they were registered on, its host: `uzcode.ai`. An
    /// assertion is taken from `https://<rp_id>` only.
    pub rp_id: String,
    #[serde(default)]
    pub passkeys: Vec<Passkey>,
}

/// One admin's passkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passkey {
    /// The credential's id, base64url.
    pub id: String,
    /// Its public key: P-256, SubjectPublicKeyInfo DER in base64url, as a
    /// browser's `getPublicKey()` gives it.
    pub public_key: String,
    /// The account it logs in, a token's `sub` (one of `oidc.admins`).
    pub admin: String,
    /// What the owner calls it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
}

impl Passkeys {
    pub fn validate(&self) -> Result<()> {
        let host = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        };
        if !host(&self.rp_id) {
            bail!(
                "passkeys: rp_id {:?} should be a host name, like uzcode.ai",
                self.rp_id
            );
        }
        for p in &self.passkeys {
            if URL_SAFE_NO_PAD
                .decode(&p.id)
                .map_or(true, |id| id.is_empty())
            {
                bail!("passkey {:?}: its id isn't base64url", p.name);
            }
            public_key(&p.public_key).with_ctx(|| format!("passkey {:?}", p.name))?;
            if p.admin.is_empty() {
                bail!("passkey {:?} names no admin", p.name);
            }
        }
        Ok(())
    }
}

fn public_key(spki: &str) -> Result<VerifyingKey> {
    let der = URL_SAFE_NO_PAD
        .decode(spki.trim_end_matches('='))
        .ctx("its public key isn't base64url")?;
    VerifyingKey::from_public_key_der(&der).map_err(|e| err!("its public key isn't P-256: {e}"))
}

/// What the kube module points the API server at, written by the signer
/// module once it serves its keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Local {
    /// The certificate [`DISCOVERY_URL`] is served with, PEM.
    pub ca: String,
    /// Whether a token of the signer's has worked ([`PROVEN_ANNOTATION`]).
    #[serde(default)]
    pub proven: bool,
}

impl Local {
    /// What [`LOCAL_PATH`] says, if the signer is up here.
    pub fn load() -> Option<Local> {
        serde_json::from_slice(&std::fs::read(LOCAL_PATH).ok()?).ok()
    }
}

/// A new signing key, PKCS#8 DER.
pub fn new_key() -> Result<Vec<u8>> {
    let key = SigningKey::random(&mut OsRng);
    Ok(key
        .to_pkcs8_der()
        .map_err(|e| err!("encode the signing key: {e}"))?
        .as_bytes()
        .to_vec())
}

/// The signer: its key, the admins' passkeys, and the challenges it
/// issued that no assertion answered yet.
pub struct Signer {
    key: SigningKey,
    kid: String,
    passkeys: Passkeys,
    challenges: HashMap<String, i64>,
    proven: bool,
}

impl Signer {
    /// The signer with the key `pkcs8` (PKCS#8 DER) for `passkeys`.
    pub fn new(pkcs8: &[u8], passkeys: Passkeys) -> Result<Signer> {
        let key = SigningKey::from_pkcs8_der(pkcs8)
            .map_err(|e| err!("the signing key isn't a P-256 key: {e}"))?;
        let point = key.verifying_key().to_encoded_point(false);
        let kid = URL_SAFE_NO_PAD.encode(&Sha256::digest(point.as_bytes())[..12]);
        Ok(Signer {
            key,
            kid,
            passkeys,
            challenges: HashMap::new(),
            proven: false,
        })
    }

    /// The public key, as a JWK set.
    pub fn jwks(&self) -> Value {
        let point = self.key.verifying_key().to_encoded_point(false);
        let coordinate = |c: Option<&p256::FieldBytes>| {
            URL_SAFE_NO_PAD.encode(c.map(|c| c.as_slice()).unwrap_or_default())
        };
        json!({"keys": [{
            "kty": "EC",
            "crv": "P-256",
            "x": coordinate(point.x()),
            "y": coordinate(point.y()),
            "use": "sig",
            "alg": "ES256",
            "kid": self.kid,
        }]})
    }

    fn sign_jwt(&self, claims: &Value) -> String {
        let header = json!({"alg": "ES256", "typ": "JWT", "kid": self.kid});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature: Signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    /// The claims of a JWT this signer signed, or `None`.
    pub fn verify(&self, token: &str) -> Option<Map<String, Value>> {
        let (input, signature) = token.rsplit_once('.')?;
        let (_, payload) = input.split_once('.')?;
        let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?).ok()?;
        self.key
            .verifying_key()
            .verify(input.as_bytes(), &signature)
            .ok()?;
        match serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()? {
            Value::Object(claims) => Some(claims),
            _ => None,
        }
    }

    /// An admin token for `admin`, who touched their passkey at
    /// `auth_time`, good until `exp`.
    fn token(&self, admin: &str, auth_time: i64, now: i64, exp: i64) -> String {
        self.sign_jwt(&json!({
            "iss": ISSUER,
            "sub": admin,
            "aud": CLIENT_ID,
            "groups": ["owner"],
            "amr": ["webauthn"],
            "auth_time": auth_time,
            "iat": now,
            "nbf": now - 30,
            "exp": exp,
        }))
    }

    /// A challenge for an admin's passkey to sign, good for
    /// [`CHALLENGE_SECONDS`] and once, with the site and the passkeys
    /// that may sign it.
    pub fn challenge(&mut self, now: i64) -> Result<Value> {
        if self.passkeys.passkeys.is_empty() {
            bail!(
                "No passkey is registered for this cluster's admins yet: register one on \
                 uzcode.ai (Account, Admin passkeys); the cluster takes it in from the user config."
            );
        }
        self.challenges.retain(|_, expires| *expires > now);
        if self.challenges.len() >= MAX_CHALLENGES {
            bail!("Too many passkey challenges are waiting; try again in a couple of minutes.");
        }
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let challenge = URL_SAFE_NO_PAD.encode(nonce);
        let expires_at = now + CHALLENGE_SECONDS;
        self.challenges.insert(challenge.clone(), expires_at);
        let allow: Vec<&str> = self
            .passkeys
            .passkeys
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        Ok(json!({
            "challenge": challenge,
            "rp_id": self.passkeys.rp_id,
            "allow": allow,
            "expires_at": expires_at,
        }))
    }

    /// An admin token and a session, for `assertion` (a WebAuthn
    /// assertion, its parts base64url: `id`, `clientDataJSON`,
    /// `authenticatorData`, `signature`) from one of the admins' passkeys
    /// on a challenge of [`Signer::challenge`]'s, which it uses up.
    pub fn sign(&mut self, assertion: &Value, now: i64) -> Result<Value> {
        let part = |name: &str| -> Result<Vec<u8>> {
            let s = assertion[name]
                .as_str()
                .ok_or_else(|| err!("the assertion has no {name}"))?;
            URL_SAFE_NO_PAD
                .decode(s.trim_end_matches('='))
                .with_ctx(|| format!("the assertion's {name} isn't base64url"))
        };
        let client_data = part("clientDataJSON")?;
        let auth_data = part("authenticatorData")?;
        let signature = part("signature")?;
        let said: Value =
            serde_json::from_slice(&client_data).ctx("the assertion's client data isn't JSON")?;
        let challenge = said["challenge"].as_str().unwrap_or_default();
        // Used up whether or not the rest checks out.
        match self.challenges.remove(challenge) {
            Some(expires) if expires > now => {}
            _ => bail!(
                "That passkey challenge isn't one this controller issued, or it ran out or was \
                 used; open the shell again."
            ),
        }
        let id = assertion["id"].as_str().unwrap_or_default();
        let passkey = self
            .passkeys
            .passkeys
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| err!("That passkey isn't one of this cluster's admins'."))?;
        if said["type"] != "webauthn.get" {
            bail!("The assertion isn't a passkey login.");
        }
        let origin = format!("https://{}", self.passkeys.rp_id);
        if said["origin"] != origin.as_str() || said["crossOrigin"] == true {
            bail!("The passkey signed for {}, not {origin}.", said["origin"]);
        }
        if auth_data.len() < 37 || auth_data[..32] != Sha256::digest(&self.passkeys.rp_id)[..] {
            bail!(
                "The passkey signed for another site than {}.",
                self.passkeys.rp_id
            );
        }
        // User present and user verified: a touch, with a PIN or a body.
        let flags = auth_data[32];
        if flags & 0x01 == 0 || flags & 0x04 == 0 {
            bail!(
                "The passkey wasn't unlocked for this: it needs a touch with its PIN or a fingerprint."
            );
        }
        let key = public_key(&passkey.public_key)?;
        let signature = Signature::from_der(&signature)
            .map_err(|_| err!("the assertion's signature isn't ES256"))?;
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        key.verify(&signed, &signature)
            .map_err(|_| err!("The passkey's signature doesn't check out."))?;

        let expires_at = now + TOKEN_SECONDS;
        let session_expires_at = now + SESSION_SECONDS;
        let session = self.sign_jwt(&json!({
            "iss": ISSUER,
            "sub": passkey.admin,
            "aud": SESSION_AUDIENCE,
            "passkey": passkey.id,
            "auth_time": now,
            "iat": now,
            "exp": session_expires_at,
        }));
        Ok(json!({
            "token": self.token(&passkey.admin, now, now, expires_at),
            "expires_at": expires_at,
            "session": session,
            "session_expires_at": session_expires_at,
            "admin": passkey.admin,
        }))
    }

    /// A fresh admin token for `session` (of [`Signer::sign`]'s), while it
    /// lasts and its passkey is still an admin's.
    pub fn refresh(&self, session: &str, now: i64) -> Result<Value> {
        let gone = || err!("The admin session ran out; open the shell again for another touch.");
        let claims = self.verify(session).ok_or_else(gone)?;
        let exp = claims["exp"].as_i64().unwrap_or(0);
        if claims["aud"] != SESSION_AUDIENCE || claims["iss"] != ISSUER || exp <= now {
            return Err(gone());
        }
        let sub = claims["sub"].as_str().unwrap_or_default();
        let still = self
            .passkeys
            .passkeys
            .iter()
            .any(|p| claims["passkey"] == p.id.as_str() && p.admin == sub);
        if !still {
            bail!("The passkey this admin session began with is no longer an admin's.");
        }
        let auth_time = claims["auth_time"].as_i64().unwrap_or(now);
        let expires_at = (now + TOKEN_SECONDS).min(exp);
        Ok(json!({
            "token": self.token(sub, auth_time, now, expires_at),
            "expires_at": expires_at,
        }))
    }
}

/// The OpenID Connect discovery document the API server reads.
pub fn discovery() -> Value {
    json!({
        "issuer": ISSUER,
        "jwks_uri": JWKS_URL,
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "nbf", "groups", "auth_time", "amr"],
    })
}

/// The signer of this controller, once the signer module has set it up.
static SIGNER: Mutex<Option<Signer>> = Mutex::new(None);

fn signer() -> std::sync::MutexGuard<'static, Option<Signer>> {
    SIGNER.lock().unwrap_or_else(|e| e.into_inner())
}

/// Sign with the key `pkcs8` for `passkeys` from now on. The challenges
/// waiting stay when the key is the same. Says whether anything changed.
pub fn install(pkcs8: &[u8], passkeys: Passkeys, proven: bool) -> Result<bool> {
    let mut next = Signer::new(pkcs8, passkeys)?;
    next.proven = proven;
    let mut current = signer();
    if let Some(old) = current.as_mut()
        && old.kid == next.kid
    {
        let changed = old.passkeys != next.passkeys || old.proven != proven;
        old.passkeys = next.passkeys;
        old.proven = proven;
        return Ok(changed);
    }
    *current = Some(next);
    Ok(true)
}

/// The JWK set, once the signer is set up.
pub fn jwks() -> Option<Value> {
    signer().as_ref().map(Signer::jwks)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Do what a `{"type": "signer"}` message from the API asks: `"do"` is
/// `challenge`, `sign` (with an `assertion`) or `refresh` (with a
/// `session`). The answer, or why not.
pub fn handle(message: &Value) -> Result<Value> {
    let mut guard = signer();
    let Some(signer) = guard.as_mut() else {
        bail!(
            "This controller's token signer isn't up yet (its uzcode daemon is too old, or the \
             controllers group has no oidc); try again in a minute."
        );
    };
    let now = now();
    match message["do"].as_str().unwrap_or_default() {
        "challenge" => signer.challenge(now),
        "sign" => {
            let signed = signer.sign(&message["assertion"], now)?;
            if !signer.proven {
                let token = signed["token"].as_str().unwrap_or_default().to_string();
                std::thread::spawn(move || prove(&token));
            }
            Ok(signed)
        }
        "refresh" => signer.refresh(message["session"].as_str().unwrap_or_default(), now),
        other => {
            bail!("This uzcode daemon's signer can't {other:?}; it is older than the console.")
        }
    }
}

/// The API server's CA on a controller, for [`prove`].
const SERVER_CA: &str = "/var/lib/rancher/k3s/server/tls/server-ca.crt";

/// See whether the API server here takes `token` as the admin it is for,
/// and once it does, mark the signer [`PROVEN_ANNOTATION`]: the API server
/// takes admin tokens from the signer only from then on.
fn prove(token: &str) {
    match whoami(token) {
        Ok(user) => {
            eprintln!("signer: the API server takes the signer's tokens (as {user})");
            let stamp = format!("{PROVEN_ANNOTATION}={}", now());
            let args = [
                "-n",
                NAMESPACE,
                "annotate",
                "secret",
                SECRET,
                &stamp,
                "--overwrite",
            ];
            if let Err(e) = crate::relay::kubectl(&args) {
                eprintln!("signer: marking the signer proven: {e}");
            }
        }
        Err(e) => eprintln!("signer: the API server didn't take the signer's token yet: {e}"),
    }
}

/// Who the API server on this controller says `token` is.
fn whoami(token: &str) -> Result<String> {
    crate::tls::install();
    let ca = std::fs::read(SERVER_CA).with_ctx(|| format!("read {SERVER_CA}"))?;
    let client = reqwest::blocking::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca).ctx("the API server's CA")?)
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .ctx("an HTTPS client")?;
    let review = json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "SelfSubjectReview",
    });
    let answer = client
        .post("https://127.0.0.1:6443/apis/authentication.k8s.io/v1/selfsubjectreviews")
        .bearer_auth(token)
        .json(&review)
        .send()
        .ctx("ask the API server")?;
    let status = answer.status();
    let body: Value = answer.json().unwrap_or_default();
    if !status.is_success() {
        bail!("{status}: {}", body["message"].as_str().unwrap_or_default());
    }
    let user = body["status"]["userInfo"]["username"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if !user.starts_with(crate::kube::OIDC_PREFIX) {
        bail!("it took the token as {user:?}");
    }
    Ok(user)
}

/// `der` as a PEM certificate.
pub fn pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A passkey, as an authenticator holds it.
    struct Authenticator {
        key: SigningKey,
        id: String,
    }

    impl Authenticator {
        fn new() -> Authenticator {
            Authenticator {
                key: SigningKey::random(&mut OsRng),
                id: URL_SAFE_NO_PAD.encode(b"credential-1"),
            }
        }

        fn passkey(&self, admin: &str) -> Passkey {
            use p256::pkcs8::EncodePublicKey;
            let spki = self.key.verifying_key().to_public_key_der().unwrap();
            Passkey {
                id: self.id.clone(),
                public_key: URL_SAFE_NO_PAD.encode(spki.as_bytes()),
                admin: admin.into(),
                name: "laptop".into(),
            }
        }

        /// An assertion on `challenge` from `origin`, for `rp_id`, with
        /// the flags `flags`.
        fn assert(&self, challenge: &str, origin: &str, rp_id: &str, flags: u8) -> Value {
            let client_data = json!({
                "type": "webauthn.get", "challenge": challenge, "origin": origin,
            })
            .to_string();
            let mut auth_data = Sha256::digest(rp_id).to_vec();
            auth_data.push(flags);
            auth_data.extend_from_slice(&0u32.to_be_bytes());
            let mut signed = auth_data.clone();
            signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
            let signature: p256::ecdsa::DerSignature = self.key.sign(&signed);
            json!({
                "id": self.id,
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                "signature": URL_SAFE_NO_PAD.encode(signature.as_bytes()),
            })
        }
    }

    fn signer(authenticator: &Authenticator) -> Signer {
        let passkeys = Passkeys {
            rp_id: "uzcode.ai".into(),
            passkeys: vec![authenticator.passkey("ada")],
        };
        passkeys.validate().unwrap();
        Signer::new(&new_key().unwrap(), passkeys).unwrap()
    }

    fn challenge_of(signer: &mut Signer, now: i64) -> String {
        let issued = signer.challenge(now).unwrap();
        assert_eq!(issued["rp_id"], "uzcode.ai");
        issued["challenge"].as_str().unwrap().to_string()
    }

    #[test]
    fn a_touch_on_its_challenge_is_a_token_for_the_admin() {
        let ada = Authenticator::new();
        let mut signer = signer(&ada);
        let now = 1_000_000;
        let challenge = challenge_of(&mut signer, now);
        let assertion = ada.assert(&challenge, "https://uzcode.ai", "uzcode.ai", 0x05);
        let signed = signer.sign(&assertion, now + 5).unwrap();
        let claims = signer.verify(signed["token"].as_str().unwrap()).unwrap();
        assert_eq!(claims["iss"], ISSUER);
        assert_eq!(claims["sub"], "ada");
        assert_eq!(claims["aud"], CLIENT_ID);
        assert_eq!(claims["exp"].as_i64().unwrap() - (now + 5), TOKEN_SECONDS);
        // Once only.
        assert!(signer.sign(&assertion, now + 6).is_err());

        // The session trades for fresh tokens, no longer than it lasts.
        let session = signed["session"].as_str().unwrap();
        let later = now + 5 + SESSION_SECONDS - 60;
        let fresh = signer.refresh(session, later).unwrap();
        let claims = signer.verify(fresh["token"].as_str().unwrap()).unwrap();
        assert_eq!(claims["exp"].as_i64().unwrap(), now + 5 + SESSION_SECONDS);
        assert_eq!(claims["auth_time"].as_i64().unwrap(), now + 5);
        assert!(signer.refresh(session, now + 5 + SESSION_SECONDS).is_err());
        // A session isn't a token, and a token isn't a session.
        assert_ne!(signer.verify(session).unwrap()["aud"], CLIENT_ID);
        assert!(
            signer
                .refresh(signed["token"].as_str().unwrap(), now + 10)
                .is_err()
        );
        // The JWKS checks the token.
        let jwk = &signer.jwks()["keys"][0];
        assert_eq!(jwk["kid"], signer.kid);
    }

    #[test]
    fn anything_but_a_fresh_verified_touch_on_uzcode_ai_is_refused() {
        let ada = Authenticator::new();
        let mut signer = signer(&ada);
        let now = 1_000_000;
        // A challenge it never issued.
        let made_up = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let assertion = ada.assert(&made_up, "https://uzcode.ai", "uzcode.ai", 0x05);
        assert!(signer.sign(&assertion, now).is_err());
        // One that ran out.
        let challenge = challenge_of(&mut signer, now);
        let assertion = ada.assert(&challenge, "https://uzcode.ai", "uzcode.ai", 0x05);
        assert!(signer.sign(&assertion, now + CHALLENGE_SECONDS).is_err());
        // Another site, or another origin.
        for (origin, rp_id) in [
            ("https://evil.example", "uzcode.ai"),
            ("https://uzcode.ai", "evil.example"),
        ] {
            let challenge = challenge_of(&mut signer, now);
            let assertion = ada.assert(&challenge, origin, rp_id, 0x05);
            assert!(signer.sign(&assertion, now).is_err(), "{origin} {rp_id}");
        }
        // Present but not verified.
        let challenge = challenge_of(&mut signer, now);
        let assertion = ada.assert(&challenge, "https://uzcode.ai", "uzcode.ai", 0x01);
        assert!(signer.sign(&assertion, now).is_err());
        // Another passkey with the same id.
        let mallory = Authenticator::new();
        let challenge = challenge_of(&mut signer, now);
        let assertion = mallory.assert(&challenge, "https://uzcode.ai", "uzcode.ai", 0x05);
        assert!(signer.sign(&assertion, now).is_err());
        // No passkeys, no challenge.
        let mut none = Signer::new(&new_key().unwrap(), Passkeys::default()).unwrap();
        assert!(none.challenge(now).is_err());
    }

    #[test]
    fn a_session_ends_with_its_passkey() {
        let ada = Authenticator::new();
        let mut signer = signer(&ada);
        let challenge = challenge_of(&mut signer, 10);
        let signed = signer
            .sign(
                &ada.assert(&challenge, "https://uzcode.ai", "uzcode.ai", 0x05),
                10,
            )
            .unwrap();
        signer.passkeys.passkeys.clear();
        assert!(
            signer
                .refresh(signed["session"].as_str().unwrap(), 20)
                .is_err()
        );
    }

    #[test]
    fn the_discovery_names_the_issuer_and_the_local_keys() {
        assert_eq!(discovery()["issuer"], ISSUER);
        assert_eq!(discovery()["jwks_uri"], JWKS_URL);
        assert!(DISCOVERY_URL.starts_with(&format!("https://127.0.0.1:{PORT}/")));
        assert!(pem(b"abc").contains("YWJj"));
    }
}
