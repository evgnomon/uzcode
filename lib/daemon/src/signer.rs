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
//! Someone's own machine (`uz kube login`, #153) gets its tokens without a
//! passkey, for two things together, so neither one alone is enough:
//!
//! 1. an access token of their login at IAM, made out to the client in
//!    [`Machines`], which the signer checks against IAM's own keys (read
//!    from IAM, never from the API that carries the token here);
//! 2. a signature by a key of that machine's, one of [`Machines`], on a
//!    challenge the signer issued (`"do": "nonce"`) and on that token
//!    ([`machine_message`]).
//!
//! The API that carries all this can't use any of it: the token goes back
//! sealed to a key the machine made for that one login ([`seal`]).
//!
//! There's no session for it: each token takes both anew (`"do": "login"`),
//! so taking either away shuts the machine out within [`TOKEN_SECONDS`].
//!
//! The key is made on a controller and kept in the kube-system Secret
//! [`SECRET`], so every controller signs with the same one. The API server
//! reads its public half from the signer on its own controller
//! ([`discovery`], [`Signer::jwks`], served on [`PORT`] of the loopback by
//! the daemon's signer module).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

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
/// The Secret in [`NAMESPACE`] with the machines `uz kube login` works on
/// ([`Machines`] as JSON under [`MACHINES_KEY`]). `uz kube login` adds a
/// machine to it, once, with an admin's access from before.
pub const MACHINES_SECRET: &str = "uzcode-admin-machines";
pub const MACHINES_KEY: &str = "machines.json";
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

/// The machines whose key, with a login at IAM, gets an admin token, as
/// `uz kube login` keeps them (`uz::kube::login` has the same shape).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machines {
    /// IAM's address, what its tokens say issued them:
    /// `https://iam.clusterlean.com`.
    pub iam: String,
    /// The client a login's token has to be made out to: `uz-kube`.
    pub client_id: String,
    #[serde(default)]
    pub machines: Vec<Machine>,
}

/// One machine of an admin's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    /// What it's called: its host name.
    pub name: String,
    /// Its public key: P-256, SubjectPublicKeyInfo DER in base64url.
    pub public_key: String,
    /// The account it logs in: IAM's id for them, a token's `sub`.
    pub admin: String,
}

impl Machines {
    pub fn validate(&self) -> Result<()> {
        let host = self.iam.strip_prefix("https://").unwrap_or_default();
        if host.is_empty() || host.contains(['/', '?', '#', '@']) {
            bail!(
                "machines: iam {:?} should be an https:// address with no path",
                self.iam
            );
        }
        if self.client_id.is_empty() {
            bail!("machines: no client_id");
        }
        for m in &self.machines {
            public_key(&m.public_key).with_ctx(|| format!("machine {:?}", m.name))?;
            if m.name.is_empty() || m.admin.is_empty() {
                bail!("machine {:?} needs a name and an admin", m.name);
            }
        }
        Ok(())
    }
}

/// What a machine's key signs to log in: the signer's challenge, the key
/// the token is to be sealed to, and the login's token, so none of them is
/// good with another. `uz::kube::login` makes the same.
pub fn machine_message(challenge: &str, seal_to: &str, access_token: &str) -> String {
    format!(
        "uzcode kube login v1\n{challenge}\n{seal_to}\n{}",
        URL_SAFE_NO_PAD.encode(Sha256::digest(access_token))
    )
}

/// The key a token is sealed with, from what the two sides of one login
/// share and their public halves. `uz::kube::login` makes the same.
fn sealing_key(shared: &[u8], machine: &[u8], signer: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"uzcode kube token v1\n");
    hash.update(shared);
    hash.update(machine);
    hash.update(signer);
    hash.finalize().into()
}

/// `token` for the holder of `to` alone (a P-256 public key, SEC1 in
/// base64url): `box` is it in ChaCha20-Poly1305, under a key made with
/// `key`, the public half of one made for this. The API carries it and
/// can't read it.
pub fn seal(to: &str, token: &str) -> Result<Value> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let machine = URL_SAFE_NO_PAD
        .decode(to)
        .ok()
        .and_then(|sec1| p256::PublicKey::from_sec1_bytes(&sec1).ok())
        .ok_or_else(|| err!("The key to seal the token to isn't P-256."))?;
    let secret = p256::ecdh::EphemeralSecret::random(&mut OsRng);
    let public = secret.public_key().to_encoded_point(false);
    let key = sealing_key(
        secret.diffie_hellman(&machine).raw_secret_bytes(),
        machine.to_encoded_point(false).as_bytes(),
        public.as_bytes(),
    );
    // The key is this one token's, so the nonce needn't differ.
    let sealed = ChaCha20Poly1305::new(&Key::from(key))
        .encrypt(&Nonce::default(), token.as_bytes())
        .map_err(|_| err!("sealing the token failed"))?;
    Ok(json!({
        "key": URL_SAFE_NO_PAD.encode(public.as_bytes()),
        "box": URL_SAFE_NO_PAD.encode(sealed),
    }))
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
    machines: Machines,
    /// Each challenge waiting, and when it runs out.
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
            machines: Machines::default(),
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

    /// An admin token for `admin`, who proved who they are with `amr` at
    /// `auth_time`, good until `exp`.
    fn token(&self, admin: &str, amr: &[&str], auth_time: i64, now: i64, exp: i64) -> String {
        self.sign_jwt(&json!({
            "iss": ISSUER,
            "sub": admin,
            "aud": CLIENT_ID,
            "groups": ["owner"],
            "amr": amr,
            "auth_time": auth_time,
            "iat": now,
            "nbf": now - 30,
            "exp": exp,
        }))
    }

    /// A new challenge, and when it runs out.
    fn issue(&mut self, now: i64) -> Result<(String, i64)> {
        self.challenges.retain(|_, expires| *expires > now);
        if self.challenges.len() >= MAX_CHALLENGES {
            bail!("Too many logins are waiting; try again in a couple of minutes.");
        }
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let challenge = URL_SAFE_NO_PAD.encode(nonce);
        let expires_at = now + CHALLENGE_SECONDS;
        self.challenges.insert(challenge.clone(), expires_at);
        Ok((challenge, expires_at))
    }

    /// A challenge for a machine's key to sign ([`machine_message`]), good
    /// for [`CHALLENGE_SECONDS`] and once.
    pub fn nonce(&mut self, now: i64) -> Result<Value> {
        if self.machines.machines.is_empty() {
            bail!(
                "This cluster knows no machine yet: `uz kube login` adds the one it runs on, \
                 once, while kubectl still gets in there some other way."
            );
        }
        let (challenge, expires_at) = self.issue(now)?;
        Ok(json!({"challenge": challenge, "expires_at": expires_at}))
    }

    /// An admin token for a login at IAM on one of the admins' machines:
    /// `access_token` checks with `iam_key` (IAM's own, for its `kid`) and
    /// is a live one made out to [`Machines::client_id`], and `signature`
    /// is the key's of the machine called `machine`, which is that same
    /// person's, on [`machine_message`]. It uses the challenge up.
    pub fn login(&mut self, ask: &Value, iam_key: &VerifyingKey, now: i64) -> Result<Value> {
        let text = |name: &str| ask[name].as_str().unwrap_or_default();
        let (challenge, access_token) = (text("challenge"), text("access_token"));
        let seal_to = text("seal_to");
        // Used up whether or not the rest checks out.
        match self.challenges.remove(challenge) {
            Some(expires) if expires > now => {}
            _ => bail!(
                "That login's challenge isn't one this controller issued, or it ran out or was \
                 used; try again."
            ),
        }
        let name = text("machine");
        let machine = self
            .machines
            .machines
            .iter()
            .find(|m| m.name == name)
            .ok_or_else(|| err!("{name:?} isn't one of this cluster's admins' machines."))?;
        let signature = URL_SAFE_NO_PAD
            .decode(text("signature"))
            .ok()
            .and_then(|s| Signature::from_slice(&s).ok())
            .ok_or_else(|| err!("The machine's signature isn't ES256."))?;
        public_key(&machine.public_key)?
            .verify(
                machine_message(challenge, seal_to, access_token).as_bytes(),
                &signature,
            )
            .map_err(|_| err!("{name}'s signature doesn't check out."))?;

        let claims = verify_with(iam_key, access_token)
            .ok_or_else(|| err!("The login's token isn't IAM's."))?;
        let says =
            |claim: &str, what: &str| claims.get(claim).and_then(Value::as_str) == Some(what);
        if !says("iss", &self.machines.iam)
            || !says("aud", &self.machines.client_id)
            || !says("token_use", "access")
        {
            bail!("The login's token isn't one IAM made for `uz kube login`.");
        }
        if claims.get("exp").and_then(Value::as_i64).unwrap_or(0) <= now {
            bail!("The login's token ran out; try again.");
        }
        if !says("sub", &machine.admin) {
            bail!("{name} is another admin's machine than the one who logged in.");
        }
        let expires_at = now + TOKEN_SECONDS;
        let amr = ["pwd", "swk"];
        Ok(json!({
            "token": self.token(&machine.admin, &amr, now, now, expires_at),
            "expires_at": expires_at,
            "admin": machine.admin,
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
        let (challenge, expires_at) = self.issue(now)?;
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
            "token": self.token(&passkey.admin, &["webauthn"], now, now, expires_at),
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
            "token": self.token(sub, &["webauthn"], auth_time, now, expires_at),
            "expires_at": expires_at,
        }))
    }
}

fn jwt_part(part: &str) -> Option<Value> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
}

/// The key a JWT says it's signed with, if it's an ES256 one.
fn kid(token: &str) -> Option<String> {
    let header = jwt_part(token.split('.').next()?)?;
    (header["alg"] == "ES256").then(|| header["kid"].as_str().unwrap_or_default().to_string())
}

/// The claims of the ES256 JWT `token` when `key` signed it. Whether they
/// hold (`exp`, `aud`, `iss`) is the caller's to check.
fn verify_with(key: &VerifyingKey, token: &str) -> Option<Map<String, Value>> {
    kid(token)?;
    let (input, signature) = token.rsplit_once('.')?;
    let (_, payload) = input.split_once('.')?;
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?).ok()?;
    key.verify(input.as_bytes(), &signature).ok()?;
    match jwt_part(payload)? {
        Value::Object(claims) => Some(claims),
        _ => None,
    }
}

/// The P-256 key a JWK holds.
fn jwk_key(jwk: &Value) -> Option<VerifyingKey> {
    if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
        return None;
    }
    let coordinate = |name: &str| -> Option<p256::FieldBytes> {
        let bytes = URL_SAFE_NO_PAD.decode(jwk[name].as_str()?).ok()?;
        (bytes.len() == 32).then(|| *p256::FieldBytes::from_slice(&bytes))
    };
    let point =
        p256::EncodedPoint::from_affine_coordinates(&coordinate("x")?, &coordinate("y")?, false);
    VerifyingKey::from_encoded_point(&point).ok()
}

/// IAM's keys, as this controller last read them.
struct IamKeys {
    iam: String,
    read: Instant,
    keys: Vec<(String, VerifyingKey)>,
}

/// How long IAM's keys are kept, and how soon a token with a key we don't
/// know may have them read again.
const IAM_KEYS_FOR: Duration = Duration::from_secs(3600);
const IAM_KEYS_AGAIN_AFTER: Duration = Duration::from_secs(30);

static IAM_KEYS: Mutex<Option<IamKeys>> = Mutex::new(None);

/// The key `access_token` says it's signed with, from the keys the IAM at
/// `iam` publishes over HTTPS.
fn iam_key(iam: &str, access_token: &str) -> Result<VerifyingKey> {
    let kid = kid(access_token).ok_or_else(|| err!("The login's token isn't IAM's."))?;
    let unknown = || err!("The login's token is signed with a key IAM doesn't publish.");
    let find =
        |keys: &[(String, VerifyingKey)]| keys.iter().find(|(k, _)| *k == kid).map(|(_, key)| *key);
    let mut kept = IAM_KEYS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(have) = kept.as_ref().filter(|k| k.iam == iam) {
        match find(&have.keys) {
            Some(key) if have.read.elapsed() < IAM_KEYS_FOR => return Ok(key),
            None if have.read.elapsed() < IAM_KEYS_AGAIN_AFTER => return Err(unknown()),
            _ => {}
        }
    }
    crate::tls::install();
    let jwks: Value = reqwest::blocking::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .ctx("an HTTPS client")?
        .get(format!("{iam}/oauth/jwks"))
        .send()
        .and_then(|answer| answer.error_for_status())
        .and_then(|answer| answer.json())
        .with_ctx(|| format!("read the keys of {iam}"))?;
    let keys: Vec<(String, VerifyingKey)> = jwks["keys"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|jwk| Some((jwk["kid"].as_str()?.to_string(), jwk_key(jwk)?)))
        .collect();
    let found = find(&keys);
    *kept = Some(IamKeys {
        iam: iam.to_string(),
        read: Instant::now(),
        keys,
    });
    found.ok_or_else(unknown)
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

/// Sign with the key `pkcs8` for `passkeys` and `machines` from now on. The
/// challenges waiting stay when the key is the same. Says whether anything
/// changed.
pub fn install(pkcs8: &[u8], passkeys: Passkeys, machines: Machines, proven: bool) -> Result<bool> {
    let mut next = Signer::new(pkcs8, passkeys)?;
    next.machines = machines;
    next.proven = proven;
    let mut current = signer();
    if let Some(old) = current.as_mut()
        && old.kid == next.kid
    {
        let changed =
            old.passkeys != next.passkeys || old.machines != next.machines || old.proven != proven;
        old.passkeys = next.passkeys;
        old.machines = next.machines;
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
/// `session`) for a passkey; `nonce` and `login` (with the `challenge`, the
/// `machine`, its `signature`, the `access_token` and the key to `seal_to`)
/// for a machine. The
/// answer, or why not. A `login` may ask IAM for its keys first, so it can
/// take seconds.
pub fn handle(message: &Value) -> Result<Value> {
    let down = || {
        err!(
            "This controller's token signer isn't up yet (its uzcode daemon is too old, or the \
             controllers group has no oidc); try again in a minute."
        )
    };
    // Read before the signer is held: IAM may be slow to answer.
    let iam_key = if message["do"] == "login" {
        let iam = signer().as_ref().ok_or_else(down)?.machines.iam.clone();
        if iam.is_empty() {
            bail!("This cluster knows no machine yet.");
        }
        let token = message["access_token"].as_str().unwrap_or_default();
        Some(iam_key(&iam, token)?)
    } else {
        None
    };
    let mut guard = signer();
    let signer = guard.as_mut().ok_or_else(down)?;
    let now = now();
    match message["do"].as_str().unwrap_or_default() {
        "challenge" => signer.challenge(now),
        "nonce" => signer.nonce(now),
        act @ ("sign" | "login") => {
            let mut signed = match (act, &iam_key) {
                ("login", Some(key)) => signer.login(message, key, now)?,
                _ => signer.sign(&message["assertion"], now)?,
            };
            let token = signed["token"].as_str().unwrap_or_default().to_string();
            if act == "login" {
                let to = message["seal_to"].as_str().unwrap_or_default();
                signed["sealed"] = seal(to, &token)?;
                signed["token"] = Value::Null;
            }
            if !signer.proven {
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

    /// IAM and one machine of ada's, as `uz kube login` has them.
    struct Laptop {
        iam: SigningKey,
        key: SigningKey,
    }

    impl Laptop {
        fn new() -> Laptop {
            Laptop {
                iam: SigningKey::random(&mut OsRng),
                key: SigningKey::random(&mut OsRng),
            }
        }

        fn signer(&self) -> Signer {
            use p256::pkcs8::EncodePublicKey;
            let spki = self.key.verifying_key().to_public_key_der().unwrap();
            let mut signer = Signer::new(&new_key().unwrap(), Passkeys::default()).unwrap();
            assert!(signer.nonce(0).is_err(), "no machine yet");
            signer.machines = Machines {
                iam: "https://iam.example".into(),
                client_id: "uz-kube".into(),
                machines: vec![Machine {
                    name: "laptop".into(),
                    public_key: URL_SAFE_NO_PAD.encode(spki.as_bytes()),
                    admin: "ada".into(),
                }],
            };
            signer.machines.validate().unwrap();
            signer
        }

        /// IAM's access token for ada, with `change` made to its claims.
        fn token(&self, change: impl Fn(&mut Value)) -> String {
            let mut claims = json!({
                "iss": "https://iam.example", "aud": "uz-kube", "sub": "ada",
                "token_use": "access", "exp": 2_000,
            });
            change(&mut claims);
            let input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(json!({"alg": "ES256", "kid": "k"}).to_string()),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            );
            let signature: Signature = self.iam.sign(input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
        }

        fn ask(&self, challenge: &str, token: &str) -> Value {
            let signature: Signature = self
                .key
                .sign(machine_message(challenge, "to", token).as_bytes());
            json!({
                "do": "login", "machine": "laptop", "challenge": challenge,
                "access_token": token, "seal_to": "to",
                "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
            })
        }
    }

    fn nonce_of(signer: &mut Signer, now: i64) -> String {
        signer.nonce(now).unwrap()["challenge"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn a_login_at_iam_on_an_admins_machine_is_a_token() {
        let laptop = Laptop::new();
        let iam = *laptop.iam.verifying_key();
        let mut signer = laptop.signer();
        let token = laptop.token(|_| {});
        let ask = laptop.ask(&nonce_of(&mut signer, 1_000), &token);
        let signed = signer.login(&ask, &iam, 1_001).unwrap();
        let claims = signer.verify(signed["token"].as_str().unwrap()).unwrap();
        assert_eq!(claims["iss"], ISSUER);
        assert_eq!(claims["sub"], "ada");
        assert_eq!(claims["aud"], CLIENT_ID);
        assert_eq!(claims["exp"], 1_001 + TOKEN_SECONDS);
        assert!(
            signed.get("session").is_none(),
            "each token takes both anew"
        );
        // Once only.
        assert!(signer.login(&ask, &iam, 1_002).is_err());
        // Nor late.
        let ask = laptop.ask(&nonce_of(&mut signer, 1_000), &token);
        assert!(signer.login(&ask, &iam, 1_000 + CHALLENGE_SECONDS).is_err());
    }

    #[test]
    fn neither_the_login_nor_the_machine_is_enough() {
        let laptop = Laptop::new();
        let iam = *laptop.iam.verifying_key();
        let mut signer = laptop.signer();
        let good = laptop.token(|_| {});

        // The mailbox: a real login, with no key or another machine's.
        let other = Laptop::new();
        let nonce = nonce_of(&mut signer, 1_000);
        assert!(
            signer
                .login(&other.ask(&nonce, &good), &iam, 1_001)
                .is_err()
        );
        let mut ask = laptop.ask(&nonce_of(&mut signer, 1_000), &good);
        ask["machine"] = json!("phone");
        assert!(signer.login(&ask, &iam, 1_001).is_err());

        // The machine: its key, with no login of IAM's, or one that isn't
        // for this, isn't live, or is someone else's.
        let bad = [
            other.token(|_| {}),
            laptop.token(|c| c["aud"] = json!("uz-work")),
            laptop.token(|c| c["iss"] = json!("https://iam.other")),
            laptop.token(|c| c["token_use"] = json!("id")),
            laptop.token(|c| c["sub"] = json!("bob")),
            laptop.token(|c| c["exp"] = json!(1_000)),
            String::new(),
        ];
        for token in bad {
            let nonce = nonce_of(&mut signer, 1_000);
            let ask = laptop.ask(&nonce, &token);
            assert!(signer.login(&ask, &iam, 1_001).is_err(), "{token}");
        }

        // A signature made for one token isn't good with another.
        let nonce = nonce_of(&mut signer, 1_000);
        let mut ask = laptop.ask(&nonce, &good);
        ask["access_token"] = json!(laptop.token(|c| c["exp"] = json!(3_000)));
        assert!(signer.login(&ask, &iam, 1_001).is_err());

        // Nor can who carries it have the token sealed to a key of theirs.
        let mut ask = laptop.ask(&nonce_of(&mut signer, 1_000), &good);
        ask["seal_to"] = json!("theirs");
        assert!(signer.login(&ask, &iam, 1_001).is_err());

        // The machine taken off the list is out.
        let ask = laptop.ask(&nonce_of(&mut signer, 1_000), &good);
        signer.machines.machines.clear();
        assert!(signer.login(&ask, &iam, 1_001).is_err());
    }

    /// `uz::kube::login` has the same test: both sides make the same.
    #[test]
    fn what_a_machine_signs() {
        assert_eq!(
            machine_message("c", "k", "t"),
            "uzcode kube login v1\nc\nk\n47mKTaMaEn1L3m5DAz9muidMqw636xxw7EFAK_YnPdg"
        );
    }

    #[test]
    fn a_token_is_sealed_to_the_machine_alone() {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let secret = p256::ecdh::EphemeralSecret::random(&mut OsRng);
        let public = secret.public_key().to_encoded_point(false);
        let sealed = seal(&URL_SAFE_NO_PAD.encode(public.as_bytes()), "T").unwrap();
        assert!(!sealed.to_string().contains("\"T\""));
        let part = |name: &str| {
            URL_SAFE_NO_PAD
                .decode(sealed[name].as_str().unwrap())
                .unwrap()
        };
        let signer = p256::PublicKey::from_sec1_bytes(&part("key")).unwrap();
        let open = |secret: &p256::ecdh::EphemeralSecret| {
            let shared = secret.diffie_hellman(&signer);
            let key = sealing_key(shared.raw_secret_bytes(), public.as_bytes(), &part("key"));
            ChaCha20Poly1305::new(&Key::from(key)).decrypt(&Nonce::default(), &*part("box"))
        };
        assert_eq!(open(&secret).unwrap(), b"T");
        assert!(open(&p256::ecdh::EphemeralSecret::random(&mut OsRng)).is_err());
        assert!(seal("AAAA", "T").is_err());
        assert_eq!(
            sealing_key(b"s", b"m", b"g"),
            <[u8; 32]>::from(Sha256::digest(b"uzcode kube token v1\nsmg"))
        );
    }

    #[test]
    fn iams_keys_are_read_as_it_publishes_them() {
        let key = SigningKey::random(&mut OsRng);
        let mut signer =
            Signer::new(key.to_pkcs8_der().unwrap().as_bytes(), Passkeys::default()).unwrap();
        let jwks = signer.jwks();
        assert_eq!(jwk_key(&jwks["keys"][0]), Some(*key.verifying_key()));
        assert_eq!(jwk_key(&json!({"kty": "RSA"})), None);
        signer.machines.iam = "http://iam.example".into();
        signer.machines.client_id = "uz-kube".into();
        assert!(signer.machines.validate().is_err(), "https only");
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
