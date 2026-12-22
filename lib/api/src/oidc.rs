// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! OpenID Connect's tokens, as the API makes and checks them: the key it
//! signs the admin shells' ID tokens for the clusters with
//! ([`KubeTokens`], #140), and checking a token against a key of IAM's
//! (`identity`).
//!
//! - Tokens are ES256 JWTs. The key is made from the API's secret key, so
//!   every instance signs with the same one and nothing new is kept.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The key tokens are signed with.
pub struct Keys {
    signing: SigningKey,
    verifying: VerifyingKey,
    kid: String,
}

impl Keys {
    /// The key made from the API's secret key: the same on every instance.
    pub fn new(secret_key: &str) -> Keys {
        for counter in 0u32.. {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret_key.as_bytes())
                .expect("HMAC takes a key of any length");
            mac.update(b"uzcode.ai OpenID Connect signing key");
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
    #[cfg(test)]
    pub fn verify(&self, token: &str) -> Option<Map<String, Value>> {
        verify_with(&self.verifying, token)
    }
}

fn decode_part(part: &str) -> Option<Value> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
}

/// The `kid` a JWT's header names, if it's an ES256 one.
pub fn kid(token: &str) -> Option<String> {
    let header = decode_part(token.split('.').next()?)?;
    if header["alg"] != "ES256" {
        return None;
    }
    Some(header["kid"].as_str().unwrap_or_default().to_string())
}

/// The claims of an ES256 JWT `key` signed, or `None`. Whether they still
/// hold (`exp`, `aud`, `iss`) is the caller's to check.
pub fn verify_with(key: &VerifyingKey, token: &str) -> Option<Map<String, Value>> {
    let (input, signature) = token.rsplit_once('.')?;
    let (header, payload) = input.split_once('.')?;
    if decode_part(header)?["alg"] != "ES256" {
        return None;
    }
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?).ok()?;
    key.verify(input.as_bytes(), &signature).ok()?;
    match decode_part(payload)? {
        Value::Object(claims) => Some(claims),
        _ => None,
    }
}

/// The P-256 public key a JWK (as [`Keys::jwk`] makes one) holds.
pub fn jwk_key(jwk: &Value) -> Option<VerifyingKey> {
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

/// What an admin shell's ID tokens need besides owning the host (#167).
pub const KUBE_PERMISSION: &str = "shell.admin";

/// What the ID tokens an admin shell carries are made out to (#140): a
/// cluster's API server takes them for its admins when its controllers'
/// `oidc` names this issuer, this client id and the account.
pub const KUBE_CLIENT_ID: &str = "kubernetes";
/// How long one works. The shell gets a fresh one every
/// [`KUBE_TOKEN_REFRESH_SECONDS`], so it never runs out while the shell is
/// open, and it is worth little once the shell is closed.
pub const KUBE_TOKEN_SECONDS: i64 = 900;
pub const KUBE_TOKEN_REFRESH_SECONDS: u64 = 300;

/// What mints an admin shell's ID tokens for the cluster: the issuer's
/// key and the account the shell is for.
pub struct KubeTokens {
    keys: Keys,
    issuer: String,
    user_id: Uuid,
}

impl KubeTokens {
    pub fn new(secret_key: &str, issuer: &str, user_id: Uuid) -> KubeTokens {
        KubeTokens {
            keys: Keys::new(secret_key),
            issuer: issuer.to_string(),
            user_id,
        }
    }

    /// A token good for [`KUBE_TOKEN_SECONDS`] from now: who (`sub`, the
    /// account's id) for kubectl, nothing more. `groups` says it comes
    /// from the host's owner: only they open an admin shell. `None` unless
    /// the account holds [`KUBE_PERMISSION`] now (`held`, its permissions
    /// as lib/iam reads them).
    pub fn mint(&self, held: &iam::Permissions) -> Option<String> {
        if !held.contains(KUBE_PERMISSION) {
            return None;
        }
        let now = Utc::now().timestamp();
        Some(self.keys.sign(&json!({
            "iss": self.issuer,
            "sub": self.user_id.to_string(),
            "aud": KUBE_CLIENT_ID,
            "groups": ["owner"],
            "iat": now,
            "nbf": now - 30,
            "exp": now + KUBE_TOKEN_SECONDS,
        })))
    }
}

/// What PKCE's S256 makes of a verifier.
pub fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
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
        // The same secret makes the same key, on every instance.
        assert!(Keys::new("a secret").verify(&token).is_some());
        assert_eq!(Keys::new("a secret").jwk(), keys.jwk());
        assert!(Keys::new("another secret").verify(&token).is_none());
        // Changed claims don't check.
        let (header, rest) = token.split_once('.').unwrap();
        let (_, signature) = rest.split_once('.').unwrap();
        let forged = URL_SAFE_NO_PAD.encode(json!({"sub": "bob", "n": 1}).to_string());
        assert!(
            keys.verify(&format!("{header}.{forged}.{signature}"))
                .is_none()
        );
        assert!(keys.verify("not.a.token").is_none());
        let jwk = keys.jwk();
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(jwk["x"].as_str().unwrap())
                .unwrap()
                .len(),
            32
        );
    }

    #[test]
    fn an_admin_shells_token_is_for_the_cluster_and_short_lived() {
        let ada = Uuid::new_v4();
        let tokens = KubeTokens::new("a secret", "https://api.uzcode.ai", ada);
        assert!(tokens.mint(&iam::Permissions::new()).is_none());
        let held = iam::Permissions::from([KUBE_PERMISSION.to_string()]);
        let claims = Keys::new("a secret")
            .verify(&tokens.mint(&held).unwrap())
            .unwrap();
        assert_eq!(claims["iss"], "https://api.uzcode.ai");
        assert_eq!(claims["sub"], ada.to_string());
        assert_eq!(claims["aud"], KUBE_CLIENT_ID);
        let (iat, exp) = (
            claims["iat"].as_i64().unwrap(),
            claims["exp"].as_i64().unwrap(),
        );
        assert_eq!(exp - iat, KUBE_TOKEN_SECONDS);
        assert!(KUBE_TOKEN_REFRESH_SECONDS as i64 * 2 < KUBE_TOKEN_SECONDS);
    }

    #[test]
    fn pkce_s256() {
        // RFC 7636, appendix B.
        assert_eq!(
            s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
