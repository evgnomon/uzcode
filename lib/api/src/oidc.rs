// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! OpenID Connect's tokens, as the API checks them: against a key of
//! IAM's (`identity`), and the API's own issuer key, which it publishes
//! (`/oauth/jwks`) for other clients.
//!
//! - Tokens are ES256 JWTs. The key is made from the API's secret key, so
//!   every instance has the same one and nothing new is kept.
//! - The API signs no admin tokens for the clusters: their controllers do,
//!   after a passkey touch (`crate::signer`, #152), so the API's secret
//!   makes nobody a cluster-admin.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// The API's issuer key.
pub struct Keys {
    #[cfg_attr(not(test), allow(dead_code))]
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
    #[cfg(test)]
    pub fn sign(&self, claims: &Value) -> String {
        let header = json!({"alg": "ES256", "typ": "JWT", "kid": self.kid});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        use p256::ecdsa::signature::Signer;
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

/// What an admin shell needs besides owning the host (#167): its
/// kubectl is a cluster-admin.
pub const KUBE_PERMISSION: &str = "shell.admin";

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
    fn pkce_s256() {
        // RFC 7636, appendix B.
        assert_eq!(
            s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
