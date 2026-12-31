// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The admins' token signer on a controller, as a daemon module (see
//! [`crate::signer`], #152).
//!
//! On a controller of a cluster whose controllers group has `oidc`, it
//!
//! - takes the signing key from the kube-system Secret
//!   [`signer::SECRET`], or makes it there when no controller did yet, so
//!   the key is made on the controllers and never leaves them;
//! - takes the admins' passkeys from [`signer::PASSKEYS_SECRET`], which
//!   `uz kube passkeys apply` writes from the user config;
//! - takes the admins' machines from [`signer::MACHINES_SECRET`], which
//!   `uz kube login` adds the one it runs on to (#153);
//! - serves the signer's keys to the API server on this host, on the
//!   loopback's [`signer::PORT`] over TLS, with a certificate made here;
//! - writes [`signer::LOCAL_PATH`], which has the kube module point the
//!   API server's authentication config at it.
//!
//! The relay socket hands the API's `signer` messages to it
//! ([`signer::handle`]).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use crate::daemon::{Module, host};
use crate::error::{Context, Result};
use crate::kube::{self, Settings};
use crate::signer::{self, Local, Machines, Passkeys};

#[derive(Default)]
pub struct Signer {
    on: bool,
    /// Serving the keys on the loopback.
    serving: bool,
    /// What it last said it waits for, to say it once.
    waiting: Option<String>,
}

impl Module for Signer {
    fn name(&self) -> &'static str {
        "signer"
    }

    fn on(&self) -> bool {
        self.on
    }

    fn reconcile(&mut self, _force: bool) -> Result<()> {
        let settings = Settings::load(kube::SETTINGS_PATH)?;
        self.on = settings.enabled && !settings.agent && settings.oidc.is_some();
        if !self.on {
            return Ok(());
        }
        if !crate::relay::controller() {
            self.wait("k3s and its admin kubeconfig");
            return Ok(());
        }
        let (key, proven) = match signing_key() {
            Ok(found) => found,
            Err(e) => {
                self.wait(&format!("the signing key in kube-system ({e})"));
                return Ok(());
            }
        };
        let passkeys = passkeys()?;
        let machines = machines()?;
        let (count, on) = (passkeys.passkeys.len(), machines.machines.len());
        if signer::install(&key, passkeys, machines, proven)? {
            eprintln!(
                "signer: signing admin tokens for {count} passkey(s) and {on} machine(s){}",
                if proven {
                    ""
                } else {
                    "; not proven against the API server yet"
                }
            );
        }
        let (cert, tls_key) = certificate()?;
        if !self.serving {
            serve(cert.clone(), tls_key)?;
            self.serving = true;
            eprintln!("signer: serving its keys on {}", signer::DISCOVERY_URL);
        }
        let local = Local {
            ca: signer::pem(&cert),
            proven,
        };
        let body = serde_json::to_vec_pretty(&local).ctx("encode the signer's issuer")?;
        host::put(signer::LOCAL_PATH, &body, 0o600)?;
        self.waiting = None;
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        Ok(())
    }
}

impl Signer {
    fn wait(&mut self, what: &str) {
        if self.waiting.as_deref() != Some(what) {
            eprintln!("signer: waiting for {what}");
            self.waiting = Some(what.to_string());
        }
    }
}

/// The Secret `name` in kube-system, `None` when there's none.
fn secret(name: &str) -> Result<Option<Value>> {
    let out = crate::relay::kubectl(&[
        "-n",
        signer::NAMESPACE,
        "get",
        "secret",
        name,
        "-o",
        "json",
        "--ignore-not-found",
    ])?;
    if out.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&out).ctx("read a Secret")?))
}

fn data(secret: &Value, key: &str) -> Option<Vec<u8>> {
    STANDARD.decode(secret["data"][key].as_str()?).ok()
}

/// The signing key, PKCS#8 DER, and whether it is proven; made and kept
/// in kube-system when no controller made it yet.
fn signing_key() -> Result<(Vec<u8>, bool)> {
    for _ in 0..2 {
        if let Some(found) = secret(signer::SECRET)? {
            let key = data(&found, "key").ok_or_else(|| err!("{} has no key", signer::SECRET))?;
            let proven = found["metadata"]["annotations"][signer::PROVEN_ANNOTATION].is_string();
            return Ok((key, proven));
        }
        let key = signer::new_key()?;
        let made = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "Opaque",
            "metadata": {
                "name": signer::SECRET,
                "namespace": signer::NAMESPACE,
                "labels": {"app.kubernetes.io/managed-by": "uzcoded"},
            },
            "data": {"key": STANDARD.encode(&key)},
        });
        match crate::relay::kubectl_stdin(&["create", "-f", "-"], &made.to_string()) {
            Ok(_) => {
                eprintln!(
                    "signer: made the signing key, in kube-system/{}",
                    signer::SECRET
                );
                return Ok((key, false));
            }
            // Another controller made it meanwhile: take that one.
            Err(e) if e.to_string().contains("AlreadyExists") => continue,
            Err(e) => return Err(e),
        }
    }
    bail!("{} is there and gone again", signer::SECRET)
}

/// The admins' passkeys, none until `uz kube passkeys apply` gave some.
fn passkeys() -> Result<Passkeys> {
    let Some(found) = secret(signer::PASSKEYS_SECRET)? else {
        return Ok(Passkeys::default());
    };
    let Some(json) = data(&found, signer::PASSKEYS_KEY) else {
        return Ok(Passkeys::default());
    };
    let passkeys: Passkeys = serde_json::from_slice(&json)
        .with_ctx(|| format!("read {}/{}", signer::PASSKEYS_SECRET, signer::PASSKEYS_KEY))?;
    passkeys.validate()?;
    Ok(passkeys)
}

/// The admins' machines, none until `uz kube login` added one.
fn machines() -> Result<Machines> {
    let Some(found) = secret(signer::MACHINES_SECRET)? else {
        return Ok(Machines::default());
    };
    let Some(json) = data(&found, signer::MACHINES_KEY) else {
        return Ok(Machines::default());
    };
    let machines: Machines = serde_json::from_slice(&json)
        .with_ctx(|| format!("read {}/{}", signer::MACHINES_SECRET, signer::MACHINES_KEY))?;
    machines.validate()?;
    Ok(machines)
}

/// The certificate (DER) the keys are served with, and its key (PKCS#8
/// DER): made here once, for 127.0.0.1.
fn certificate() -> Result<(Vec<u8>, Vec<u8>)> {
    if let (Ok(cert), Ok(key)) = (
        std::fs::read(signer::TLS_CERT_PATH),
        std::fs::read(signer::TLS_KEY_PATH),
    ) {
        return Ok((cert, key));
    }
    let pkcs8 = signer::new_key()?;
    let cert = make_certificate(&pkcs8)?;
    host::ensure_dir(signer::DIR, 0o700)?;
    host::put(signer::TLS_KEY_PATH, &pkcs8, 0o600)?;
    host::put(signer::TLS_CERT_PATH, &cert, 0o644)?;
    Ok((cert, pkcs8))
}

/// A self-signed certificate for 127.0.0.1 with the key `pkcs8`, DER.
fn make_certificate(pkcs8: &[u8]) -> Result<Vec<u8>> {
    use p256::elliptic_curve::rand_core::{OsRng, RngCore};
    let key = CertKey::new(pkcs8)?;
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = vec![rcgen::SanType::IpAddress(std::net::IpAddr::V4(
        std::net::Ipv4Addr::LOCALHOST,
    ))];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "uzcode signer");
    let mut serial = [0u8; 16];
    OsRng.fill_bytes(&mut serial);
    serial[0] &= 0x7f;
    params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    let cert = params
        .self_signed(&key)
        .map_err(|e| err!("make the signer's certificate: {e}"))?;
    Ok(cert.der().to_vec())
}

/// A P-256 key rcgen signs the certificate with, in Rust.
struct CertKey {
    key: p256::ecdsa::SigningKey,
    public: Vec<u8>,
}

impl CertKey {
    fn new(pkcs8: &[u8]) -> Result<CertKey> {
        use p256::pkcs8::DecodePrivateKey;
        let key = p256::ecdsa::SigningKey::from_pkcs8_der(pkcs8)
            .map_err(|e| err!("read the certificate's key: {e}"))?;
        let public = key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        Ok(CertKey { key, public })
    }
}

impl rcgen::PublicKeyData for CertKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for CertKey {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        use p256::ecdsa::signature::Signer;
        let sig: p256::ecdsa::DerSignature = self.key.sign(msg);
        Ok(sig.as_bytes().to_vec())
    }
}

/// Serve the discovery document and the keys on the loopback, on a
/// thread of their own.
fn serve(cert: Vec<u8>, key: Vec<u8>) -> Result<()> {
    crate::tls::install();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(cert)],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.into()),
        )
        .map_err(|e| err!("the signer's TLS: {e}"))?;
    let config = Arc::new(config);
    let listener = TcpListener::bind(("127.0.0.1", signer::PORT))
        .with_ctx(|| format!("listen on 127.0.0.1:{}", signer::PORT))?;
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let config = config.clone();
            std::thread::spawn(move || {
                if let Err(e) = answer(stream, config) {
                    eprintln!("signer: {e}");
                }
            });
        }
    });
    Ok(())
}

/// One request for the keys.
fn answer(stream: TcpStream, config: Arc<rustls::ServerConfig>) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let conn = rustls::ServerConnection::new(config).map_err(|e| err!("TLS: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, stream);
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = match tls.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            // A client that only looked (a TLS probe) or went away.
            Err(_) => return Ok(()),
        };
        head.extend_from_slice(&buf[..n]);
        if head.len() > 8192 {
            bail!("a request too big for the keys");
        }
    }
    let line = String::from_utf8_lossy(&head);
    let path = line.split_whitespace().nth(1).unwrap_or_default();
    let (status, body) = match (path, signer::jwks()) {
        ("/.well-known/openid-configuration", _) => ("200 OK", signer::discovery()),
        ("/keys", Some(jwks)) => ("200 OK", jwks),
        ("/keys", None) => ("503 Service Unavailable", json!({"error": "not up yet"})),
        _ => ("404 Not Found", json!({"error": "not here"})),
    };
    let body = body.to_string();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Cache-Control: max-age=60\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(response.as_bytes())?;
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_module_is_called_signer() {
        assert_eq!(Signer::default().name(), "signer");
    }

    /// The certificate is for 127.0.0.1 and checks with its own key.
    #[test]
    fn the_certificate_is_made_in_rust() {
        let pkcs8 = signer::new_key().unwrap();
        let cert = make_certificate(&pkcs8).unwrap();
        assert!(signer::pem(&cert).starts_with("-----BEGIN CERTIFICATE-----\n"));
        crate::tls::install();
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert)],
                rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8.into()),
            )
            .unwrap();
    }
}
