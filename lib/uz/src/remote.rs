// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz --remote` and `uz --tui`: the coding agent as a headless service, and
//! a chat to drive it from anywhere.
//!
//! `uz --remote` (see [`server`]) is the whole agent with no terminal: it
//! listens on `0.0.0.0:4778`, or the next free port up from there, so
//! several can run on one machine (`--listen` picks one), runs each chat session as a uz of
//! its own (see `chat::headless`), and prints a pairing URL,
//!
//! ```text
//! uz://HOST:4778/?pair=TOKEN&fp=FINGERPRINT
//! ```
//!
//! `uz --tui URL` (see [`tui`]) pairs with it once: the connection is TLS 1.3
//! both ways, the remote's certificate pinned by the URL's `fp`, and the
//! TUI's own certificate learned by the remote when it shows the URL's
//! `pair` token. After that the TUI connects with no URL, and the remote
//! knows it by its certificate. The URL pairs any number of TUIs until
//! `uz --remote --new-url` makes a new one.
//!
//! Both sides keep a self-signed P-256 certificate, the remote one per port
//! in `~/.local/state/uzcode/remote/<port>` (so each remote on a machine is
//! one of its own to a TUI) and the TUI in `.../tui`; the TUI's remotes are in
//! the user config, `remotes.yaml`.
//!
//! On the wire it is one JSON object per line. The TUI sends `pair` (`token`,
//! `name`), `open` (`dir`, `tag`), `line` (`session`, `text`), `stop` and
//! `close` (`session`); the remote sends `hello` (`host` and every session
//! with its events so far), `session` (one's id, title, cwd and state),
//! `event` (`session` and what its uz said, see `chat::headless`), `gone`,
//! `paired` and `error` (`message`).

pub mod server;
pub mod tui;

use anyhow::{Context, Result, anyhow, bail};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The port `uz --remote` listens on unless `--listen` says otherwise.
pub const DEFAULT_PORT: u16 = 4778;
/// The name both sides use for TLS: the certificates are pinned, not named.
const TLS_NAME: &str = "uz-remote";
/// The longest line read before the peer is known.
const MAX_HELLO: u64 = 64 << 10;
/// The longest line read from a known peer.
const MAX_LINE: u64 = 64 << 20;

/// `~/.local/state/uzcode/<sub>`, made with only the user let in.
fn state_dir(sub: &str) -> Result<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .context("neither XDG_STATE_HOME nor HOME is set")?;
    let dir = state.join("uzcode").join(sub);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    set_mode(&dir, 0o700)?;
    Ok(dir)
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {}", path.display()))
}

/// Writes `bytes` to `path` readable by the user only.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
}

/// This machine's name, without the domain.
pub fn hostname() -> String {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let host = host.trim().split('.').next().unwrap_or_default();
    if host.is_empty() {
        "localhost".into()
    } else {
        host.into()
    }
}

/// `user@host`, how a TUI names itself to a remote.
pub fn whoami() -> String {
    let user = ["USER", "LOGNAME"]
        .into_iter()
        .find_map(|v| std::env::var(v).ok().filter(|u| !u.is_empty()))
        .unwrap_or_else(|| "?".into());
    format!("{user}@{}", hostname())
}

/// Random bytes as base64url, for tokens.
fn random_token(len: usize) -> Result<String> {
    use base64::Engine;
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("reading random bytes: {e}"))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// A certificate's SHA-256, base64url: what a URL pins and a remote knows a
/// TUI by.
pub fn fingerprint(cert: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(cert))
}

/// Compares secrets in time that doesn't depend on where they differ.
fn same_secret(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A self-signed certificate and its key.
pub struct Identity {
    pub cert: CertificateDer<'static>,
    key: Vec<u8>,
}

impl Identity {
    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()))
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.cert)
    }

    /// The one in `dir` (`identity.crt` and `identity.key`, DER), made
    /// for `name` the first time.
    fn load_or_create(dir: &Path, name: &str) -> Result<Self> {
        let (crt, key) = (dir.join("identity.crt"), dir.join("identity.key"));
        if crt.is_file() && key.is_file() {
            return Ok(Self {
                cert: CertificateDer::from(std::fs::read(&crt)?),
                key: std::fs::read(&key)?,
            });
        }
        let params = rcgen::CertificateParams::new(vec![TLS_NAME.to_string()])?;
        Self::create(dir, name, params)
    }

    /// A new one in `dir`, instead of any that's there.
    fn create(dir: &Path, name: &str, params: rcgen::CertificateParams) -> Result<Self> {
        let (crt, key) = (dir.join("identity.crt"), dir.join("identity.key"));
        let made = Self::generate(name, params)?;
        write_private(&key, &made.key)?;
        write_private(&crt, &made.cert)?;
        Ok(made)
    }

    fn generate(name: &str, mut params: rcgen::CertificateParams) -> Result<Self> {
        use p256::pkcs8::EncodePrivateKey;
        let key = P256Key::random();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let mut serial = [0u8; 16];
        getrandom::fill(&mut serial).map_err(|e| anyhow!("reading random bytes: {e}"))?;
        serial[0] &= 0x7f;
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
        let cert = params.self_signed(&key)?;
        let der = key
            .key
            .to_pkcs8_der()
            .map_err(|e| anyhow!("encoding the key: {e}"))?;
        Ok(Self {
            cert: cert.der().clone(),
            key: der.as_bytes().to_vec(),
        })
    }
}

/// A P-256 key rcgen signs certificates with, in Rust.
struct P256Key {
    key: p256::ecdsa::SigningKey,
    public: Vec<u8>,
}

impl P256Key {
    fn random() -> Self {
        let key = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let public = key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        Self { key, public }
    }
}

impl rcgen::PublicKeyData for P256Key {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for P256Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        use p256::ecdsa::signature::Signer;
        let sig: p256::ecdsa::DerSignature = self.key.sign(msg);
        Ok(sig.as_bytes().to_vec())
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls_graviola::default_provider())
}

/// Takes any client certificate that proves its key: who it is, a known
/// TUI or one pairing, is the remote's to say after the handshake.
#[derive(Debug)]
struct AnyClient(Arc<CryptoProvider>);

impl ClientCertVerifier for AnyClient {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Takes only the server certificate with the pinned fingerprint.
#[derive(Debug)]
struct Pinned(String, Arc<CryptoProvider>);

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if same_secret(&fingerprint(end_entity), &self.0) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "the remote's certificate is not the one paired with".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.1.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.1.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.1.signature_verification_algorithms.supported_schemes()
    }
}

/// How long [`localhost_tls`]'s certificate is good for, and used.
const LOCALHOST_DAYS: i64 = 365;
const LOCALHOST_USED_DAYS: u64 = 300;

/// TLS for a server on this machine's loopback (`uz forward`), and the
/// certificate as a PEM file, for a client that takes one to trust. It's
/// self-signed, for `localhost` and the loopback addresses only, and can't
/// sign another. It's kept in `dir`, so a browser told to trust it
/// remembers, and made again before its year is over.
fn localhost_tls_in(dir: &Path) -> Result<(rustls::ServerConfig, PathBuf)> {
    let old = std::fs::metadata(dir.join("identity.crt"))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_none_or(|age| age.as_secs() > LOCALHOST_USED_DAYS * 86_400);
    let name = "uz forward on localhost";
    let identity = if old {
        let names = ["localhost", "127.0.0.1", "::1"].map(String::from);
        let mut params = rcgen::CertificateParams::new(names)?;
        let day = |days: i64| {
            use chrono::Datelike;
            let d = chrono::Utc::now() + chrono::Duration::days(days);
            rcgen::date_time_ymd(d.year(), d.month() as u8, d.day() as u8)
        };
        params.not_before = day(-1);
        params.not_after = day(LOCALHOST_DAYS);
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        Identity::create(dir, name, params)?
    } else {
        Identity::load_or_create(dir, name)?
    };
    use base64::Engine;
    let text = base64::engine::general_purpose::STANDARD.encode(&identity.cert);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .filter_map(|l| std::str::from_utf8(l).ok())
        .collect();
    let pem = dir.join("localhost.pem");
    write_private(
        &pem,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
        .as_bytes(),
    )?;
    let config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.clone()], identity.key())?;
    Ok((config, pem))
}

/// [`localhost_tls_in`] the user's own directory for it.
pub fn localhost_tls() -> Result<(rustls::ServerConfig, PathBuf)> {
    localhost_tls_in(&state_dir("forward")?)
}

/// The remote's TLS: its identity, and every client asked for a certificate.
fn server_tls(identity: &Identity) -> Result<rustls::ServerConfig> {
    let provider = provider();
    Ok(
        rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(Arc::new(AnyClient(provider)))
            .with_single_cert(vec![identity.cert.clone()], identity.key())?,
    )
}

/// The TUI's TLS to a remote pinned at `fp`, showing its own identity.
fn client_tls(identity: &Identity, fp: &str) -> Result<rustls::ClientConfig> {
    let provider = provider();
    Ok(
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned(fp.to_string(), provider)))
            .with_client_auth_cert(vec![identity.cert.clone()], identity.key())?,
    )
}

/// What a pairing URL says.
#[derive(Debug, Clone, PartialEq)]
pub struct PairUrl {
    /// `host:port`.
    pub address: String,
    pub token: String,
    pub fp: String,
}

impl PairUrl {
    pub fn parse(url: &str) -> Result<Self> {
        let rest = url
            .trim()
            .strip_prefix("uz://")
            .with_context(|| format!("{url}: not a uz:// URL"))?;
        let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
        let address = address.trim_end_matches('/');
        if address.is_empty() {
            bail!("{url}: no host");
        }
        let address = if address
            .rsplit_once(':')
            .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        {
            address.to_string()
        } else {
            format!("{address}:{DEFAULT_PORT}")
        };
        let mut token = None;
        let mut fp = None;
        for pair in query.split('&') {
            match pair.split_once('=') {
                Some(("pair", v)) => token = Some(v.to_string()),
                Some(("fp", v)) => fp = Some(v.to_string()),
                _ => {}
            }
        }
        Ok(Self {
            address,
            token: token.with_context(|| format!("{url}: no pair= token"))?,
            fp: fp.with_context(|| format!("{url}: no fp= fingerprint"))?,
        })
    }

    pub fn to_url(&self) -> String {
        format!("uz://{}/?pair={}&fp={}", self.address, self.token, self.fp)
    }

    /// The host part of the address, a name for the remote.
    pub fn host(&self) -> &str {
        let host = self
            .address
            .rsplit_once(':')
            .map_or(self.address.as_str(), |(h, _)| h);
        host.trim_start_matches('[').trim_end_matches(']')
    }
}

/// Writes one message.
async fn send<W: AsyncWrite + Unpin>(writer: &mut W, msg: &Value) -> Result<()> {
    let mut line = msg.to_string();
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one message, of at most `max` bytes; None at the end.
async fn recv<R: AsyncBufRead + Unpin>(reader: &mut R, max: u64) -> Result<Option<Value>> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = match (&mut *reader).take(max).read_line(&mut line).await {
            Ok(n) => n,
            // Gone without a TLS goodbye: gone all the same.
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(err) => return Err(err.into()),
        };
        if n == 0 {
            return Ok(None);
        }
        if !line.ends_with('\n') && n as u64 >= max {
            bail!("a message longer than {max} bytes");
        }
        if line.trim().is_empty() {
            continue;
        }
        return serde_json::from_str(&line)
            .map(Some)
            .context("a message that is not JSON");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> rcgen::CertificateParams {
        rcgen::CertificateParams::new(vec![TLS_NAME.to_string()]).unwrap()
    }

    #[test]
    fn urls_round_trip() {
        let url = PairUrl {
            address: "box:4778".into(),
            token: "t0k".into(),
            fp: "f1ng".into(),
        };
        assert_eq!(PairUrl::parse(&url.to_url()).unwrap(), url);
        assert_eq!(url.host(), "box");
        let short = PairUrl::parse("uz://box?pair=a&fp=b").unwrap();
        assert_eq!(short.address, "box:4778");
        assert!(PairUrl::parse("https://box/?pair=a&fp=b").is_err());
        assert!(PairUrl::parse("uz://box/?fp=b").is_err());
    }

    #[test]
    fn secrets_compare() {
        assert!(same_secret("abc", "abc"));
        assert!(!same_secret("abc", "abd"));
        assert!(!same_secret("abc", "ab"));
    }

    /// A TUI pairs with a remote and they talk over mutual TLS; a remote
    /// with another certificate is turned away.
    #[tokio::test]
    async fn mutual_tls_with_pinning() {
        let server = Identity::generate("server", params()).unwrap();
        let client = Identity::generate("client", params()).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls(&server).unwrap()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let want = client.fingerprint();
        let accept = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let peer = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
            assert_eq!(fingerprint(&peer), want);
            let mut tls = tokio::io::BufReader::new(tls);
            let got = recv(&mut tls, MAX_HELLO).await.unwrap().unwrap();
            send(tls.get_mut(), &got).await.unwrap();
        });
        let config = client_tls(&client, &server.fingerprint()).unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from(TLS_NAME).unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name.clone(), tcp)
            .await
            .unwrap();
        let mut tls = tokio::io::BufReader::new(tls);
        send(tls.get_mut(), &serde_json::json!({"op": "hi"}))
            .await
            .unwrap();
        let back = recv(&mut tls, MAX_HELLO).await.unwrap().unwrap();
        assert_eq!(back["op"], "hi");
        accept.await.unwrap();

        // Pinned to someone else: the handshake fails on the TUI's side.
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls(&server).unwrap()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(tcp).await;
        });
        let config = client_tls(&client, &client.fingerprint()).unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let wrong = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await;
        assert!(wrong.is_err());
    }

    #[test]
    fn the_certificate_for_localhost_is_kept_and_signs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (_, pem) = localhost_tls_in(dir.path()).unwrap();
        let first = std::fs::read(&pem).unwrap();
        assert!(first.starts_with(b"-----BEGIN CERTIFICATE-----\n"));
        // Kept from one run to the next: a browser's yes stays good.
        localhost_tls_in(dir.path()).unwrap();
        assert_eq!(std::fs::read(&pem).unwrap(), first);
        // An old one is made again.
        let aged = std::time::SystemTime::now()
            - std::time::Duration::from_secs((LOCALHOST_USED_DAYS + 1) * 86_400);
        std::fs::File::open(dir.path().join("identity.crt"))
            .unwrap()
            .set_modified(aged)
            .unwrap();
        localhost_tls_in(dir.path()).unwrap();
        assert_ne!(std::fs::read(&pem).unwrap(), first);
    }
}
