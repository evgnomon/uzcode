// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz kube login` and `uz kube context`: kubectl with no credential on
//! disk (#153).
//!
//! kubectl runs `uz kube login` as its exec credential plugin and gets a
//! token good for 15 minutes. The controllers' signer (lib/daemon's
//! `signer`) makes it, for two things together:
//!
//! 1. a login at IAM in the browser, as the public client [`CLIENT_ID`].
//!    It's refreshed for as long as the machine is used at least once in 30
//!    days, so the browser rarely opens;
//! 2. a signature by this machine's own key on a challenge of the signer's
//!    and on that login's token ([`machine_message`]). The key was made
//!    here, and the cluster knows its public half ([`Machines`]), added
//!    once with the access there was before. `uz kube connect` adds it itself,
//!    as root on a controller (lib/daemon's `kube_login`).
//!
//! So the mailbox behind the IAM login, IAM itself, or this machine's disk
//! isn't enough alone. The API carries the messages (`POST /kube/login`); it
//! can make no token itself, nor read the one it carries, which is sealed to
//! a key made for that one login ([`Opener`]).
//!
//! The machine's key, the login and the last token are in the desktop's
//! keyring, nowhere else. When that is locked, or the login ran out and
//! nobody is at a terminal, it fails at once and says so, rather than wait.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use p256::ecdh::EphemeralSecret;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::rand_core::OsRng;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::kube::remote::{kubectl, kubectl_json, put_secret};
use crate::login::{Login, keep_name};
use crate::secret::PasswordStore;
use crate::secret::password_store::may_prompt;

/// IAM's client for `uz kube login`: public, back to the loopback address,
/// for whoever holds `shell.admin`.
pub const CLIENT_ID: &str = "uz-kube";

/// Where the cluster keeps the machines, as lib/daemon's `signer` reads it.
const NAMESPACE: &str = "kube-system";
const MACHINES_SECRET: &str = "uzcode-admin-machines";
const MACHINES_KEY: &str = "machines.json";
/// The binding that makes the owner's accounts admins, and what their names
/// start with there (lib/daemon's `kube`).
const ADMINS_BINDING: &str = "uzcode-admins";
const ADMIN_PREFIX: &str = "uzcode:";

/// What the keyring has things under, with `.<API's host>` after it.
const KEY_ITEM: &str = "kube-machine";
const LOGIN_ITEM: &str = "kube-login";
const TOKEN_ITEM: &str = "kube-token";

/// How long before a token runs out a new one is made.
const EARLY: i64 = 60;
/// How long the controllers have to take in a machine just added: they look
/// once a minute.
const TAKEN_IN: Duration = Duration::from_secs(100);
/// How long a controller just set up has to take the signer's tokens.
const LET_IN: Duration = Duration::from_secs(180);

/// The machines whose key, with a login at IAM, gets an admin token. The
/// same shape as lib/daemon's `signer::Machines`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machines {
    pub iam: String,
    pub client_id: String,
    #[serde(default)]
    pub machines: Vec<Machine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    pub name: String,
    /// P-256, SubjectPublicKeyInfo DER in base64url.
    pub public_key: String,
    /// IAM's id of whom it logs in.
    pub admin: String,
}

impl Machines {
    /// Puts `machine` in, in the place of one of the same name; whether
    /// that changed anything.
    fn put(&mut self, machine: Machine) -> bool {
        if self.machines.contains(&machine) {
            return false;
        }
        self.machines.retain(|m| m.name != machine.name);
        self.machines.push(machine);
        true
    }
}

/// What this machine's key signs to log in, as lib/daemon's
/// `signer::machine_message` has it.
fn machine_message(challenge: &str, seal_to: &str, access_token: &str) -> String {
    format!(
        "uzcode kube login v1\n{challenge}\n{seal_to}\n{}",
        URL_SAFE_NO_PAD.encode(Sha256::digest(access_token))
    )
}

/// Opens the token sealed for one login, as lib/daemon's `signer::seal`
/// does it.
struct Opener(EphemeralSecret);

impl Opener {
    fn new() -> Opener {
        Opener(EphemeralSecret::random(&mut OsRng))
    }

    /// Its public half, SEC1 in base64url: what the signer seals to.
    fn public(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0.public_key().to_encoded_point(false).as_bytes())
    }

    fn open(&self, sealed: &Value) -> Result<String> {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
        let part = |name: &str| -> Result<Vec<u8>> {
            let text = sealed[name]
                .as_str()
                .with_context(|| format!("the sealed token has no {name}"))?;
            URL_SAFE_NO_PAD
                .decode(text)
                .with_context(|| format!("the sealed token's {name}"))
        };
        let theirs = part("key")?;
        let signer = p256::PublicKey::from_sec1_bytes(&theirs)
            .map_err(|_| anyhow::anyhow!("the sealed token's key isn't P-256"))?;
        let shared = self.0.diffie_hellman(&signer);
        let ours = self.0.public_key().to_encoded_point(false);
        let key = sealing_key(shared.raw_secret_bytes(), ours.as_bytes(), &theirs);
        let token = ChaCha20Poly1305::new(&Key::from(key))
            .decrypt(&Nonce::default(), &*part("box")?)
            .map_err(|_| anyhow::anyhow!("the token isn't sealed to this login"))?;
        String::from_utf8(token).context("the token isn't text")
    }
}

/// As lib/daemon's `signer::sealing_key`.
fn sealing_key(shared: &[u8], machine: &[u8], signer: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"uzcode kube token v1\n");
    hash.update(shared);
    hash.update(machine);
    hash.update(signer);
    hash.finalize().into()
}

/// This machine's key.
struct MachineKey(SigningKey);

impl MachineKey {
    fn load(item: &str) -> Result<Option<MachineKey>> {
        let Some(der) = PasswordStore::Keyring.get(item)? else {
            return Ok(None);
        };
        let der = Zeroizing::new(
            STANDARD
                .decode(&*der)
                .context("this machine's key in the keyring isn't base64")?,
        );
        let key = SigningKey::from_pkcs8_der(&der)
            .map_err(|e| anyhow::anyhow!("this machine's key in the keyring: {e}"))?;
        Ok(Some(MachineKey(key)))
    }

    /// The key kept as `item`, made there when there's none.
    fn load_or_make(item: &str) -> Result<MachineKey> {
        if let Some(key) = MachineKey::load(item)? {
            return Ok(key);
        }
        let key = SigningKey::random(&mut OsRng);
        let der = key
            .to_pkcs8_der()
            .map_err(|e| anyhow::anyhow!("encoding this machine's key: {e}"))?;
        let text = Zeroizing::new(STANDARD.encode(der.as_bytes()));
        PasswordStore::Keyring.put(item, text.as_bytes())?;
        Ok(MachineKey(key))
    }

    fn public(&self) -> Result<String> {
        let spki = self
            .0
            .verifying_key()
            .to_public_key_der()
            .map_err(|e| anyhow::anyhow!("encoding this machine's public key: {e}"))?;
        Ok(URL_SAFE_NO_PAD.encode(spki.as_bytes()))
    }

    fn sign(&self, message: &str) -> String {
        let signature: Signature = self.0.sign(message.as_bytes());
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    }
}

/// This machine's name: what the kernel calls it.
pub fn machine_name() -> Result<String> {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .context("reading this machine's name")?;
    let name = name.trim().to_lowercase();
    if name.is_empty() {
        bail!("this machine has no name");
    }
    Ok(name)
}

/// A kubectl token.
#[derive(Clone, Serialize, Deserialize)]
pub struct Token {
    pub token: String,
    /// Unix seconds.
    pub expires_at: i64,
}

impl Token {
    fn live(&self, now: i64) -> bool {
        self.expires_at > now + EARLY
    }

    /// What kubectl reads from its exec credential plugin.
    pub fn credential(&self) -> Result<Value> {
        let until = DateTime::<Utc>::from_timestamp(self.expires_at - EARLY, 0)
            .context("the token's end isn't a time")?;
        Ok(json!({
            "apiVersion": "client.authentication.k8s.io/v1",
            "kind": "ExecCredential",
            "status": {
                "token": self.token,
                "expirationTimestamp": until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            },
        }))
    }
}

/// Where a cluster's login is.
pub struct Place {
    /// The API that carries the login to the cluster's controllers.
    pub api: String,
    pub iam: String,
    /// The cluster's id (kube-system's uid); empty for the only one.
    pub cluster: String,
}

impl Place {
    fn item(&self, what: &str) -> Result<String> {
        Ok(format!("{what}.{}", keep_name(&self.api)?))
    }

    fn token_item(&self) -> Result<String> {
        let item = self.item(TOKEN_ITEM)?;
        Ok(if self.cluster.is_empty() {
            item
        } else {
            format!("{item}.{}", self.cluster)
        })
    }

    fn login(&self) -> Result<Login> {
        Ok(Login {
            issuer: self.iam.clone(),
            client_id: CLIENT_ID.into(),
            keep_as: self.item(LOGIN_ITEM)?,
            passkey: false,
            keyring: true,
            tool: "uz kube login".into(),
        })
    }

    /// The command kubectl logs in with here.
    fn exec(&self) -> Value {
        let mut args = vec!["kube", "login", "--api", &self.api, "--iam-host", &self.iam];
        if !self.cluster.is_empty() {
            args.extend(["--cluster", &self.cluster]);
        }
        json!({
            "apiVersion": "client.authentication.k8s.io/v1",
            "command": "uz",
            "args": args,
            "interactiveMode": "IfAvailable",
            "provideClusterInfo": false,
            "installHint": "This context logs in with uz: https://git.clusterlean.com/uzcode/uzcode",
        })
    }

    /// One call of `POST /kube/login`.
    async fn ask(
        &self,
        http: &reqwest::Client,
        bearer: &str,
        login: Option<Value>,
    ) -> Result<Value> {
        let mut body = json!({"cluster": self.cluster});
        if let Some(login) = login {
            body["login"] = login;
        }
        let answer = http
            .post(format!("{}/kube/login", self.api))
            .bearer_auth(bearer)
            .json(&body)
            .timeout(Duration::from_secs(40))
            .send()
            .await
            .with_context(|| format!("asking {} for a kubectl token", self.api))?;
        let status = answer.status();
        let answer: Value = answer.json().await.unwrap_or_default();
        if status.is_success() {
            return Ok(answer);
        }
        match answer["detail"].as_str() {
            Some(why) => bail!("{why}"),
            None => bail!("{} answered {status}", self.api),
        }
    }

    /// A live kubectl token: the last one, or a new one. The browser opens
    /// for a login only with someone there to see it.
    pub async fn token(&self) -> Result<Token> {
        // kubectl runs side by side: a refresh token works once, so one at
        // a time.
        let _one = lock(&self.item(LOGIN_ITEM)?)?;
        let item = self.token_item()?;
        if let Some(kept) = PasswordStore::Keyring.get(&item)?
            && let Ok(token) = serde_json::from_slice::<Token>(&kept)
            && token.live(Utc::now().timestamp())
        {
            return Ok(token);
        }
        let key = MachineKey::load(&self.item(KEY_ITEM)?)?.context(
            "this machine has no key for the cluster yet: `uz kube login --context OTHER` adds it, \
             run by hand once, with a context that gets in some other way",
        )?;
        let http = client();
        let login = self.login()?;
        let kept = match login.kept_token(&http).await? {
            Some(kept) => kept,
            None if may_prompt() => login.login(&http).await?,
            None => bail!(
                "the login at IAM ran out, or there was none yet, and nobody is at a terminal to \
                 log in: run `uz kube login`"
            ),
        };
        let token = self.trade(&http, &key, &kept.access_token).await?;
        let text = Zeroizing::new(serde_json::to_vec(&token)?);
        PasswordStore::Keyring.put(&item, &text)?;
        Ok(token)
    }

    /// The signer's token for this machine's key and `access_token`.
    async fn trade(
        &self,
        http: &reqwest::Client,
        key: &MachineKey,
        access_token: &str,
    ) -> Result<Token> {
        let issued = self.ask(http, access_token, None).await?;
        let challenge = issued["challenge"]
            .as_str()
            .context("the cluster's signer gave no challenge")?;
        let opener = Opener::new();
        let seal_to = opener.public();
        let proof = json!({
            "challenge": challenge,
            "seal_to": seal_to,
            "machine": machine_name()?,
            "signature": key.sign(&machine_message(challenge, &seal_to, access_token)),
            "access_token": access_token,
        });
        let signed = self.ask(http, access_token, Some(proof)).await?;
        Ok(Token {
            token: opener.open(&signed["sealed"])?,
            expires_at: signed["expires_at"]
                .as_i64()
                .context("the cluster's signer gave no token")?,
        })
    }

    /// Adds this machine to the cluster's list with the access `context`
    /// has, for `admin` or the cluster's only one; whether it was new.
    pub async fn enroll(&self, context: &str, admin: Option<&str>) -> Result<bool> {
        let admin = self.admin(context, admin).await?;
        let key = MachineKey::load_or_make(&self.item(KEY_ITEM)?)?;
        let machine = Machine {
            name: machine_name()?,
            public_key: key.public()?,
            admin,
        };
        let mut machines = machines(context).await?;
        let mut changed = machines.put(machine);
        for (have, want) in [
            (&mut machines.iam, self.iam.as_str()),
            (&mut machines.client_id, CLIENT_ID),
        ] {
            if have != want {
                *have = want.to_string();
                changed = true;
            }
        }
        if changed {
            keep_machines(context, &machines).await?;
        }
        Ok(changed)
    }

    /// What the cluster has to know of this machine to let it in, its key
    /// made when there was none: for `uz kube connect`, which adds it as
    /// root on a controller. lib/daemon's `kube_login::Enrollment`.
    pub fn enrollment(&self) -> Result<Value> {
        let key = MachineKey::load_or_make(&self.item(KEY_ITEM)?)?;
        Ok(json!({
            "api": self.api,
            "name": machine_name()?,
            "public_key": key.public()?,
        }))
    }

    /// Logs in to `server`, where this machine or the controller may be
    /// new: who it is there, and how many nodes it sees.
    pub async fn get_in(&self, server: &Server) -> Result<(String, usize)> {
        let start = Instant::now();
        let mut said = false;
        loop {
            let token = self.token_soon().await?;
            match server.check(&token).await {
                Ok((who, 0)) => bail!("logged in as {who}, who sees no nodes"),
                Ok(done) => return Ok(done),
                Err(e) if start.elapsed() < LET_IN => {
                    if !said {
                        eprintln!("waiting for {} to let this machine in ({e:#})", server.url);
                        said = true;
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Whom this machine logs in: `given`, else the cluster's only admin.
    async fn admin(&self, context: &str, given: Option<&str>) -> Result<String> {
        let binding = kubectl_json(context, &["get", "clusterrolebinding", ADMINS_BINDING])
            .await
            .context("the cluster has no uzcode admins (`oidc` in its groups.yaml)")?;
        pick_admin(&admins(&binding), given)
    }

    /// Forgets this machine's key, its login and its token here.
    pub fn forget(&self) -> Result<()> {
        for item in [
            self.token_item()?,
            self.item(LOGIN_ITEM)?,
            self.item(KEY_ITEM)?,
        ] {
            PasswordStore::Keyring.delete(&item)?;
        }
        Ok(())
    }

    /// [`Place::token`], while the controllers take in this machine, just
    /// added.
    pub async fn token_soon(&self) -> Result<Token> {
        let start = Instant::now();
        loop {
            match self.token().await {
                Err(e) if start.elapsed() < TAKEN_IN && not_known_yet(&e) => {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                done => return done,
            }
        }
    }
}

/// Whether the signer doesn't know this machine, or its new key, yet.
fn not_known_yet(e: &anyhow::Error) -> bool {
    let why = e.to_string();
    [
        "knows no machine",
        "isn't one of this cluster's admins' machines",
        "doesn't check out",
    ]
    .iter()
    .any(|w| why.contains(w))
}

fn admins(binding: &Value) -> BTreeSet<String> {
    binding["subjects"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["kind"] == "User")
        .filter_map(|s| s["name"].as_str()?.strip_prefix(ADMIN_PREFIX))
        .map(str::to_string)
        .collect()
}

fn pick_admin(admins: &BTreeSet<String>, given: Option<&str>) -> Result<String> {
    match (given, admins.iter().next()) {
        (Some(given), _) if admins.contains(given) => Ok(given.to_string()),
        (Some(given), _) => bail!("{given} isn't one of the cluster's admins"),
        (None, Some(only)) if admins.len() == 1 => Ok(only.clone()),
        (None, Some(_)) => bail!(
            "the cluster has more than one admin; name yours with --admin: {}",
            admins.iter().cloned().collect::<Vec<_>>().join(", ")
        ),
        (None, None) => bail!("the cluster has no uzcode admins (`oidc` in its groups.yaml)"),
    }
}

/// The machines the cluster of `context` knows.
pub async fn machines(context: &str) -> Result<Machines> {
    let path = format!("jsonpath={{.data.{}}}", MACHINES_KEY.replace('.', "\\."));
    let out = kubectl(
        context,
        &[
            "-n",
            NAMESPACE,
            "get",
            "secret",
            MACHINES_SECRET,
            "--ignore-not-found",
            "-o",
            &path,
        ],
    )
    .await?;
    if out.trim().is_empty() {
        return Ok(Machines::default());
    }
    let text = STANDARD
        .decode(out.trim())
        .with_context(|| format!("reading {NAMESPACE}/{MACHINES_SECRET}"))?;
    serde_json::from_slice(&text).with_context(|| format!("reading {NAMESPACE}/{MACHINES_SECRET}"))
}

async fn keep_machines(context: &str, machines: &Machines) -> Result<()> {
    // A Secret though its keys are public: whoever may write it is let in,
    // and fewer may write Secrets here than ConfigMaps.
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": {
            "name": MACHINES_SECRET,
            "namespace": NAMESPACE,
            "labels": {"app.kubernetes.io/managed-by": "uz"},
        },
        "stringData": {MACHINES_KEY: serde_json::to_string(machines)?},
    });
    put_secret(context, NAMESPACE, MACHINES_SECRET, &secret).await
}

/// Takes the machine `name` off the list of the cluster of `context`: it
/// gets no new token, and the last one it got runs out within 15 minutes.
pub async fn remove_machine(context: &str, name: &str) -> Result<()> {
    let mut machines = machines(context).await?;
    let before = machines.machines.len();
    machines.machines.retain(|m| m.name != name);
    if machines.machines.len() == before {
        bail!("the cluster knows no machine called {name}");
    }
    keep_machines(context, &machines).await
}

fn client() -> reqwest::Client {
    // graviola is pure Rust, see `kube::cloudflare::client`.
    let _ = rustls_graviola::default_provider().install_default();
    reqwest::Client::new()
}

/// Held until it's dropped, by one `uz kube login` at a time.
fn lock(name: &str) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let path = dir.join(format!("uz-{name}.lock"));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    file.lock()
        .with_context(|| format!("waiting for {}", path.display()))?;
    Ok(file)
}

/// A context's cluster, as the kubeconfig has it: nothing secret.
pub struct Server {
    pub url: String,
    /// Its CA, PEM.
    pub ca: Vec<u8>,
    /// The cluster's id, when the context logs in with `uz kube login`
    /// already.
    pub logs_in: Option<String>,
}

/// The cluster's id in a context's `user`, when it logs in with `uz kube
/// login` ([`Place::exec`]).
fn logs_in(user: &Value) -> Option<String> {
    let args: Vec<&str> = user["exec"]["args"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !args.starts_with(&["kube", "login"]) {
        return None;
    }
    let at = args.iter().position(|a| *a == "--cluster");
    Some(at.and_then(|i| args.get(i + 1)).unwrap_or(&"").to_string())
}

impl Server {
    pub async fn of(context: &str) -> Result<Server> {
        let text = kubectl(
            context,
            &[
                "config",
                "view",
                "--minify",
                "--flatten",
                "--raw",
                "-o",
                "json",
            ],
        )
        .await?;
        let config: Value = serde_json::from_str(&text).context("reading the kubeconfig")?;
        let cluster = &config["clusters"][0]["cluster"];
        Ok(Server {
            logs_in: logs_in(&config["users"][0]["user"]),
            url: cluster["server"]
                .as_str()
                .with_context(|| format!("the context {context} names no server"))?
                .trim_end_matches('/')
                .to_string(),
            ca: STANDARD
                .decode(
                    cluster["certificate-authority-data"]
                        .as_str()
                        .with_context(|| format!("the context {context} has no CA"))?,
                )
                .context("the kubeconfig's CA isn't base64")?,
        })
    }

    /// Who the API server says `token` is, and how many nodes they see: the
    /// login works, whatever else the kubeconfig has.
    pub async fn check(&self, token: &Token) -> Result<(String, usize)> {
        let _ = rustls_graviola::default_provider().install_default();
        let http = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(&self.ca).context("the cluster's CA")?])
            .timeout(Duration::from_secs(30))
            .build()?;
        let answer = |request: reqwest::RequestBuilder| async {
            let answer = request
                .bearer_auth(&token.token)
                .send()
                .await
                .with_context(|| format!("asking {}", self.url))?;
            let status = answer.status();
            let body: Value = answer.json().await.unwrap_or_default();
            if !status.is_success() {
                bail!(
                    "the API server said {status}: {}",
                    body["message"].as_str().unwrap_or("no reason")
                );
            }
            Ok(body)
        };
        let review = json!({
            "apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview",
        });
        let reviews = format!(
            "{}/apis/authentication.k8s.io/v1/selfsubjectreviews",
            self.url
        );
        let who = answer(http.post(reviews).json(&review)).await?;
        let nodes = answer(http.get(format!("{}/api/v1/nodes", self.url))).await?;
        Ok((
            who["status"]["userInfo"]["username"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            nodes["items"].as_array().map_or(0, Vec::len),
        ))
    }
}

/// The id of the cluster behind `context`: kube-system's uid, as its
/// controllers tell the API.
pub async fn cluster_id(context: &str) -> Result<String> {
    let id = kubectl(
        context,
        &[
            "get",
            "namespace",
            NAMESPACE,
            "-o",
            "jsonpath={.metadata.uid}",
        ],
    )
    .await?;
    Ok(id.trim().to_string())
}

/// The kubeconfig kubectl here writes: `$KUBECONFIG`'s first file, else
/// ~/.kube/config.
pub fn local_kubeconfig() -> Result<PathBuf> {
    let first = std::env::var_os("KUBECONFIG")
        .and_then(|v| std::env::split_paths(&v).find(|p| !p.as_os_str().is_empty()));
    match first {
        Some(path) => Ok(path),
        None => {
            let home = std::env::var_os("HOME").context("HOME isn't set")?;
            Ok(PathBuf::from(home).join(".kube/config"))
        }
    }
}

/// Whether the context `name` in `config` logs in with something other than
/// a command: a certificate, a key, a token or a password.
fn has_credential(config: &Value, name: &str) -> bool {
    let named = |list: &str, name: &str| {
        config[list]
            .as_array()
            .into_iter()
            .flatten()
            .find(|e| e["name"] == name)
            .cloned()
            .unwrap_or_default()
    };
    let context = named("contexts", name);
    let user = named(
        "users",
        context["context"]["user"].as_str().unwrap_or_default(),
    );
    user["user"]
        .as_object()
        .is_some_and(|u| u.keys().any(|k| k != "exec"))
}

/// `config` with the context `name` for `server`, which logs in with
/// `place`'s command. What the context had before goes, its user too when no
/// other context has it.
fn with_context(mut config: Value, name: &str, server: &Server, place: &Place) -> Value {
    if !config.is_object() {
        config = json!({"apiVersion": "v1", "kind": "Config", "preferences": {}});
    }
    let old = |config: &Value, what: &str| -> Option<String> {
        config["contexts"]
            .as_array()?
            .iter()
            .find(|c| c["name"] == name)?["context"][what]
            .as_str()
            .map(str::to_string)
    };
    let (old_user, old_cluster) = (old(&config, "user"), old(&config, "cluster"));
    let namespace = old(&config, "namespace");
    let mut context = json!({"cluster": name, "user": name});
    if let Some(namespace) = namespace {
        context["namespace"] = json!(namespace);
    }
    for (list, entry) in [
        ("contexts", json!({"name": name, "context": context})),
        (
            "clusters",
            json!({"name": name, "cluster": {
                "server": server.url,
                "certificate-authority-data": STANDARD.encode(&server.ca),
            }}),
        ),
        (
            "users",
            json!({"name": name, "user": {"exec": place.exec()}}),
        ),
    ] {
        if !config[list].is_array() {
            config[list] = json!([]);
        }
        let entries = config[list].as_array_mut().expect("just made a list");
        entries.retain(|e| e["name"] != name);
        entries.push(entry);
    }
    for (list, key, old) in [
        ("users", "user", old_user),
        ("clusters", "cluster", old_cluster),
    ] {
        let Some(old) = old else { continue };
        let used = config["contexts"]
            .as_array()
            .is_some_and(|c| c.iter().any(|c| c["context"][key] == old.as_str()));
        if !used && let Some(entries) = config[list].as_array_mut() {
            entries.retain(|e| e["name"] != old.as_str());
        }
    }
    if config["current-context"]
        .as_str()
        .unwrap_or_default()
        .is_empty()
    {
        config["current-context"] = json!(name);
    }
    config
}

/// Writes the context `name` into the kubeconfig `file`, and makes it the
/// current one with `switch`. One there that has a certificate, a key or a
/// token of its own stays, unless `replace`, and then only after the new
/// login got in.
pub async fn add_context(
    file: &Path,
    name: &str,
    server: &Server,
    place: &Place,
    replace: bool,
    switch: bool,
) -> Result<()> {
    let config: Value = match std::fs::read_to_string(file) {
        Ok(text) if !text.trim().is_empty() => {
            serde_yaml::from_str(&text).with_context(|| format!("reading {}", file.display()))?
        }
        Ok(_) => Value::Null,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Value::Null,
        Err(e) => return Err(e).with_context(|| format!("reading {}", file.display())),
    };
    if has_credential(&config, name) {
        if !replace {
            bail!(
                "{name} in {} has a credential of its own; --replace takes it out, once the new \
                 login works. Or give the context another name",
                file.display()
            );
        }
        let token = place.token().await?;
        server
            .check(&token)
            .await
            .context("the new login doesn't get in, so the old one stays")?;
    }
    let mut config = with_context(config, name, server, place);
    if switch {
        config["current-context"] = json!(name);
    }
    write_private(file, &serde_yaml::to_string(&config)?)
}

/// Writes `text` to `path` in one go, for its owner alone.
fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("making {}", dir.display()))?;
    // Made 0600.
    let mut new = tempfile::NamedTempFile::new_in(dir)
        .with_context(|| format!("writing in {}", dir.display()))?;
    new.write_all(text.as_bytes())?;
    new.as_file().sync_all()?;
    new.persist(path)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place() -> Place {
        Place {
            api: "https://api.example".into(),
            iam: "https://iam.example".into(),
            cluster: "c-1".into(),
        }
    }

    fn server() -> Server {
        Server {
            url: "https://192.0.2.1:6443".into(),
            ca: b"CA".to_vec(),
            logs_in: None,
        }
    }

    /// lib/daemon's `signer` has the same test: both sides make the same.
    #[test]
    fn what_a_machine_signs() {
        assert_eq!(
            machine_message("c", "k", "t"),
            "uzcode kube login v1\nc\nk\n47mKTaMaEn1L3m5DAz9muidMqw636xxw7EFAK_YnPdg"
        );
    }

    #[test]
    fn a_sealed_token_opens_for_its_login_only() {
        use chacha20poly1305::aead::{Aead, KeyInit};
        use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
        // As the signer seals it.
        let opener = Opener::new();
        let to = URL_SAFE_NO_PAD.decode(opener.public()).unwrap();
        let machine = p256::PublicKey::from_sec1_bytes(&to).unwrap();
        let secret = EphemeralSecret::random(&mut OsRng);
        let public = secret.public_key().to_encoded_point(false);
        let shared = secret.diffie_hellman(&machine);
        let key = sealing_key(shared.raw_secret_bytes(), &to, public.as_bytes());
        let sealed = ChaCha20Poly1305::new(&Key::from(key))
            .encrypt(&Nonce::default(), b"T".as_slice())
            .unwrap();
        let sealed = json!({
            "key": URL_SAFE_NO_PAD.encode(public.as_bytes()),
            "box": URL_SAFE_NO_PAD.encode(sealed),
        });
        assert_eq!(opener.open(&sealed).unwrap(), "T");
        assert!(Opener::new().open(&sealed).is_err());
        assert!(opener.open(&Value::Null).is_err());
        assert_eq!(
            sealing_key(b"s", b"m", b"g"),
            <[u8; 32]>::from(Sha256::digest(b"uzcode kube token v1\nsmg"))
        );
    }

    #[test]
    fn kubectl_reads_the_credential() {
        let token = Token {
            token: "T".into(),
            expires_at: 1_060,
        };
        let said = token.credential().unwrap();
        assert_eq!(said["kind"], "ExecCredential");
        assert_eq!(said["status"]["token"], "T");
        assert_eq!(
            said["status"]["expirationTimestamp"],
            "1970-01-01T00:16:40Z"
        );
        assert!(token.live(999) && !token.live(1_000));
    }

    #[test]
    fn a_machine_is_listed_once() {
        let machine = |name: &str, key: &str| Machine {
            name: name.into(),
            public_key: key.into(),
            admin: "ada".into(),
        };
        let mut machines = Machines::default();
        assert!(machines.put(machine("a", "1")));
        assert!(!machines.put(machine("a", "1")));
        assert!(machines.put(machine("b", "2")));
        // The same machine, set up anew.
        assert!(machines.put(machine("a", "3")));
        let keys: Vec<&str> = machines.machines.iter().map(|m| &*m.public_key).collect();
        assert_eq!(keys, ["2", "3"]);
    }

    #[test]
    fn the_admin_is_the_only_one_or_named() {
        let binding = |names: &[&str]| {
            let subjects: Vec<Value> = names
                .iter()
                .map(|n| json!({"kind": "User", "name": n}))
                .collect();
            admins(&json!({"subjects": subjects}))
        };
        let one = binding(&["uzcode:ada", "system:admin"]);
        assert_eq!(pick_admin(&one, None).unwrap(), "ada");
        assert!(pick_admin(&one, Some("bob")).is_err());
        let two = binding(&["uzcode:ada", "uzcode:bob"]);
        assert!(pick_admin(&two, None).is_err());
        assert_eq!(pick_admin(&two, Some("bob")).unwrap(), "bob");
        assert!(pick_admin(&binding(&[]), None).is_err());
    }

    #[test]
    fn a_context_holds_nothing_secret() {
        let config = with_context(Value::Null, "core", &server(), &place());
        assert_eq!(config["current-context"], "core");
        assert_eq!(config["contexts"][0]["context"]["user"], "core");
        assert_eq!(
            config["clusters"][0]["cluster"]["server"],
            "https://192.0.2.1:6443"
        );
        let user = config["users"][0]["user"].as_object().unwrap();
        assert_eq!(user.keys().collect::<Vec<_>>(), ["exec"]);
        assert_eq!(
            user["exec"]["args"],
            json!([
                "kube",
                "login",
                "--api",
                "https://api.example",
                "--iam-host",
                "https://iam.example",
                "--cluster",
                "c-1"
            ])
        );
        assert!(!has_credential(&config, "core"));
        assert_eq!(logs_in(&config["users"][0]["user"]).as_deref(), Some("c-1"));
        assert_eq!(logs_in(&json!({"client-key-data": "b"})), None);
        assert_eq!(logs_in(&json!({"exec": {"args": ["token"]}})), None);
    }

    #[test]
    fn a_replaced_context_takes_its_certificate_along() {
        let old = json!({
            "current-context": "other",
            "contexts": [
                {"name": "core", "context": {"cluster": "k", "user": "admin", "namespace": "n"}},
                {"name": "other", "context": {"cluster": "k", "user": "someone"}},
            ],
            "clusters": [{"name": "k", "cluster": {"server": "https://k"}}],
            "users": [
                {"name": "admin", "user": {"client-certificate-data": "a", "client-key-data": "b"}},
                {"name": "someone", "user": {"token": "t"}},
            ],
        });
        assert!(has_credential(&old, "core"));
        let new = with_context(old, "core", &server(), &place());
        assert!(!has_credential(&new, "core"));
        assert!(!new.to_string().contains("client-key-data"));
        // The other context stays as it was, and the current one.
        assert!(has_credential(&new, "other"));
        assert_eq!(new["clusters"].as_array().unwrap().len(), 2);
        assert_eq!(new["current-context"], "other");
        let core = new["contexts"].as_array().unwrap().last().unwrap();
        assert_eq!(core["context"]["namespace"], "n");
    }

    #[tokio::test]
    async fn a_credential_is_not_replaced_unasked() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("kube/config");
        let (server, place) = (server(), place());
        add_context(&file, "core", &server, &place, false, false)
            .await
            .unwrap();
        // One that logs in with a command is written again freely.
        add_context(&file, "core", &server, &place, false, false)
            .await
            .unwrap();
        // Another one becomes the current one only when asked.
        let current = || {
            let text = std::fs::read_to_string(&file).unwrap();
            let config: Value = serde_yaml::from_str(&text).unwrap();
            config["current-context"].clone()
        };
        add_context(&file, "edge", &server, &place, true, false)
            .await
            .unwrap();
        assert_eq!(current(), "core");
        add_context(&file, "edge", &server, &place, true, true)
            .await
            .unwrap();
        assert_eq!(current(), "edge");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let text = "contexts: [{name: core, context: {cluster: k, user: u}}]\n\
                    users: [{name: u, user: {token: t}}]\n";
        std::fs::write(&file, text).unwrap();
        assert!(
            add_context(&file, "core", &server, &place, false, false)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    }
}
