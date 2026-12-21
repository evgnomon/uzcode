// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The admin shell, as a daemon module: on a bastion, a shell from the
//! console for cluster admin work, carried by the relay (see
//! [`crate::relay`]) like the shells into workspaces, with nothing to
//! install on the admin's machine and nothing listening on the host.
//!
//! A bastion is a host that passes ports on (`gateway` in
//! /etc/uz/config.toml): the one way in for the people who run the
//! cluster. Elsewhere the module is off, and says so in the heartbeat,
//! so the console offers the shell on bastions only.
//!
//! The shell logs in as [`USER`], an account of its own without root and
//! without a password, which the module makes when it isn't there. Every
//! session is recorded by the daemon (root) into [`LOG_DIR`], which that
//! account can't read or change: one asciicast file per session, with who
//! opened it from the console, what was typed and what the terminal
//! showed. These are the bastion's session logs (#7 ships them off the
//! host).
//!
//! `kubectl` there (#140) holds no credential of its own. The cluster's
//! API and CA come with the bastion's bundle ([`Settings`], public), and
//! the module puts the kubectl of the cluster's version in [`KUBECTL`].
//! Each admin shell gets a kubeconfig of its own in [`KUBE_DIR`] (in
//! memory, owned by [`USER`]) with the ID token uzcode.ai minted for that
//! session, which the API replaces with a fresh one before it runs out;
//! it goes when the shell ends. The controllers take those tokens from
//! uzcode.ai for the cluster's admins (`oidc` in kube.toml).

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::{self, Config};
use crate::daemon::{Module, host};
use crate::error::{Context, Result};

/// Where the cluster's API is, as the bastion's bundle says (public).
pub const SETTINGS_PATH: &str = "/etc/uz/shell.toml";

/// kubectl, of the cluster's version.
pub const KUBECTL: &str = "/usr/local/bin/kubectl";

/// The admin shells' kubeconfigs, one per session: under /run, so in
/// memory and never on a disk.
pub const KUBE_DIR: &str = "/run/uzcode/kube";

/// How often kubectl's version is held against the cluster's.
const VERSION_EVERY: Duration = Duration::from_secs(3600);

/// The cluster an admin shell's kubectl talks to, from the bastion's
/// bundle (`uz bastion apply`, `uz net mesh apply`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Its API as the bastion reaches it, `https://<address>:6443`: the
    /// address it passes 6443 on to.
    pub server: String,
    /// Its CA, PEM: the only one the API's certificate is taken from.
    pub ca: String,
}

impl Settings {
    /// The settings at `path`; `None` when there is no file.
    pub fn load(path: &str) -> Result<Option<Settings>> {
        match std::fs::read_to_string(path) {
            Ok(body) => toml::from_str(&body)
                .map(Some)
                .with_ctx(|| format!("parse {path}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => bail!("read {path}: {e}"),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self.server.starts_with("https://") {
            bail!("the cluster's API {:?} isn't https://", self.server);
        }
        if !self.ca.contains("-----BEGIN CERTIFICATE-----") {
            bail!("the cluster's CA isn't a PEM certificate");
        }
        Ok(())
    }

    /// A kubeconfig for this cluster that logs in with `token`.
    pub fn kubeconfig(&self, token: &str) -> String {
        use base64::Engine as _;
        let ca = base64::engine::general_purpose::STANDARD.encode(self.ca.as_bytes());
        let config = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Config",
            "clusters": [{"name": "cluster", "cluster": {
                "server": self.server,
                "certificate-authority-data": ca,
            }}],
            "users": [{"name": USER, "user": {"token": token}}],
            "contexts": [{"name": "cluster", "context": {"cluster": "cluster", "user": USER}}],
            "current-context": "cluster",
        });
        format!(
            "# This admin shell's, with a token from uzcode.ai for this session only;\n\
             # it goes when the shell ends.\n{}",
            serde_yaml::to_string(&config).unwrap_or_default()
        )
    }
}

/// Put delivered settings in place; reports whether anything changed.
pub fn accept(s: &Settings) -> Result<bool> {
    s.validate()?;
    let body = toml::to_string(s).ctx("encode the shell settings")?;
    host::put(SETTINGS_PATH, body.as_bytes(), 0o644)
}

/// A new session's kubeconfig path: unique for as long as the daemon
/// runs, so a session ending late never takes a newer one's away.
fn next_kubeconfig() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("{KUBE_DIR}/{}-{n}.yaml", std::process::id())
}

/// Write the kubeconfig of an admin shell that logs in with `token`: at a
/// new path, or at `path` again with a fresh token. Owned by [`USER`],
/// readable by it alone. `None` when the bastion doesn't know its cluster.
pub fn write_kubeconfig(path: Option<&str>, token: &str) -> Result<Option<String>> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let Some(settings) = Settings::load(SETTINGS_PATH)? else {
        return Ok(None);
    };
    settings.validate()?;
    let (uid, gid) = (id_of(USER, "-u")?, id_of(USER, "-g")?);
    std::fs::create_dir_all("/run/uzcode").ctx("create /run/uzcode")?;
    std::fs::create_dir_all(KUBE_DIR).with_ctx(|| format!("create {KUBE_DIR}"))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(KUBE_DIR, std::fs::Permissions::from_mode(0o750))
            .and_then(|_| std::os::unix::fs::chown(KUBE_DIR, Some(0), Some(gid)))
            .with_ctx(|| format!("own {KUBE_DIR}"))?;
    }
    let path = path.map(str::to_string).unwrap_or_else(next_kubeconfig);
    let tmp = format!("{path}.tmp");
    let write = || -> std::io::Result<()> {
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(settings.kubeconfig(token).as_bytes())?;
        std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
        std::fs::rename(&tmp, &path)
    };
    if let Err(e) = write() {
        let _ = std::fs::remove_file(&tmp);
        bail!("write {path}: {e}");
    }
    Ok(Some(path))
}

/// Take an admin shell's kubeconfig away.
pub fn remove_kubeconfig(path: &str) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => eprintln!("shell: remove {path}: {e}"),
    }
}

/// Take every admin shell's kubeconfig away: none is open.
pub fn clear_kubeconfigs() {
    let Ok(entries) = std::fs::read_dir(KUBE_DIR) else {
        return;
    };
    for entry in entries.flatten() {
        remove_kubeconfig(&entry.path().to_string_lossy());
    }
}

/// `id <flag> user`, a number.
fn id_of(user: &str, flag: &str) -> Result<u32> {
    let out = Command::new("id")
        .args([flag, user])
        .stdin(Stdio::null())
        .output()
        .ctx("run id")?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .map_err(|_| err!("no account {user}"))
}

/// The account admin shells log in as.
pub const USER: &str = "admin";

/// Where the sessions are recorded, root's only.
pub const LOG_DIR: &str = "/var/log/uzcode/sessions";

/// Whether this host offers admin shells: it is a bastion.
pub fn offered() -> bool {
    Config::load(config::DEFAULT_PATH).is_ok_and(|c| !c.gateway.is_empty())
}

#[derive(Default)]
pub struct Shell {
    /// Whether it was on when it last converged, so a change is said once.
    on: Option<bool>,
    /// When kubectl was last held against the cluster's version, and for
    /// which settings.
    kubectl_checked: Option<(Instant, Settings)>,
    /// What it last said about kubectl, so it's said once.
    kubectl_said: Option<String>,
}

impl Shell {
    /// Put the kubectl of the cluster's version in [`KUBECTL`], once in a
    /// while. What goes wrong is said in the journal only: the shell works
    /// without it.
    fn kubectl(&mut self, force: bool) {
        let settings = match Settings::load(SETTINGS_PATH) {
            Ok(Some(s)) => s,
            Ok(None) => {
                self.kubectl_say(format!(
                    "no kubectl yet: {SETTINGS_PATH} doesn't say where the cluster's API is \
                     (the bastion's bundle does)"
                ));
                return;
            }
            Err(e) => {
                self.kubectl_say(format!("no kubectl: {e}"));
                return;
            }
        };
        let fresh = self
            .kubectl_checked
            .as_ref()
            .is_some_and(|(at, s)| *s == settings && at.elapsed() < VERSION_EVERY);
        if fresh && !force {
            return;
        }
        match ensure_kubectl(&settings) {
            Ok(said) => {
                self.kubectl_checked = Some((Instant::now(), settings));
                self.kubectl_say(said);
            }
            Err(e) => self.kubectl_say(format!("kubectl: {e}; trying again")),
        }
    }

    fn kubectl_say(&mut self, what: String) {
        if self.kubectl_said.as_ref() != Some(&what) {
            eprintln!("shell: {what}");
        }
        self.kubectl_said = Some(what);
    }
}

/// The cluster's version (`/version`, which anyone may read), as
/// kubectl's releases name it: `v1.36.5` for `v1.36.5+k3s1`.
fn cluster_version(settings: &Settings) -> Result<String> {
    crate::tls::install();
    settings.validate()?;
    let roots = reqwest::Certificate::from_pem_bundle(settings.ca.as_bytes())
        .map_err(|e| err!("the cluster's CA: {e}"))?;
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20))
        .tls_certs_only(roots)
        .user_agent(concat!("uzcoded/", env!("UZCODE_VERSION")))
        .build()
        .ctx("make an HTTP client")?;
    let url = format!("{}/version", settings.server.trim_end_matches('/'));
    let answer = client.get(&url).send().map_err(|e| err!("{url}: {e}"))?;
    if !answer.status().is_success() {
        bail!("{url} answered {}", answer.status());
    }
    let version: serde_json::Value = answer.json().map_err(|e| err!("{url}: {e}"))?;
    release_of(version["gitVersion"].as_str().unwrap_or_default())
        .ok_or_else(|| err!("{url} names no version"))
}

/// `v1.36.5` of `v1.36.5+k3s1`.
fn release_of(git_version: &str) -> Option<String> {
    let release = git_version.split('+').next()?;
    let digits = release.strip_prefix('v')?;
    let fine = digits.split('.').count() == 3
        && digits
            .split('.')
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    fine.then(|| release.to_string())
}

/// The version of the kubectl in [`KUBECTL`], if there is one.
fn kubectl_version() -> Option<String> {
    let out = Command::new(KUBECTL)
        .args(["version", "--client", "-o", "json"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    release_of(v["clientVersion"]["gitVersion"].as_str()?)
}

/// Make [`KUBECTL`] the cluster's version, from Kubernetes' own releases
/// (checked against their SHA-256). What it did, for the journal.
fn ensure_kubectl(settings: &Settings) -> Result<String> {
    let want = cluster_version(settings)?;
    if kubectl_version().as_deref() == Some(want.as_str()) {
        return Ok(format!("kubectl {want} for {}", settings.server));
    }
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => bail!("no kubectl release for {other}"),
    };
    crate::tls::install();
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(600))
        .user_agent(concat!("uzcoded/", env!("UZCODE_VERSION")))
        .build()
        .ctx("make an HTTP client")?;
    let url = format!("https://dl.k8s.io/release/{want}/bin/linux/{arch}/kubectl");
    let get = |url: &str| -> Result<Vec<u8>> {
        let answer = client.get(url).send().map_err(|e| err!("{url}: {e}"))?;
        if !answer.status().is_success() {
            bail!("{url} answered {}", answer.status());
        }
        Ok(answer.bytes().map_err(|e| err!("{url}: {e}"))?.to_vec())
    };
    let sum = String::from_utf8_lossy(&get(&format!("{url}.sha256"))?)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_lowercase();
    let binary = get(&url)?;
    let have: String = {
        use sha2::Digest;
        sha2::Sha256::digest(&binary)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    if sum.len() != 64 || have != sum {
        bail!("{url} doesn't match its SHA-256 ({have}, want {sum})");
    }
    host::put(KUBECTL, &binary, 0o755)?;
    Ok(format!(
        "put kubectl {want} in {KUBECTL} for {}",
        settings.server
    ))
}

impl Module for Shell {
    fn name(&self) -> &'static str {
        "shell"
    }

    fn on(&self) -> bool {
        self.on == Some(true)
    }

    fn reconcile(&mut self, force: bool) -> Result<()> {
        let on = offered();
        let changed = self.on != Some(on);
        self.on = Some(on);
        if !on {
            if changed || force {
                eprintln!("shell: off; a bastion (a host with `gateway` set) takes admin shells");
            }
            return Ok(());
        }
        host::ensure_dir("/var/log/uzcode", 0o755)?;
        host::ensure_dir(LOG_DIR, 0o700)?;
        let made = ensure_user(USER)?;
        if changed || force || made {
            eprintln!(
                "shell: admin shells from the console log in as {USER}, recorded in {LOG_DIR}"
            );
        }
        self.kubectl(force);
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Make account `user`, with a home and bash and no password, unless it is
/// there; whether it was made.
fn ensure_user(user: &str) -> Result<bool> {
    let known = Command::new("id")
        .args(["-u", user])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ctx("run id")?;
    if known.success() {
        return Ok(false);
    }
    let shell = if Path::new("/bin/bash").exists() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    let out = Command::new("useradd")
        .args(["--create-home", "--user-group", "--shell", shell])
        .args(["--comment", "uzcode admin shell", user])
        .stdin(Stdio::null())
        .output()
        .ctx("run useradd")?;
    if !out.status.success() {
        bail!(
            "make the account {user}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    eprintln!("shell: made the account {user}");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kubectl_is_the_clusters_release() {
        assert_eq!(release_of("v1.36.5+k3s1").as_deref(), Some("v1.36.5"));
        assert_eq!(release_of("v1.31.4").as_deref(), Some("v1.31.4"));
        assert_eq!(release_of("1.31.4"), None);
        assert_eq!(release_of("v1.31"), None);
        assert_eq!(release_of("v1.31.4/../x"), None);
    }

    #[test]
    fn a_sessions_kubeconfig_logs_in_with_its_token_and_trusts_the_ca_only() {
        let s = Settings {
            server: "https://167.233.177.58:6443".into(),
            ca: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
        };
        s.validate().unwrap();
        let config: serde_yaml::Value = serde_yaml::from_str(&s.kubeconfig("ey.J.wt")).unwrap();
        assert_eq!(config["current-context"], "cluster");
        let cluster = &config["clusters"][0]["cluster"];
        assert_eq!(cluster["server"], "https://167.233.177.58:6443");
        use base64::Engine as _;
        let ca = base64::engine::general_purpose::STANDARD
            .decode(cluster["certificate-authority-data"].as_str().unwrap())
            .unwrap();
        assert_eq!(ca, s.ca.as_bytes());
        assert!(cluster.get("insecure-skip-tls-verify").is_none());
        assert_eq!(config["users"][0]["user"]["token"], "ey.J.wt");
        let plain = Settings {
            server: "http://x:6443".into(),
            ..s.clone()
        };
        assert!(plain.validate().is_err());
        assert!(
            Settings {
                ca: "nope".into(),
                ..s
            }
            .validate()
            .is_err()
        );
    }
}
