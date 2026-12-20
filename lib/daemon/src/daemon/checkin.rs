// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Checking in, as a daemon module: a group's new bastion (ADR-0002,
//! #111) tells the autoscaler, once, that it's up with the keys it should
//! have. Its WireGuard public key, as the tunnel has it, and its SSH host
//! keys, as sshd has them, go into the [`Settings::configmap`] under its
//! name, with the one-hour, single-use bootstrap token its join bundle
//! carries. The autoscaler moves the bastion's Floating IP to it only
//! once what it says matches the keys in the vault, then deletes the old
//! bastion.
//!
//! It's the only time a bastion talks to the cluster: nothing on it
//! depends on the cluster afterwards (ADR-0001, admin access must not).
//! The settings file goes once the check-in is taken, or its token has
//! run out. Without one there's nothing to do.

use std::fs;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::{self, Config};
use crate::daemon::Module;
use crate::daemon::ssh::{HOST_KEYS_DIR, public_key};
use crate::error::{Context, Result};

/// Where the settings live on a host, root-only: they hold a token.
pub const SETTINGS_PATH: &str = "/etc/uz/checkin.toml";

/// Where a bastion checks in, as its join bundle says.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// A controller's API, `https://<address>:6443`.
    pub server: String,
    /// The bootstrap token, `<id>.<secret>`.
    pub token: String,
    /// The cluster's CA (what the API serves at `/cacerts`), PEM: the only
    /// one the API's certificate is taken from.
    pub ca: String,
    /// The name it checks in as: its server's.
    pub name: String,
    pub namespace: String,
    pub configmap: String,
    /// When the token runs out, seconds since the epoch.
    pub expires: u64,
}

impl Settings {
    /// The settings at `path`; `None` when there is no file.
    pub fn load(path: &str) -> Result<Option<Settings>> {
        match fs::read_to_string(path) {
            Ok(body) => toml::from_str(&body)
                .map(Some)
                .with_ctx(|| format!("parse {path}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => bail!("read {path}: {e}"),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !self.server.starts_with("https://") {
            bail!("check-in server {:?} isn't https://", self.server);
        }
        for (what, value) in [
            ("token", &self.token),
            ("ca", &self.ca),
            ("name", &self.name),
            ("namespace", &self.namespace),
            ("configmap", &self.configmap),
        ] {
            if value.trim().is_empty() {
                bail!("the check-in has no {what}");
            }
        }
        Ok(())
    }

    /// Where the report goes: the ConfigMap, patched.
    pub fn url(&self) -> String {
        format!(
            "{}/api/v1/namespaces/{}/configmaps/{}",
            self.server.trim_end_matches('/'),
            self.namespace,
            self.configmap
        )
    }
}

/// Put delivered settings in place, root-only; reports whether anything
/// changed.
pub fn accept(s: &Settings) -> Result<bool> {
    s.validate()?;
    let body = toml::to_string(s).ctx("encode the check-in")?;
    crate::daemon::host::put(SETTINGS_PATH, body.as_bytes(), 0o600)
}

/// What a bastion says when it checks in (`uz::kube::groups::CheckIn`,
/// the same shape).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The tunnel's public key.
    pub wireguard: String,
    /// sshd's public host keys, `<type> <base64>`, sorted.
    pub ssh: Vec<String>,
    /// Seconds since the epoch.
    pub at: u64,
}

/// The merge patch that puts `report` under `name`.
pub fn patch(name: &str, report: &Report) -> Result<serde_json::Value> {
    let text = serde_json::to_string(report).ctx("encode the check-in")?;
    Ok(json!({"data": {name: text}}))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

#[derive(Default)]
pub struct CheckIn {
    /// What it last said it waits for, so it's said once.
    said: Option<String>,
}

impl CheckIn {
    fn say(&mut self, what: String) {
        if self.said.as_ref() != Some(&what) {
            eprintln!("checkin: {what}");
        }
        self.said = Some(what);
    }
}

impl Module for CheckIn {
    fn name(&self) -> &'static str {
        "checkin"
    }

    fn reconcile(&mut self, _force: bool) -> Result<()> {
        let Some(settings) = Settings::load(SETTINGS_PATH)? else {
            return Ok(());
        };
        if settings.expires != 0 && settings.expires <= now() {
            fs::remove_file(SETTINGS_PATH).with_ctx(|| format!("remove {SETTINGS_PATH}"))?;
            eprintln!(
                "checkin: its token ran out before {} took it; the autoscaler deletes this \
                 server and makes another",
                settings.server
            );
            return Ok(());
        }
        let report = match here() {
            Ok(report) => report,
            Err(why) => {
                self.say(format!("waiting: {why}"));
                return Ok(());
            }
        };
        match send(&settings, &report) {
            Ok(()) => {
                fs::remove_file(SETTINGS_PATH).with_ctx(|| format!("remove {SETTINGS_PATH}"))?;
                eprintln!(
                    "checkin: checked in as {} with {} ({} SSH host keys); its token is gone",
                    settings.name,
                    settings.server,
                    report.ssh.len()
                );
                self.said = None;
            }
            Err(e) => self.say(format!(
                "checking in with {}: {e}; trying again",
                settings.server
            )),
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        Ok(())
    }
}

/// What this host has up now: the tunnel with its key, and sshd's host
/// keys. An error says what's not up yet.
fn here() -> Result<Report> {
    let cfg = Config::load(config::DEFAULT_PATH)?;
    if !cfg.mesh_enabled() {
        bail!("the mesh isn't on yet");
    }
    let out = Command::new("wg")
        .args(["show", &cfg.interface.name, "public-key"])
        .output()
        .ctx("run wg")?;
    let wireguard = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() || wireguard.is_empty() {
        bail!("the tunnel {} isn't up yet", cfg.interface.name);
    }
    let want = crate::keys::public_key().unwrap_or_default();
    if wireguard != want.trim() {
        bail!("the tunnel isn't on its delivered key yet");
    }
    let mut ssh: Vec<String> = fs::read_dir(HOST_KEYS_DIR)
        .with_ctx(|| format!("read {HOST_KEYS_DIR}"))?
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.ends_with(".pub") && crate::daemon::ssh::HostKeys::is_host_key(&name)
        })
        .filter_map(|e| fs::read_to_string(e.path()).ok())
        .map(|k| public_key(&k))
        .filter(|k| !k.is_empty())
        .collect();
    ssh.sort();
    if ssh.is_empty() {
        bail!("sshd has no host keys yet");
    }
    Ok(Report {
        wireguard,
        ssh,
        at: now(),
    })
}

/// Patch the report into the ConfigMap, trusting the cluster's CA only.
fn send(settings: &Settings, report: &Report) -> Result<()> {
    crate::tls::install();
    let roots = reqwest::Certificate::from_pem_bundle(settings.ca.as_bytes())
        .map_err(|e| err!("the cluster's CA: {e}"))?;
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .tls_certs_only(roots)
        .user_agent(concat!("uzcoded/", env!("UZCODE_VERSION")))
        .build()
        .ctx("make an HTTP client")?;
    let response = client
        .patch(settings.url())
        .bearer_auth(&settings.token)
        .header("Content-Type", "application/merge-patch+json")
        .body(patch(&settings.name, report)?.to_string())
        .send()
        .map_err(|e| err!("{e}"))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().unwrap_or_default();
        bail!(
            "the API answered {status}: {}",
            body.chars().take(300).collect::<String>()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_check_in_patches_its_name_in() {
        let s = Settings {
            server: "https://198.51.100.2:6443/".into(),
            token: "abcdef.0123456789abcdef".into(),
            ca: "-----BEGIN CERTIFICATE-----\n...".into(),
            name: "bastion-x1y2z3".into(),
            namespace: "uz-autoscaler".into(),
            configmap: "bastion-ready".into(),
            expires: 1,
        };
        s.validate().unwrap();
        assert_eq!(
            s.url(),
            "https://198.51.100.2:6443/api/v1/namespaces/uz-autoscaler/configmaps/bastion-ready"
        );
        let report = Report {
            wireguard: "pub=".into(),
            ssh: vec!["ssh-ed25519 AAAA".into()],
            at: 5,
        };
        let p = patch(&s.name, &report).unwrap();
        let back: Report =
            serde_json::from_str(p["data"]["bastion-x1y2z3"].as_str().unwrap()).unwrap();
        assert_eq!(back, report);
        let plain = Settings {
            server: "http://x".into(),
            ..s.clone()
        };
        assert!(plain.validate().is_err());
        assert!(
            Settings {
                token: String::new(),
                ..s
            }
            .validate()
            .is_err()
        );
    }
}
