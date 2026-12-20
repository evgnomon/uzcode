// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! SSH logins, as a daemon module: keys only.
//!
//! Bots guess passwords on every public SSH port all day, so the module
//! turns password logins off with a drop-in of its own,
//! [`DROP_IN`], that sshd reads before the rest of its config (the first
//! value it reads for a keyword wins). Root keeps logging in with a key.
//!
//! It never locks you out: it waits while no account on the host has an
//! `authorized_keys` to log in with, and a drop-in sshd doesn't accept
//! (`sshd -t`) is taken back before sshd is reloaded. Reloading keeps the
//! sessions that are open.
//!
//! `password_login = true` in [`SETTINGS_PATH`] leaves password logins to
//! sshd's own config again (the drop-in is removed). No file means keys
//! only. A host without sshd has nothing to do.
//!
//! A bundle can carry the host's SSH host keys ([`HostKeys`]): a group's
//! bastion gets the ones in the vault, so a replacement is the host your
//! machines know (ADR-0002, #111).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::daemon::{Module, host};
use crate::error::{Context, Result};

/// The module's sshd drop-in. `10-` sorts before what images ship (e.g.
/// `50-cloud-init.conf`), so its values win.
pub const DROP_IN: &str = "/etc/ssh/sshd_config.d/10-uzcode.conf";

/// Where the settings live on a host.
pub const SETTINGS_PATH: &str = "/etc/uz/ssh.toml";

const SSHD: &str = "/usr/sbin/sshd";

/// The drop-in's contents.
pub const KEYS_ONLY: &str = "\
# Written by the uzcode daemon: SSH logins with keys only. Bots guess
# passwords on every public SSH port. Set password_login = true in
# /etc/uz/ssh.toml to leave passwords to sshd's own config.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
";

/// What the settings file says.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Allow password logins (sshd's own config decides). Off by default.
    #[serde(default)]
    pub password_login: bool,
}

impl Settings {
    /// The settings at `path`; no file is the default, keys only.
    pub fn load(path: &str) -> Result<Settings> {
        match fs::read_to_string(path) {
            Ok(body) => toml::from_str(&body).with_ctx(|| format!("parse {path}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => bail!("read {path}: {e}"),
        }
    }
}

#[derive(Default)]
pub struct Ssh {
    /// The files as they were when the module last converged; `None`
    /// while it hasn't, so every tick tries again.
    converged: Option<Stamp>,
}

impl Module for Ssh {
    fn name(&self) -> &'static str {
        "ssh"
    }

    fn reconcile(&mut self, force: bool) -> Result<()> {
        let stamp = Stamp::now();
        if !force && self.converged.as_ref() == Some(&stamp) {
            return Ok(());
        }
        self.converged = None;

        if !Path::new(SSHD).exists() {
            if force {
                eprintln!("ssh: no sshd on this host; nothing to do");
            }
            self.converged = Some(stamp);
            return Ok(());
        }

        let settings = Settings::load(SETTINGS_PATH)?;
        let current = fs::read_to_string(DROP_IN).ok();
        if settings.password_login {
            if current.is_some() {
                fs::remove_file(DROP_IN).with_ctx(|| format!("remove {DROP_IN}"))?;
                check_and_reload(current.as_deref())?;
            }
            if force || current.is_some() {
                eprintln!("ssh: password logins as sshd's own config says ({SETTINGS_PATH})");
            }
            self.converged = Some(Stamp::now());
            return Ok(());
        }

        if current.as_deref() != Some(KEYS_ONLY) {
            if !any_authorized_keys() {
                eprintln!(
                    "ssh: waiting for an authorized_keys on this host before turning password \
                     logins off, so it stays reachable"
                );
                return Ok(());
            }
            host::ensure_dir("/etc/ssh/sshd_config.d", 0o755)?;
            host::put(DROP_IN, KEYS_ONLY.as_bytes(), 0o644)?;
            check_and_reload(current.as_deref())?;
            eprintln!("ssh: keys only, password logins are off ({DROP_IN})");
        } else if force {
            eprintln!("ssh: keys only, password logins are off");
        }
        self.converged = Some(Stamp::now());
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        // Keys only stays when the daemon stops: going back to passwords
        // would open the host up because the daemon went away.
        Ok(())
    }
}

/// Have sshd check its whole config with the drop-in as it is now. If it
/// refuses it, put `previous` back (or no drop-in) and fail; else reload
/// a running sshd, which keeps the open sessions.
fn check_and_reload(previous: Option<&str>) -> Result<()> {
    let out = Command::new(SSHD)
        .arg("-t")
        .stdin(Stdio::null())
        .output()
        .ctx("run sshd -t")?;
    if !out.status.success() {
        match previous {
            Some(body) => {
                host::put(DROP_IN, body.as_bytes(), 0o644)?;
            }
            None => {
                let _ = fs::remove_file(DROP_IN);
            }
        }
        bail!(
            "sshd -t refused the config, so {DROP_IN} was put back: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    // Debian's unit is ssh.service, others call it sshd.service. One that
    // isn't running (socket activation) reads its config on the next
    // connection anyway.
    for unit in ["ssh", "sshd"] {
        if active(unit) {
            return host::systemctl(&["reload", unit]);
        }
    }
    Ok(())
}

fn active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Whether any account on the host has a key to log in with: root's or
/// one under /home.
fn any_authorized_keys() -> bool {
    let has_keys = |path: &Path| {
        fs::read_to_string(path).is_ok_and(|body| {
            body.lines()
                .any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        })
    };
    if has_keys(Path::new("/root/.ssh/authorized_keys")) {
        return true;
    }
    fs::read_dir("/home").is_ok_and(|homes| {
        homes
            .flatten()
            .any(|home| has_keys(&home.path().join(".ssh/authorized_keys")))
    })
}

/// Where sshd keeps its host keys.
pub const HOST_KEYS_DIR: &str = "/etc/ssh";

/// The SSH host keys a host is to have, as its bundle carries them: file
/// name under [`HOST_KEYS_DIR`] (`ssh_host_ed25519_key`,
/// `ssh_host_ed25519_key.pub`, ...) -> content.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeys {
    #[serde(default)]
    pub host_keys: BTreeMap<String, String>,
}

impl HostKeys {
    /// Whether `name` is one of sshd's host key files.
    pub fn is_host_key(name: &str) -> bool {
        let base = name.strip_suffix(".pub").unwrap_or(name);
        base.strip_prefix("ssh_host_")
            .and_then(|k| k.strip_suffix("_key"))
            .is_some_and(|kind| !kind.is_empty() && kind.chars().all(|c| c.is_ascii_alphanumeric()))
    }

    pub fn validate(&self) -> Result<()> {
        if self.host_keys.is_empty() {
            bail!("no SSH host keys");
        }
        for (name, body) in &self.host_keys {
            if !Self::is_host_key(name) {
                bail!("{name:?} isn't an SSH host key file (ssh_host_<kind>_key[.pub])");
            }
            if body.trim().is_empty() {
                bail!("SSH host key {name} is empty");
            }
        }
        Ok(())
    }

    /// The public keys, sorted: what the host shows a client.
    pub fn public(&self) -> Vec<String> {
        let mut keys: Vec<String> = self
            .host_keys
            .iter()
            .filter(|(n, _)| n.ends_with(".pub"))
            .map(|(_, k)| public_key(k))
            .collect();
        keys.sort();
        keys
    }
}

/// A public key line as `<type> <base64>`, without its comment.
pub fn public_key(line: &str) -> String {
    line.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Put delivered host keys in place, a private key root-only, and have a
/// running sshd take them up (a reload keeps open sessions). Reports
/// whether anything changed.
pub fn accept(d: &HostKeys) -> Result<bool> {
    d.validate()?;
    let mut changed = false;
    for (name, body) in &d.host_keys {
        let mode = if name.ends_with(".pub") { 0o644 } else { 0o600 };
        let mut body = body.clone();
        if !body.ends_with('\n') {
            body.push('\n');
        }
        changed |= host::put(&format!("{HOST_KEYS_DIR}/{name}"), body.as_bytes(), mode)?;
    }
    if changed && Path::new(SSHD).exists() && active("ssh") {
        host::systemctl(&["reload", "ssh"]).ctx("reload sshd for its new host keys")?;
    }
    Ok(changed)
}

/// The host keys in `dir` as `uz bastion save --from-host` reads them off
/// a host: `<name> <base64 of the file>` per line.
pub fn parse_host_keys(listing: &str) -> Result<HostKeys> {
    use base64::Engine;
    let mut keys = HostKeys::default();
    for line in listing.lines().filter(|l| !l.trim().is_empty()) {
        let Some((name, data)) = line.trim().split_once(' ') else {
            bail!("bad host key line {line:?}");
        };
        let body = base64::engine::general_purpose::STANDARD
            .decode(data.trim())
            .map_err(|e| err!("host key {name}: {e}"))?;
        let body = String::from_utf8(body).map_err(|_| err!("host key {name} isn't text"))?;
        keys.host_keys.insert(name.to_string(), body);
    }
    keys.validate()?;
    Ok(keys)
}

/// The shell command that lists a host's keys for [`parse_host_keys`].
pub const LIST_HOST_KEYS: &str = "for f in /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub; do \
     [ -f \"$f\" ] && printf '%s %s\\n' \"${f##*/}\" \"$(base64 -w0 \"$f\")\"; done; true";

/// When the files the module depends on last changed.
#[derive(PartialEq, Eq)]
struct Stamp([Option<SystemTime>; 2]);

impl Stamp {
    fn now() -> Stamp {
        let mtime = |p: &str| fs::metadata(p).and_then(|m| m.modified()).ok();
        Stamp([mtime(SETTINGS_PATH), mtime(DROP_IN)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_settings_means_keys_only() {
        assert!(
            !Settings::load("/nonexistent/ssh.toml")
                .unwrap()
                .password_login
        );
        let opted_out: Settings = toml::from_str("password_login = true").unwrap();
        assert!(opted_out.password_login);
    }

    #[test]
    fn host_keys_are_sshds_files_only() {
        for good in [
            "ssh_host_ed25519_key",
            "ssh_host_ed25519_key.pub",
            "ssh_host_rsa_key",
            "ssh_host_ecdsa_key.pub",
        ] {
            assert!(HostKeys::is_host_key(good), "{good}");
        }
        for bad in [
            "ssh_host__key",
            "sshd_config",
            "../ssh_host_rsa_key",
            "ssh_host_rsa_key.old",
        ] {
            assert!(!HostKeys::is_host_key(bad), "{bad}");
        }
    }

    #[test]
    fn host_keys_read_off_a_host_round_trip() {
        use base64::Engine;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let listing = format!(
            "ssh_host_ed25519_key {}\nssh_host_ed25519_key.pub {}\n",
            b64("-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----\n"),
            b64("ssh-ed25519 AAAAC3 root@bastion\n")
        );
        let keys = parse_host_keys(&listing).unwrap();
        assert_eq!(keys.host_keys.len(), 2);
        assert_eq!(keys.public(), ["ssh-ed25519 AAAAC3"]);
        assert!(parse_host_keys("").is_err());
        assert!(parse_host_keys(&format!("sshd_config {}", b64("x"))).is_err());
    }

    #[test]
    fn the_drop_in_turns_passwords_off_and_keeps_root_on_keys() {
        assert!(KEYS_ONLY.contains("\nPasswordAuthentication no\n"));
        assert!(KEYS_ONLY.contains("\nKbdInteractiveAuthentication no\n"));
        assert!(KEYS_ONLY.contains("\nPermitRootLogin prohibit-password\n"));
    }
}
