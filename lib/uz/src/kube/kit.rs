// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The recovery kit (#156), behind `uz kube kit`: what brings a cluster
//! back when it's gone, somewhere that doesn't go with it.
//!
//! It comes in three parts, each a JSON of names and values ([`Part`]),
//! encrypted with [age](https://age-encryption.org):
//!
//! * [`CLUSTER`]: the Secrets that only live in the cluster ([`SECRETS`]).
//!   The autoscaler, on the controllers, writes it to a bucket outside the
//!   cluster when one of them changes, and every [`AGAIN_SECS`] anyway.
//! * [`OUTSIDE`]: what the cluster must never have (the keys that read its
//!   snapshots and open the vault's backups). `uz kube kit apply` writes it,
//!   beside the user's config.
//! * [`ACCESS`]: the way in that takes no login: a kubeconfig with an admin
//!   certificate, and what other files the owner adds. `uz kube kit access`
//!   writes it. Sealing takes the public keys only, so it needs neither
//!   the vault nor the passphrase, and `apply` leaves it as it is: once the
//!   kubeconfig holds no certificate, this is where it still is (#153).
//!
//! All are encrypted to two public keys, and either's private key opens
//! them: one is in [`LOCKED`], locked with a passphrase, and the other in a
//! file kept offline. The cluster has the public keys only, and a key to
//! the bucket that can't read it.
//!
//! `uz kube kit pull` brings the newest cluster part beside the outside
//! one. With the folder ([`dir`]) and the passphrase, or the file, the kit
//! opens with nothing else there: no cluster, no vault, no bucket.

use super::groups::{BASTION_KEYS, CONTROLLER_JOIN, NAMESPACE, TOKENS};
use super::snapshot::{Bucket, Keys};
use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// The Secrets of the cluster part, by namespace: what a new controller
/// joins with (the k3s server token), the providers' tokens, the bastion's
/// keys; the admins' token signer, the volumes' Hetzner token and the key
/// etcd's snapshots are written with.
pub const SECRETS: [(&str, &str); 6] = [
    (NAMESPACE, CONTROLLER_JOIN),
    (NAMESPACE, TOKENS),
    (NAMESPACE, BASTION_KEYS),
    ("kube-system", "uzcode-signer"),
    ("kube-system", "hcloud"),
    ("kube-system", super::snapshot::SECRET),
];

/// The Secret in [`NAMESPACE`] the autoscaler writes the kit with: the
/// bucket, a key that puts and lists there, and the public keys.
pub const SECRET: &str = "recovery-kit";
/// How long the newest kit may be before it's written again unchanged: the
/// bucket expires what's old, and an alert says when none comes.
pub const AGAIN_SECS: u64 = 24 * 3600;
pub const NEWEST_METRIC: &str = "uz_recovery_kit_newest_timestamp_seconds";

/// Where the bucket's read key is in the default store, with `.<context>`.
/// The cluster has no copy. The outside part does, so the newest kit is
/// within reach with the vault gone.
pub const READ_FIELD: &str = "recovery_kit_read";
pub const WRITE_FIELD: &str = "recovery_kit";

/// What the outside part calls the key that reads the kits' bucket, and
/// the one that reads etcd's snapshots.
pub const IN_KIT: &str = "recovery-kit-read";
pub const ETCD_IN_KIT: &str = "etcd-snapshots-read";

/// The files in [`dir`].
pub const SETTINGS: &str = "kit.yaml";
pub const CLUSTER: &str = "cluster.age";
pub const OUTSIDE: &str = "outside.age";
pub const ACCESS: &str = "access.age";
pub const LOCKED: &str = "key.age";

/// `~/.config/uzcode/kube/<context>/kit`.
pub fn dir(home: &Path, context: &str) -> PathBuf {
    super::snapshot::path(home, context).with_file_name("kit")
}

/// The bucket a cluster's kits go to: beside etcd's, kept a month.
pub fn default_bucket(context: &str) -> Bucket {
    let mut bucket = Bucket::default_for(context);
    let cluster = bucket.bucket.trim_end_matches("-etcd").to_string();
    bucket.bucket = format!("{cluster}-kit");
    bucket.keep_days = 30;
    bucket
}

/// `kit.yaml`: nothing in it is secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub bucket: Bucket,
    /// The public keys a kit is encrypted to.
    pub recipients: Vec<String>,
}

pub fn read_settings(dir: &Path) -> Result<Option<Settings>> {
    let path = dir.join(SETTINGS);
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_yaml::from_str(&text)
            .map(Some)
            .with_context(|| format!("reading {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// What the access part calls the admin's kubeconfig, and the key it's under.
pub const KUBECONFIG: &str = "kubeconfig";
pub const CONFIG: &str = "config";
/// The key a file the owner adds to the access part is under.
pub const FILE: &str = "file";

/// The access part: `config`, one context's kubeconfig (YAML, as `kubectl
/// config view --minify --flatten --raw` has it), and `files` by name. The
/// kubeconfig has to let someone in by itself: one that logs in with a
/// command or names files of this machine is no way in on another.
pub fn access(
    context: &str,
    made: u64,
    config: &str,
    files: Vec<(String, String)>,
) -> Result<Part> {
    let parsed: Value = serde_yaml::from_str(config).context("reading the kubeconfig")?;
    let users = parsed["users"].as_array().map(Vec::as_slice);
    let has = |user: &Value, key: &str| user[key].as_str().is_some_and(|v| !v.is_empty());
    match users {
        Some([one])
            if has(&one["user"], "client-certificate-data")
                && has(&one["user"], "client-key-data") => {}
        _ => bail!("the context {context} has no certificate of its own in the kubeconfig"),
    }
    let mut part = Part {
        context: context.to_string(),
        made,
        ..Default::default()
    };
    part.values.insert(
        KUBECONFIG.into(),
        BTreeMap::from([(CONFIG.to_string(), config.to_string())]),
    );
    for (name, text) in files {
        if name.is_empty() || name.contains(':') {
            bail!("{name:?} can't name a file in the kit");
        }
        let one = BTreeMap::from([(FILE.to_string(), text)]);
        if part.values.insert(name.clone(), one).is_some() {
            bail!("{name} is in the kit's access part twice");
        }
    }
    Ok(part)
}

/// What a value that isn't text starts with, its base64 after it.
pub const BINARY: &str = "base64:";

/// One part of the kit: `<namespace>/<Secret>` or another name, each with
/// its keys and values.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Part {
    pub context: String,
    /// In seconds since the epoch.
    pub made: u64,
    pub values: BTreeMap<String, BTreeMap<String, String>>,
}

impl Part {
    /// Adds a Secret, from the API's JSON.
    pub fn add_secret(&mut self, name: &str, secret: &Value) -> Result<()> {
        let mut keys = BTreeMap::new();
        for (key, value) in secret["data"].as_object().into_iter().flatten() {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(value.as_str().unwrap_or_default())?;
            // Not text (the signer's key isn't): in base64, and saying so.
            let text =
                String::from_utf8(raw).unwrap_or_else(|_| format!("{BINARY}{}", text(value)));
            keys.insert(key.clone(), text);
        }
        if keys.is_empty() {
            bail!("the Secret {name} is empty");
        }
        self.values.insert(name.to_string(), keys);
        Ok(())
    }
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

/// `part`, encrypted to every one of `recipients`.
pub fn seal(part: &Part, recipients: &[String]) -> Result<Vec<u8>> {
    let keys = recipients
        .iter()
        .map(|r| age::pq::Recipient::from_str(r.trim()).map_err(|e| anyhow!("a public key: {e}")))
        .collect::<Result<Vec<_>>>()?;
    let plain = zeroize::Zeroizing::new(serde_json::to_vec(part)?);
    let mut sealed = Vec::new();
    let mut writer = age::Encryptor::with_recipients(keys.iter().map(|k| k as _))
        .context("no public key to encrypt the kit to")?
        .wrap_output(&mut sealed)?;
    writer.write_all(&plain)?;
    writer.finish()?;
    Ok(sealed)
}

pub fn open(sealed: &[u8], key: &SecretString) -> Result<Part> {
    let plain = zeroize::Zeroizing::new(super::vault::open(sealed, key.expose_secret())?);
    serde_json::from_slice(&plain).context("reading the kit")
}

/// The private key in what [`super::vault::locked`] made.
pub fn unlock(locked: &[u8], passphrase: SecretString) -> Result<SecretString> {
    let identity = age::scrypt::Identity::new(passphrase);
    let plain = age::decrypt(&identity, locked).context("the passphrase doesn't open it")?;
    Ok(SecretString::from(
        String::from_utf8(plain)?.trim().to_string(),
    ))
}

/// The private key in an age key file: its one line that isn't a comment.
pub fn key_in(file: &Path) -> Result<SecretString> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    text.lines()
        .map(str::trim)
        .find(|l| l.starts_with("AGE-SECRET-KEY"))
        .map(|l| SecretString::from(l.to_string()))
        .with_context(|| format!("{} has no key in it", file.display()))
}

/// The key that opens the kit: the offline one in `key`, else the one the
/// passphrase unlocks.
pub fn private_key(dir: &Path, key: Option<&Path>) -> Result<SecretString> {
    match key {
        Some(file) => key_in(file),
        None => {
            let locked = std::fs::read(dir.join(LOCKED))
                .with_context(|| format!("reading {}", dir.join(LOCKED).display()))?;
            let given = crate::pinentry::ask(
                "uz: the recovery kit",
                &format!("The passphrase of the recovery kit in\n{}", dir.display()),
                false,
            )?;
            unlock(&locked, given)
        }
    }
}

pub fn open_part(dir: &Path, file: &str, key: &SecretString) -> Result<Part> {
    let path = dir.join(file);
    let sealed = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    open(&sealed, key).with_context(|| path.display().to_string())
}

/// The object's key for a kit made at `made`.
pub fn object(made: u64) -> String {
    format!("kit-{made}.age")
}

/// The newest kit among a listing's objects: its key and when it was made.
pub fn newest(objects: &[(String, u64)]) -> Option<(String, u64)> {
    objects
        .iter()
        .filter_map(|(key, _)| {
            let made = key.strip_prefix("kit-")?.strip_suffix(".age")?;
            Some((key.clone(), made.parse().ok()?))
        })
        .max_by_key(|(_, made)| *made)
}

/// The [`SECRET`] Secret.
pub fn secret(settings: &Settings, keys: &Keys) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": SECRET,
            "namespace": NAMESPACE,
            "labels": {"app.kubernetes.io/managed-by": "uz-kube-kit"},
        },
        "stringData": {
            "settings": serde_json::to_string(settings).unwrap_or_default(),
            "access-key": keys.access_key,
            "secret-key": keys.secret_key,
        },
    })
}

/// What [`secret`] says, from the API's JSON.
pub fn from_secret(secret: &Value) -> Result<(Settings, Keys)> {
    let get = |k: &str| -> Result<String> {
        let raw = base64::engine::general_purpose::STANDARD.decode(
            secret["data"][k]
                .as_str()
                .with_context(|| format!("no {k}"))?,
        )?;
        Ok(String::from_utf8(raw)?)
    };
    let keys = Keys {
        access_key: get("access-key")?,
        secret_key: get("secret-key")?,
    };
    Ok((serde_json::from_str(&get("settings")?)?, keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::vault::{generate, locked};

    fn part() -> Part {
        let mut part = Part {
            context: "core".into(),
            made: 5,
            ..Default::default()
        };
        let secret = json!({"data": {"token": "dG9r", "raw": "/w=="}});
        part.add_secret("kube-system/hcloud", &secret).unwrap();
        part
    }

    #[test]
    fn either_key_opens_it_and_no_other() {
        let ((a, a_public), (b, b_public), (c, _)) = (generate(), generate(), generate());
        let sealed = seal(&part(), &[a_public, b_public]).unwrap();
        for key in [&a, &b] {
            let back = open(&sealed, key).unwrap();
            assert_eq!(back.values["kube-system/hcloud"]["token"], "tok");
            assert_eq!(back.values["kube-system/hcloud"]["raw"], "base64:/w==");
        }
        assert!(open(&sealed, &c).is_err());
        assert!(seal(&part(), &[]).is_err());
    }

    #[test]
    fn the_access_part_lets_someone_in_by_itself() {
        let certificate = "users:\n- name: core\n  user:\n    client-certificate-data: YQ==\n    \
                           client-key-data: Yg==\n";
        let files = |names: &[&str]| -> Vec<(String, String)> {
            names.iter().map(|n| (n.to_string(), "x".into())).collect()
        };
        let part = access("core", 5, certificate, files(&["cloudfleet"])).unwrap();
        assert_eq!(part.values[KUBECONFIG][CONFIG], certificate);
        assert_eq!(part.values["cloudfleet"][FILE], "x");
        // A login, a file of this machine or nobody isn't a way in.
        for user in [
            "exec: {command: uz}",
            "client-certificate: /home/me/a.crt",
            "client-certificate-data: YQ==",
        ] {
            let config = format!("users:\n- name: core\n  user:\n    {user}\n");
            assert!(access("core", 5, &config, vec![]).is_err(), "{user}");
        }
        assert!(access("core", 5, "users: []", vec![]).is_err());
        for names in [&["kubeconfig"][..], &["a", "a"], &["a:b"], &[""]] {
            assert!(access("core", 5, certificate, files(names)).is_err());
        }
    }

    #[test]
    fn the_passphrase_unlocks_its_key() {
        let (key, _) = generate();
        let file = locked(&key, SecretString::from("a long passphrase".to_string())).unwrap();
        let right = SecretString::from("a long passphrase".to_string());
        let back = unlock(&file, right).unwrap();
        assert_eq!(back.expose_secret(), key.expose_secret());
        assert!(unlock(&file, SecretString::from("wrong".to_string())).is_err());
    }

    #[test]
    fn the_newest_is_found_among_what_else_is_there() {
        let objects =
            ["kit-9.age", "uz-write-probe", "kit-100.age", "kit-x.age"].map(|k| (k.to_string(), 1));
        assert_eq!(newest(&objects), Some(("kit-100.age".into(), 100)));
        assert_eq!(newest(&[]), None);
    }

    #[test]
    fn the_cluster_has_no_private_key() {
        let (_, public) = generate();
        let settings = Settings {
            bucket: default_bucket("core"),
            recipients: vec![public],
        };
        assert_eq!(settings.bucket.bucket, "core-kit");
        let keys = Keys {
            access_key: "a".into(),
            secret_key: "s".into(),
        };
        let made = secret(&settings, &keys);
        assert!(!made.to_string().contains("AGE-SECRET-KEY"));
        // The API gives it back in `data`.
        let data: serde_json::Map<String, Value> = made["stringData"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                let v = base64::engine::general_purpose::STANDARD.encode(v.as_str().unwrap());
                (k.clone(), json!(v))
            })
            .collect();
        let (back, _) = from_secret(&json!({"data": data})).unwrap();
        assert_eq!(back, settings);
    }
}
