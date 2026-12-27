// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! etcd's snapshots in object storage outside the cluster (ADR-0002, #103),
//! behind `uz kube snapshot`.
//!
//! Every controller of an HA control plane takes etcd's snapshot every
//! hour (the daemon's k3s config, `uz_daemon::kube::k3s_config`) and
//! uploads it to the bucket named in the [`SECRET`] Secret in kube-system,
//! k3s's `etcd-s3-config-secret`. k3s reads that Secret on every snapshot.
//!
//! The bucket lives in the user config first,
//! `~/.config/uzcode/kube/<context>/snapshots.yaml` ([`Bucket`]): UpCloud's
//! Managed Object Storage, a service of the account in one region (off
//! Hetzner, where the controllers run), with a bucket for the cluster.
//!
//! A snapshot and the server token open every Secret of the cluster, so
//! the key the controllers hold can't read the bucket or erase it (#157):
//! their user ([`Bucket::user`]) puts and lists, never gets or deletes.
//! k3s prunes nothing ([`secret`] sets its retention to 0): the bucket
//! keeps every version of what's written to it and its lifecycle expires
//! each snapshot after [`Bucket::keep_days`], and what was written over or
//! deleted the same many days later. The controllers' keys are in the
//! cluster's Secret and in the vault, under [`VAULT_KEY`]`.<context>` of
//! the default store (`uz secret get`). The read key a restore takes
//! ([`Bucket::reader`]) is never in the cluster: it's in the vault under
//! [`READ_VAULT_KEY`]`.<context>`, for the recovery kit (#156).
//!
//! The snapshots are k3s's own: the Secrets in them stay encrypted with
//! the cluster's key, and the bootstrap data (the CAs, that key) with the
//! server token, which a restore needs. No encryption of our own on top.

use anyhow::{Context, Result, bail};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// The Secret in kube-system k3s reads the bucket from (its
/// `etcd-s3-config-secret`); `uz_daemon::kube::ETCD_S3_SECRET` names the
/// same.
pub const SECRET: &str = "uz-etcd-snapshots";
/// The type k3s gives such a Secret.
pub const SECRET_TYPE: &str = "etcd.k3s.cattle.io/s3-config-secret";
/// Where the bucket's keys are in the vault: `etcd_snapshots.<context>`,
/// with `access_key` and `secret_key`.
pub const VAULT_KEY: &str = "etcd_snapshots";
/// Where the read key is in the vault: `etcd_snapshots_read.<context>`.
pub const READ_VAULT_KEY: &str = "etcd_snapshots_read";
/// The environment's say over the vault's, for the controllers' keys and
/// the read key.
pub const ACCESS_KEY_ENV: &str = "UZ_ETCD_S3_ACCESS_KEY";
pub const SECRET_KEY_ENV: &str = "UZ_ETCD_S3_SECRET_KEY";
pub const READ_ACCESS_KEY_ENV: &str = "UZ_ETCD_S3_READ_ACCESS_KEY";
pub const READ_SECRET_KEY_ENV: &str = "UZ_ETCD_S3_READ_SECRET_KEY";
/// The empty object `uz kube snapshot apply` puts with the controllers'
/// key, to show it can't read or delete it. k3s skips empty objects, and
/// it isn't named like a snapshot.
pub const PROBE: &str = "uz-write-probe";
/// How old the newest snapshot may be before the alert fires: two of the
/// hourly ones missed.
pub const STALE_AFTER_SECS: u64 = 2 * 3600;
/// The name k3s gives the scheduled snapshots, and the on-demand ones.
pub const SCHEDULED: &str = "etcd-snapshot";
pub const ON_DEMAND: &str = "on-demand";

/// Where a cluster's snapshots go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bucket {
    /// Whose object storage: `upcloud`.
    pub provider: String,
    /// The provider's object storage region: `europe-1` (Helsinki).
    pub region: String,
    /// The object storage service of the account, shared by the clusters.
    pub service: String,
    /// The cluster's own bucket.
    pub bucket: String,
    /// A folder in the bucket, none by default.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub folder: String,
    /// The service's S3 endpoint, a host name: written in once the
    /// service has one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint: String,
    /// How many days the bucket keeps a snapshot, and then what was
    /// written over or deleted.
    #[serde(default = "default_keep_days")]
    pub keep_days: u32,
}

fn default_keep_days() -> u32 {
    7
}

impl Bucket {
    /// What a cluster's snapshots go to unless its snapshots.yaml says
    /// otherwise.
    pub fn default_for(context: &str) -> Bucket {
        Bucket {
            provider: "upcloud".into(),
            region: "europe-1".into(),
            service: "uzcode-snapshots".into(),
            bucket: format!("{}-etcd", bucket_safe(context)),
            folder: String::new(),
            endpoint: String::new(),
            keep_days: default_keep_days(),
        }
    }

    /// The service's user for this cluster's bucket, whose key the
    /// controllers hold: it puts snapshots and lists them.
    pub fn user(&self) -> String {
        self.bucket.clone()
    }

    /// The user whose key reads the snapshots, for a restore.
    pub fn reader(&self) -> String {
        format!("{}-read", self.bucket)
    }

    /// The user that sets the bucket's versioning and lifecycle up, with
    /// a key that lives for one `uz kube snapshot apply`.
    pub fn setup_user(&self) -> String {
        format!("{}-setup", self.bucket)
    }

    pub fn check(&self) -> Result<()> {
        if self.provider != "upcloud" {
            bail!(
                "provider {:?}: only UpCloud's object storage is supported, which uz sets up \
                 through its API",
                self.provider
            );
        }
        if self.bucket.is_empty() || self.region.is_empty() || self.service.is_empty() {
            bail!("provider, region, service and bucket are all needed");
        }
        if self.keep_days == 0 {
            bail!("keep_days: keep at least a day");
        }
        Ok(())
    }
}

/// `name` as a bucket name: lower case letters, digits and `-`.
fn bucket_safe(name: &str) -> String {
    let s: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    s.trim_matches('-').to_string()
}

/// `~/.config/uzcode/kube/<context>/snapshots.yaml`.
pub fn path(home: &Path, context: &str) -> PathBuf {
    home.join(".config/uzcode/kube")
        .join(context.replace('/', "_"))
        .join("snapshots.yaml")
}

/// The bucket in `path`, `None` when the file isn't there.
pub fn read(path: &Path) -> Result<Option<Bucket>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let bucket: Bucket =
        serde_yaml::from_str(&text).with_context(|| format!("reading {}", path.display()))?;
    bucket
        .check()
        .with_context(|| format!("in {}", path.display()))?;
    Ok(Some(bucket))
}

pub fn write(path: &Path, bucket: &Bucket) -> Result<()> {
    let header = "# Where this cluster's etcd snapshots go (#103): object storage outside the\n\
                  # cluster. `uz kube snapshot apply` makes the service, the bucket and its\n\
                  # user, keeps the keys in the vault and delivers them to the cluster.\n";
    let body = serde_yaml::to_string(bucket)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    std::fs::write(path, format!("{header}{body}"))
        .with_context(|| format!("writing {}", path.display()))
}

/// The bucket's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    pub access_key: String,
    pub secret_key: String,
}

impl Keys {
    /// From the vault's `{access_key, secret_key}`.
    pub fn from_vault(value: &Value) -> Option<Keys> {
        let get = |k: &str| {
            value[k]
                .as_str()
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        };
        Some(Keys {
            access_key: get("access_key")?,
            secret_key: get("secret_key")?,
        })
    }

    pub fn to_vault(&self) -> Value {
        json!({"access_key": self.access_key, "secret_key": self.secret_key})
    }

    /// The controllers' keys from [`ACCESS_KEY_ENV`] and
    /// [`SECRET_KEY_ENV`], when both are set.
    pub fn from_env() -> Option<Keys> {
        Keys::from_env_pair(ACCESS_KEY_ENV, SECRET_KEY_ENV)
    }

    /// The read key from [`READ_ACCESS_KEY_ENV`] and
    /// [`READ_SECRET_KEY_ENV`], when both are set.
    pub fn read_from_env() -> Option<Keys> {
        Keys::from_env_pair(READ_ACCESS_KEY_ENV, READ_SECRET_KEY_ENV)
    }

    fn from_env_pair(access: &str, secret: &str) -> Option<Keys> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Some(Keys {
            access_key: env(access)?,
            secret_key: env(secret)?,
        })
    }
}

/// The [`SECRET`] Secret for `bucket` with the controllers' `keys`. k3s
/// prunes nothing (retention 0, which it takes as off): its key couldn't
/// delete anyway, and the bucket's lifecycle expires the snapshots.
pub fn secret(bucket: &Bucket, keys: &Keys) -> Value {
    let mut data = json!({
        "etcd-s3-endpoint": bucket.endpoint,
        "etcd-s3-region": bucket.region,
        "etcd-s3-bucket": bucket.bucket,
        "etcd-s3-access-key": keys.access_key,
        "etcd-s3-secret-key": keys.secret_key,
        "etcd-s3-retention": "0",
        "etcd-s3-timeout": "5m",
    });
    if !bucket.folder.is_empty() {
        data["etcd-s3-folder"] = json!(bucket.folder);
    }
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": SECRET_TYPE,
        "metadata": {
            "name": SECRET,
            "namespace": "kube-system",
            "labels": {"app.kubernetes.io/managed-by": "uz-kube-snapshot"},
        },
        "stringData": data,
    })
}

/// What the cluster's [`SECRET`] holds: its keys and the endpoint, from
/// `kubectl get secret -o json`.
pub fn from_secret(secret: &Value) -> Option<(Keys, String)> {
    let get = |k: &str| {
        let b64 = secret["data"][k].as_str()?;
        let raw = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
        String::from_utf8(raw).ok().filter(|v| !v.is_empty())
    };
    Some((
        Keys {
            access_key: get("etcd-s3-access-key")?,
            secret_key: get("etcd-s3-secret-key")?,
        },
        get("etcd-s3-endpoint").unwrap_or_default(),
    ))
}

/// A snapshot in the bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// k3s's name for it, which a restore takes:
    /// `etcd-snapshot-cp-1-1797681602.zip`.
    pub name: String,
    /// The object's key: the name, in the folder.
    pub key: String,
    /// The node that took it.
    pub node: String,
    /// Scheduled, or taken by hand (`uz kube snapshot now`).
    pub scheduled: bool,
    /// When, in seconds since the epoch.
    pub taken: u64,
    pub size: u64,
}

/// The snapshots among a bucket listing's objects (`key`, `size`), oldest
/// first. k3s keeps each one's metadata beside it under `.metadata/`,
/// which isn't one.
pub fn snapshots(objects: &[(String, u64)], folder: &str) -> Vec<Snapshot> {
    let prefix = if folder.is_empty() {
        String::new()
    } else {
        format!("{}/", folder.trim_matches('/'))
    };
    let mut found: Vec<Snapshot> = objects
        .iter()
        .filter_map(|(key, size)| {
            let name = key.strip_prefix(&prefix)?;
            if name.contains('/') {
                return None;
            }
            let stem = name.strip_suffix(".zip").unwrap_or(name);
            let (scheduled, rest) = if let Some(r) = stem.strip_prefix(&format!("{SCHEDULED}-")) {
                (true, r)
            } else {
                (false, stem.strip_prefix(&format!("{ON_DEMAND}-"))?)
            };
            let (node, taken) = rest.rsplit_once('-')?;
            Some(Snapshot {
                name: name.to_string(),
                key: key.clone(),
                node: node.to_string(),
                scheduled,
                taken: taken.parse().ok()?,
                size: *size,
            })
        })
        .collect();
    found.sort_by(|a, b| (a.taken, &a.name).cmp(&(b.taken, &b.name)));
    found
}

/// The body of the request that has a controller take a snapshot now and
/// upload it to the bucket of [`SECRET`]: what `k3s etcd-snapshot save`
/// sends its server (`POST /db/snapshot`). k3s only reads the Secret when
/// the rest of the S3 settings are its defaults, so they go along.
pub fn save_request() -> Value {
    json!({
        "operation": "save",
        "name": [ON_DEMAND],
        "s3": {
            "configSecret": SECRET,
            "endpoint": "s3.amazonaws.com",
            "region": "us-east-1",
            "timeout": "5m0s",
        },
    })
}

/// The password in a k3s server token (`K10<hash>::server:<password>`),
/// with which its supervisor takes requests as `server`.
pub fn server_password(token: &str) -> Result<String> {
    let token = token.trim();
    let creds = token.split_once("::").map_or(token, |(_, c)| c);
    match creds.split_once(':') {
        Some(("server", password)) if !password.is_empty() => Ok(password.to_string()),
        Some((user, _)) => bail!("the token is {user:?}'s, not the server's"),
        None if !creds.is_empty() => Ok(creds.to_string()),
        None => bail!("the server token is empty"),
    }
}

/// "3h 5m", "2d 4h", "40s".
pub fn age(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, secs % 86400 / 3600, secs % 3600 / 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{secs}s"),
        (0, 0, m) => format!("{m}m"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cluster_gets_its_own_bucket_in_helsinki() {
        let b = Bucket::default_for("core");
        assert_eq!(b.bucket, "core-etcd");
        assert_eq!(
            (b.provider.as_str(), b.region.as_str()),
            ("upcloud", "europe-1")
        );
        assert_eq!(b.keep_days, 7);
        b.check().unwrap();
        assert_eq!(Bucket::default_for("T4_cp.1").bucket, "t4-cp-1-etcd");
        let hetzner = Bucket {
            provider: "hetzner".into(),
            ..b
        };
        assert!(hetzner.check().is_err());
    }

    #[test]
    fn the_file_round_trips_and_says_what_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let p = path(dir.path(), "core");
        assert_eq!(read(&p).unwrap(), None);
        let b = Bucket {
            endpoint: "x.upcloudobjects.com".into(),
            ..Bucket::default_for("core")
        };
        write(&p, &b).unwrap();
        assert_eq!(read(&p).unwrap(), Some(b));
        assert!(std::fs::read_to_string(&p).unwrap().starts_with("# Where"));
    }

    #[test]
    fn each_key_has_a_user_of_its_own() {
        let b = Bucket::default_for("core");
        assert_eq!(
            (b.user(), b.reader(), b.setup_user()),
            (
                "core-etcd".into(),
                "core-etcd-read".into(),
                "core-etcd-setup".into()
            )
        );
        assert!(snapshots(&[(PROBE.to_string(), 0)], "").is_empty());
    }

    #[test]
    fn the_secret_is_what_k3s_reads_and_gives_its_keys_back() {
        let b = Bucket {
            endpoint: "x.upcloudobjects.com".into(),
            ..Bucket::default_for("core")
        };
        let keys = Keys {
            access_key: "AK".into(),
            secret_key: "SK".into(),
        };
        let s = secret(&b, &keys);
        assert_eq!(s["type"], SECRET_TYPE);
        assert_eq!(s["metadata"]["namespace"], "kube-system");
        // k3s prunes nothing: the bucket's lifecycle does.
        assert_eq!(s["stringData"]["etcd-s3-retention"], "0");
        assert_eq!(s["stringData"]["etcd-s3-bucket"], "core-etcd");
        assert!(s["stringData"].get("etcd-s3-folder").is_none());

        // As the API gives it back: base64 under data.
        let enc = |v: &Value| {
            json!(base64::engine::general_purpose::STANDARD.encode(v.as_str().unwrap()))
        };
        let data: serde_json::Map<String, Value> = s["stringData"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), enc(v)))
            .collect();
        let back = from_secret(&json!({"data": data})).unwrap();
        assert_eq!(back, (keys, "x.upcloudobjects.com".to_string()));
        assert_eq!(from_secret(&json!({"data": {}})), None);
    }

    #[test]
    fn snapshots_are_told_by_name_and_metadata_left_out() {
        let objects = vec![
            ("etcd-snapshot-cp-1-1797681602.zip".to_string(), 9),
            (".metadata/etcd-snapshot-cp-1-1797681602.zip".to_string(), 1),
            ("on-demand-controllers-yuas0o-1797600000.zip".to_string(), 8),
            ("etcd-snapshot-cp-3-1797681601".to_string(), 7),
            ("something-else".to_string(), 1),
        ];
        let s = snapshots(&objects, "");
        let names: Vec<(&str, bool, u64)> = s
            .iter()
            .map(|s| (s.node.as_str(), s.scheduled, s.taken))
            .collect();
        assert_eq!(
            names,
            [
                ("controllers-yuas0o", false, 1797600000),
                ("cp-3", true, 1797681601),
                ("cp-1", true, 1797681602),
            ]
        );
        let in_folder = vec![("core/etcd-snapshot-cp-1-5.zip".to_string(), 1)];
        assert_eq!(
            snapshots(&in_folder, "core")[0].name,
            "etcd-snapshot-cp-1-5.zip"
        );
        assert!(snapshots(&in_folder, "").is_empty());
    }

    #[test]
    fn the_supervisor_takes_the_tokens_password_as_server() {
        assert_eq!(server_password("K10abc::server:pw\n").unwrap(), "pw");
        assert_eq!(server_password("pw").unwrap(), "pw");
        assert!(server_password("K10abc::node:pw").is_err());
        assert_eq!(save_request()["s3"]["configSecret"], SECRET);
    }

    #[test]
    fn ages_read_short() {
        assert_eq!(age(40), "40s");
        assert_eq!(age(3700), "1h 1m");
        assert_eq!(age(2 * 86400 + 5 * 3600), "2d 5h");
    }
}
