// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Vaultwarden's backups in object storage outside the cluster (#262),
//! behind `uz kube vault`: the same way etcd's snapshots go
//! ([`snapshot`](super::snapshot), #103, #157).
//!
//! Every hour the [`vaultwarden`](super::roles::vaultwarden) pod makes a
//! consistent copy of its database ([`COPY`], SQLite's `VACUUM INTO`), and
//! the `backup` container beside it packs that with the attachments, the
//! Sends' files and the key the logins are signed with ([`pack`]),
//! encrypts it ([`seal`]) and puts it in the cluster's own bucket.
//!
//! What's in the vault is ciphertext already, but the names of the
//! accounts, who shares what and the signing key aren't, so the backup is
//! encrypted once more with [age](https://age-encryption.org), to a public
//! key. The cluster has nothing that opens one: its S3 key puts and lists
//! only, and the private key ([`KEY_FIELD`]) and the read key
//! ([`READ_FIELD`]) are in the user's vault. An `age` that knows the
//! post-quantum keys and `tar xz` open a backup too, without uz.

use super::snapshot::{Bucket, Keys};
use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::UNIX_EPOCH;

/// The Secret in the vault's namespace the `backup` container reads: the
/// bucket, the key that writes to it and the public key.
pub const SECRET: &str = "vault-backup";
/// Its keys, and the environment variables they are in the container.
pub const FIELDS: [(&str, &str); 6] = [
    ("endpoint", "UZ_VAULT_S3_ENDPOINT"),
    ("region", "UZ_VAULT_S3_REGION"),
    ("bucket", "UZ_VAULT_S3_BUCKET"),
    ("access-key", "UZ_VAULT_S3_ACCESS_KEY"),
    ("secret-key", "UZ_VAULT_S3_SECRET_KEY"),
    ("recipient", "UZ_VAULT_RECIPIENT"),
];
/// Where the keys are in the default store, each under `<context>`: the
/// cluster's S3 key, the read key and the private key that opens a backup.
pub const WRITE_FIELD: &str = "vault_backup";
pub const READ_FIELD: &str = "vault_backup_read";
pub const KEY_FIELD: &str = "vault_backup_key";

/// The copy of the database `pack` takes, in the data folder. Each new one
/// is moved over the last, whole.
pub const COPY: &str = "outbox/db.sqlite3";
/// The database's name in a backup, and in Vaultwarden's data folder.
const DB: &str = "db.sqlite3";
/// What else of the data folder goes along: the key the logins are signed
/// with, and the files that aren't in the database.
const FILES: [&str; 1] = ["rsa_key.pem"];
const FOLDERS: [&str; 2] = ["attachments", "sends"];

/// The port the `backup` container says how it's doing on, for
/// VictoriaMetrics, and what it says.
pub const METRICS_PORT: u16 = 9102;
pub const NEWEST_METRIC: &str = "uz_vault_backup_newest_timestamp_seconds";
pub const SIZE_METRIC: &str = "uz_vault_backup_newest_size_bytes";

/// The bucket a cluster's backups go to unless its vault.yaml says
/// otherwise: beside etcd's, in the same service.
pub fn default_bucket(context: &str) -> Bucket {
    let mut bucket = Bucket::default_for(context);
    let cluster = bucket.bucket.trim_end_matches("-etcd").to_string();
    bucket.bucket = format!("{cluster}-vault");
    bucket
}

/// `~/.config/uzcode/kube/<context>/vault.yaml`.
pub fn path(home: &Path, context: &str) -> PathBuf {
    super::snapshot::path(home, context).with_file_name("vault.yaml")
}

pub fn write(path: &Path, bucket: &Bucket) -> Result<()> {
    let header = "# Where this cluster's Vaultwarden backups go (#262): object storage outside\n\
                  # the cluster. `uz kube vault apply` makes the bucket and its users, keeps\n\
                  # the keys in the vault and delivers the one that writes to the cluster.\n";
    let body = serde_yaml::to_string(bucket)?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    fs::write(path, format!("{header}{body}"))
        .with_context(|| format!("writing {}", path.display()))
}

/// The [`SECRET`] Secret in `namespace`.
pub fn secret(namespace: &str, bucket: &Bucket, keys: &Keys, recipient: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": SECRET,
            "namespace": namespace,
            "labels": {"app.kubernetes.io/managed-by": "uz-kube-vault"},
        },
        "stringData": {
            "endpoint": bucket.endpoint,
            "region": bucket.region,
            "bucket": bucket.bucket,
            "access-key": keys.access_key,
            "secret-key": keys.secret_key,
            "recipient": recipient,
        },
    })
}

/// The S3 key a [`SECRET`] has, from `kubectl get secret -o json`.
pub fn from_secret(secret: &Value) -> Option<Keys> {
    let get = |k: &str| {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(secret["data"][k].as_str()?)
            .ok()?;
        String::from_utf8(raw).ok().filter(|v| !v.is_empty())
    };
    Some(Keys {
        access_key: get("access-key")?,
        secret_key: get("secret-key")?,
    })
}

/// A backup in the bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    pub key: String,
    /// When the copy of the database was made, in seconds since the epoch.
    pub taken: u64,
    pub size: u64,
}

/// The object's key for the backup of a copy made at `taken`.
pub fn key(taken: u64) -> String {
    format!("vault-{taken}.tar.gz.age")
}

/// The backups among a bucket listing's objects (`key`, `size`), oldest
/// first.
pub fn backups(objects: &[(String, u64)]) -> Vec<Backup> {
    let mut found: Vec<Backup> = objects
        .iter()
        .filter_map(|(key, size)| {
            let taken = key
                .strip_prefix("vault-")?
                .strip_suffix(".tar.gz.age")?
                .parse()
                .ok()?;
            Some(Backup {
                key: key.clone(),
                taken,
                size: *size,
            })
        })
        .collect();
    found.sort_by_key(|b| b.taken);
    found
}

/// When the copy of the database in the data folder `data` was made,
/// `None` when there is none yet.
pub fn copied(data: &Path) -> Result<Option<u64>> {
    match fs::metadata(data.join(COPY)) {
        Ok(m) => Ok(Some(m.modified()?.duration_since(UNIX_EPOCH)?.as_secs())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("reading the copy of the database"),
    }
}

/// The data folder as a `.tar.gz`: the copy of the database under the
/// name Vaultwarden looks for, and the files beside it. An attachment
/// deleted while this reads is left out: the copy is older, and at worst
/// names a file that's gone.
pub fn pack(data: &Path) -> Result<Vec<u8>> {
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let db = fs::read(data.join(COPY)).context("reading the copy of the database")?;
    if !db.starts_with(b"SQLite format 3\0") {
        bail!("{COPY} isn't an SQLite database");
    }
    add(&mut tar, DB, &db)?;
    for name in FILES {
        match fs::read(data.join(name)) {
            Ok(bytes) => add(&mut tar, name, &bytes)?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("reading {name}")),
        }
    }
    for folder in FOLDERS {
        add_folder(&mut tar, data, Path::new(folder))?;
    }
    Ok(tar.into_inner()?.finish()?)
}

type Archive = tar::Builder<GzEncoder<Vec<u8>>>;

fn add(tar: &mut Archive, name: &str, bytes: &[u8]) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    tar.append_data(&mut header, name, bytes)
        .with_context(|| format!("packing {name}"))
}

/// Adds the files under `folder` of `data`, which may not be there.
fn add_folder(tar: &mut Archive, data: &Path, folder: &Path) -> Result<()> {
    let entries = match fs::read_dir(data.join(folder)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", folder.display())),
    };
    for entry in entries {
        let entry = entry?;
        let name = folder.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            add_folder(tar, data, &name)?;
        } else if kind.is_file() {
            match fs::read(entry.path()) {
                Ok(bytes) => add(tar, &name.to_string_lossy(), &bytes)?,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("reading {}", name.display())),
            }
        }
    }
    Ok(())
}

/// Unpacks what [`pack`] made into `dir`, a data folder Vaultwarden starts
/// on.
pub fn unpack(archive: &[u8], dir: &Path) -> Result<()> {
    tar::Archive::new(GzDecoder::new(archive))
        .unpack(dir)
        .context("unpacking the backup")?;
    if !dir.join(DB).is_file() {
        bail!("the backup has no {DB}");
    }
    Ok(())
}

/// A new key pair, the private key and the public one: age's post-quantum
/// kind (ML-KEM-768 with X25519), as a backup copied today shouldn't open
/// in twenty years either.
pub fn generate() -> (SecretString, String) {
    let identity = age::pq::Identity::generate();
    (identity.to_string(), identity.to_public().to_string())
}

/// The public key of the private key `key`.
pub fn public(key: &str) -> Result<String> {
    Ok(identity(key)?.to_public().to_string())
}

fn identity(key: &str) -> Result<age::pq::Identity> {
    // The error says nothing of the key itself.
    age::pq::Identity::from_str(key.trim()).map_err(|e| anyhow!("the private key: {e}"))
}

/// `plain`, encrypted to the public key `recipient`.
pub fn seal(plain: &[u8], recipient: &str) -> Result<Vec<u8>> {
    let recipient = age::pq::Recipient::from_str(recipient.trim())
        .map_err(|e| anyhow!("the public key: {e}"))?;
    age::encrypt(&recipient, plain).context("encrypting the backup")
}

/// What [`seal`] encrypted, opened with the private key `key`.
pub fn open(sealed: &[u8], key: &str) -> Result<Vec<u8>> {
    age::decrypt(&identity(key)?, sealed).context("opening the backup with the private key")
}

/// The private key `key` as a file only `passphrase` opens (`age -d FILE`
/// asks for it), to keep off this machine.
pub fn locked(key: &SecretString, passphrase: SecretString) -> Result<Vec<u8>> {
    let text = format!("{}\n", key.expose_secret());
    age::encrypt(&age::scrypt::Recipient::new(passphrase), text.as_bytes())
        .context("locking the private key")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SQLITE: &[u8] = b"SQLite format 3\0and the rest";

    fn data() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::create_dir_all(d.join("outbox")).unwrap();
        fs::create_dir_all(d.join("attachments/item")).unwrap();
        fs::write(d.join(COPY), SQLITE).unwrap();
        fs::write(d.join("db.sqlite3"), "the live one, never read").unwrap();
        fs::write(d.join("db.sqlite3-wal"), "nor this").unwrap();
        fs::write(d.join("rsa_key.pem"), "a key").unwrap();
        fs::write(d.join("attachments/item/file"), [0u8, 159, 146, 150]).unwrap();
        dir
    }

    #[test]
    fn a_backup_comes_back_as_a_data_folder() {
        let (key, public_key) = generate();
        let from = data();
        let sealed = seal(&pack(from.path()).unwrap(), &public_key).unwrap();
        assert!(!sealed.windows(6).any(|w| w == b"SQLite"));

        let to = tempfile::tempdir().unwrap();
        unpack(&open(&sealed, key.expose_secret()).unwrap(), to.path()).unwrap();
        // The copy, not the live database, and nothing of its log.
        assert_eq!(fs::read(to.path().join("db.sqlite3")).unwrap(), SQLITE);
        assert!(!to.path().join("db.sqlite3-wal").exists());
        assert_eq!(fs::read(to.path().join("rsa_key.pem")).unwrap(), b"a key");
        assert_eq!(
            fs::read(to.path().join("attachments/item/file")).unwrap(),
            [0u8, 159, 146, 150]
        );
    }

    #[test]
    fn another_key_opens_nothing() {
        let (_, public_key) = generate();
        let (other, _) = generate();
        let sealed = seal(b"x", &public_key).unwrap();
        assert!(open(&sealed, other.expose_secret()).is_err());
    }

    #[test]
    fn the_private_key_says_its_public_one() {
        let (key, public_key) = generate();
        assert_eq!(public(key.expose_secret()).unwrap(), public_key);
        assert!(public("not a key").is_err());
    }

    #[test]
    fn no_backup_of_what_is_no_database() {
        let dir = data();
        fs::write(dir.path().join(COPY), "half a file").unwrap();
        assert!(pack(dir.path()).is_err());
        fs::remove_file(dir.path().join(COPY)).unwrap();
        assert_eq!(copied(dir.path()).unwrap(), None);
        assert!(pack(dir.path()).is_err());
    }

    #[test]
    fn the_backups_oldest_first() {
        let objects = [
            (key(200), 5),
            ("uz-write-probe".to_string(), 0),
            (key(100), 4),
        ];
        let found = backups(&objects);
        assert_eq!(
            found.iter().map(|b| b.taken).collect::<Vec<_>>(),
            [100, 200]
        );
        assert_eq!(found[1].key, "vault-200.tar.gz.age");
    }

    #[test]
    fn its_bucket_is_beside_etcds() {
        let b = default_bucket("core");
        assert_eq!((b.bucket.as_str(), b.keep_days), ("core-vault", 7));
        assert_eq!(b.service, Bucket::default_for("core").service);
        assert_eq!(b.reader(), "core-vault-read");
        assert!(path(Path::new("/h"), "core").ends_with("kube/core/vault.yaml"));
    }

    #[test]
    fn the_secret_has_what_the_container_reads_and_no_private_key() {
        let keys = Keys {
            access_key: "a".into(),
            secret_key: "s".into(),
        };
        let s = secret("vaultwarden", &default_bucket("core"), &keys, "age1x");
        let data = s["stringData"].as_object().unwrap();
        let mut have: Vec<&str> = data.keys().map(String::as_str).collect();
        let mut want: Vec<&str> = FIELDS.iter().map(|(k, _)| *k).collect();
        have.sort_unstable();
        want.sort_unstable();
        assert_eq!(have, want);
        assert!(!s.to_string().contains("AGE-SECRET-KEY"));
    }
}
