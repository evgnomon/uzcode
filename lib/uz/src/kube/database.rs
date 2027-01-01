// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The databases' backups in object storage outside the cluster, behind
//! `uz kube database`: the console's and IAM's, which have what nothing
//! else has (who the users are, the work packages, who may do what). They
//! go the way the password vault's do ([`vault`](super::vault), #262).
//!
//! Every hour a pod beside each database ([`databases`]) dumps it
//! ([`DUMP`]) and notes how many rows each table had and a hash of them
//! ([`ROWS`]), from the same snapshot. That's encrypted to a public key and
//! put in the cluster's own bucket. The cluster's S3 key puts and lists
//! only, and the private key ([`KEY_FIELD`]) and the read key
//! ([`READ_FIELD`]) are in the owner's vault: whoever breaks into the
//! cluster can't read a backup, or delete one.
//!
//! A backup counts once it came back: `verify` restores one in a throwaway
//! container and compares every table with the notes ([`RESTORE`]), and
//! `restore` does the same on the live server, into a new database beside
//! the one in use.
//!
//! Nothing of this is in a file on one machine: the bucket's name follows
//! from the cluster's, and its address is asked of the provider.
//!
//! [`databases`]: super::roles::databases

use super::snapshot::{Bucket, Keys};
use super::uploads::{Backup, named};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::UNIX_EPOCH;

/// The Secret in each database's namespace its `backup` container reads:
/// the bucket, the key that writes to it and the public key.
pub const SECRET: &str = "database-backup";
/// Its keys, and the environment variables they are in the container.
pub const FIELDS: [(&str, &str); 6] = [
    ("endpoint", "UZ_DATABASE_S3_ENDPOINT"),
    ("region", "UZ_DATABASE_S3_REGION"),
    ("bucket", "UZ_DATABASE_S3_BUCKET"),
    ("access-key", "UZ_DATABASE_S3_ACCESS_KEY"),
    ("secret-key", "UZ_DATABASE_S3_SECRET_KEY"),
    ("recipient", "UZ_DATABASE_RECIPIENT"),
];
/// Where the keys are in the default store, each under `<context>`: the
/// cluster's S3 key, the read key and the private key that opens a backup.
pub const WRITE_FIELD: &str = "database_backup";
pub const READ_FIELD: &str = "database_backup_read";
pub const KEY_FIELD: &str = "database_backup_key";

/// Dumps a server's databases, with [`ROWS`] of each.
pub const DUMP: &str = include_str!("database/dump.sh");
/// A line for each table: its name, its rows and a hash of them.
pub const ROWS: &str = include_str!("database/rows.sql");
/// Restores a dump to a throwaway server and compares it with its notes.
pub const RESTORE: &str = include_str!("database/restore.sh");

/// The dump [`DUMP`] leaves in the folder both containers see.
const COPY: &str = "dump.tar";
const SUFFIX: &str = ".tar.age";

pub const METRICS_PORT: u16 = 9102;
pub const NEWEST_METRIC: &str = "uz_database_backup_newest_timestamp_seconds";
pub const SIZE_METRIC: &str = "uz_database_backup_newest_size_bytes";

/// How many days the bucket keeps a backup: something wrong in a database
/// can take longer to notice than a cluster that's down.
const KEEP_DAYS: u32 = 14;

/// The databases that are backed up: each a CloudNativePG `Cluster`, by
/// namespace and name.
pub const SERVERS: [(&str, &str); 2] = [
    (super::roles::console::NAMESPACE, super::roles::console::DB),
    (super::roles::iam::NAMESPACE, super::roles::iam::DB),
];

/// The namespace of the server `name`.
pub fn namespace(name: &str) -> Result<&'static str> {
    let found = SERVERS.iter().find(|(_, server)| *server == name);
    found.map(|(namespace, _)| *namespace).with_context(|| {
        let names = SERVERS.map(|(_, server)| server).join(", ");
        format!("there is no {name:?} here, only {names}")
    })
}

/// The bucket of a cluster's databases: beside etcd's, in the same service.
pub fn bucket(context: &str) -> Bucket {
    let etcd = Bucket::default_for(context);
    let cluster = etcd.bucket.trim_end_matches("-etcd").to_string();
    Bucket {
        bucket: format!("{cluster}-databases"),
        keep_days: KEEP_DAYS,
        ..etcd
    }
}

/// The [`SECRET`] Secret in `namespace`.
pub fn secret(namespace: &str, bucket: &Bucket, keys: &Keys, recipient: &str) -> Value {
    let mut secret = super::vault::secret(namespace, bucket, keys, recipient);
    secret["metadata"]["name"] = json!(SECRET);
    secret["metadata"]["labels"]["app.kubernetes.io/managed-by"] = json!("uz-kube-database");
    secret
}

/// What a backup of `server` is called, before and after when it was made.
pub fn around(server: &str) -> (String, &'static str) {
    (format!("{server}-"), SUFFIX)
}

/// The backups of `server` among a bucket listing's objects, oldest first.
pub fn backups(objects: &[(String, u64)], server: &str) -> Vec<Backup> {
    let (prefix, suffix) = around(server);
    named(objects, &prefix, suffix)
}

/// When the dump in `folder` was made, `None` when there is none yet.
pub fn copied(folder: &Path) -> Result<Option<u64>> {
    match fs::metadata(folder.join(COPY)) {
        Ok(m) => Ok(Some(m.modified()?.duration_since(UNIX_EPOCH)?.as_secs())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("reading the dump"),
    }
}

/// The dump in `folder`.
pub fn pack(folder: &Path) -> Result<Vec<u8>> {
    fs::read(folder.join(COPY)).context("reading the dump")
}

/// An opened backup, unpacked.
#[derive(Debug)]
pub struct Dump {
    /// The image of the server it was made with.
    pub image: String,
    /// The role that owns what's in it.
    pub owner: String,
    /// The databases in it.
    pub databases: Vec<String>,
}

/// Unpacks what [`pack`] read into `dir`.
pub fn unpack(tar: &[u8], dir: &Path) -> Result<Dump> {
    tar::Archive::new(tar)
        .unpack(dir)
        .context("unpacking the backup")?;
    let word = |name: &str| -> Result<String> {
        let text =
            fs::read_to_string(dir.join(name)).with_context(|| format!("the backup's {name}"))?;
        Ok(text.trim().to_string())
    };
    let mut databases = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some(database) = name.strip_suffix(".dump") {
            if !dir.join(format!("{database}.rows")).is_file() {
                bail!("the backup doesn't say which rows {database} had");
            }
            databases.push(database.to_string());
        }
    }
    databases.sort();
    if databases.is_empty() {
        bail!("the backup has no database in it");
    }
    Ok(Dump {
        image: word("image")?,
        owner: word("owner")?,
        databases,
    })
}

/// How many tables and rows the notes of [`ROWS`] count.
pub fn counted(rows: &str) -> (usize, u64) {
    let counts = rows
        .lines()
        .filter_map(|l| l.rsplit(' ').nth(1)?.parse::<u64>().ok());
    (rows.lines().count(), counts.sum())
}

/// Whether `name` may name a new database, as it is.
pub fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 64
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packed(files: &[(&str, &str)]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, text) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(text.len() as u64);
            header.set_mode(0o600);
            tar.append_data(&mut header, name, text.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap()
    }

    #[test]
    fn a_dump_says_what_is_in_it() {
        let dir = tempfile::tempdir().unwrap();
        let tar = packed(&[
            ("image", "postgres:17\n"),
            ("owner", "console\n"),
            ("console.dump", "x"),
            ("console.rows", ""),
            ("api.dump", "x"),
            ("api.rows", "public.t 2 abc"),
        ]);
        let dump = unpack(&tar, dir.path()).unwrap();
        assert_eq!(dump.databases, ["api", "console"]);
        assert_eq!(
            (dump.image.as_str(), dump.owner.as_str()),
            ("postgres:17", "console")
        );
    }

    #[test]
    fn a_dump_without_its_notes_is_no_backup() {
        for files in [
            &[("image", "i"), ("owner", "o")][..],
            &[("image", "i"), ("owner", "o"), ("api.dump", "x")],
            &[("api.dump", "x"), ("api.rows", "")],
        ] {
            let dir = tempfile::tempdir().unwrap();
            assert!(unpack(&packed(files), dir.path()).is_err(), "{files:?}");
        }
    }

    #[test]
    fn each_server_has_its_own_backups() {
        let objects: Vec<(String, u64)> = [
            "iam-db-200.tar.age",
            "console-db-300.tar.age",
            "iam-db-100.tar.age",
            "uz-write-probe",
        ]
        .map(|k| (k.to_string(), 1))
        .to_vec();
        let found = backups(&objects, "iam-db");
        assert_eq!(
            found.iter().map(|b| b.taken).collect::<Vec<_>>(),
            [100, 200]
        );
        assert_eq!(namespace("iam-db").unwrap(), "iam");
        assert!(namespace("forgejo").is_err());
    }

    #[test]
    fn rows_are_counted_whatever_a_table_is_called() {
        let rows = "public.\"Odd Name\" 3 45400a8c\npublic.t 5000 5539cc72\n";
        assert_eq!(counted(rows), (2, 5003));
        assert_eq!(counted(""), (0, 0));
    }

    #[test]
    fn the_bucket_is_beside_etcds_and_the_secret_has_no_private_key() {
        let b = bucket("core");
        assert_eq!((b.bucket.as_str(), b.keep_days), ("core-databases", 14));
        assert_eq!(b.reader(), "core-databases-read");
        let keys = Keys {
            access_key: "a".into(),
            secret_key: "s".into(),
        };
        let s = secret("iam", &b, &keys, "age1x");
        assert_eq!(s["metadata"]["name"], SECRET);
        for (field, _) in FIELDS {
            assert!(s["stringData"][field].is_string(), "{field}");
        }
        assert!(!s.to_string().contains("AGE-SECRET-KEY"));
    }

    #[test]
    fn a_new_database_has_a_plain_name() {
        assert!(plain("api_restored"));
        for name in ["", "Api", "a b", "x;drop", "-x", "1a", "a-b"] {
            assert!(!plain(name), "{name}");
        }
    }
}
