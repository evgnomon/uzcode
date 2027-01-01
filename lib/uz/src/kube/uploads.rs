// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What the containers that send backups out of the cluster share: the
//! password vault's ([`vault`](super::vault)) and the databases'
//! ([`database`](super::database)). Something beside them leaves a copy in
//! a folder; they encrypt each new one and put it in the bucket, and say on
//! `/metrics` how old the newest is.

use super::bucket;
use super::snapshot::{Bucket, Keys};
use super::vault::seal;
use anyhow::{Context, Result};
use axum::{Router, routing::get};
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// How often it looks for a new copy, and how long it waits after a backup
/// that failed.
const LOOK: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(60);

/// A backup in the bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    pub key: String,
    /// When what's in it was copied, in seconds since the epoch.
    pub taken: u64,
    pub size: u64,
}

/// The backups among a bucket listing's objects (`key`, `size`) that are
/// named `<prefix><taken><suffix>`, oldest first.
pub fn named(objects: &[(String, u64)], prefix: &str, suffix: &str) -> Vec<Backup> {
    let mut found: Vec<Backup> = objects
        .iter()
        .filter_map(|(key, size)| {
            let taken = key.strip_prefix(prefix)?.strip_suffix(suffix)?;
            Some(Backup {
                key: key.clone(),
                taken: taken.parse().ok()?,
                size: *size,
            })
        })
        .collect();
    found.sort_by_key(|b| b.taken);
    found
}

/// What's backed up, and how it's named in the bucket.
pub struct Source<'a> {
    /// When the newest copy was made, `None` while there is none.
    pub copied: &'a dyn Fn() -> Result<Option<u64>>,
    /// The copy as one file.
    pub pack: &'a dyn Fn() -> Result<Vec<u8>>,
    pub prefix: String,
    pub suffix: &'static str,
}

/// How its metrics are called.
pub struct Metrics {
    pub port: u16,
    /// What the backups are of, for the help text: `the vault`.
    pub of: String,
    /// The gauges of when the newest was made and of its size, with their
    /// labels: `{database="iam-db"}`.
    pub newest: &'static str,
    pub size: &'static str,
    pub labels: String,
}

/// When the newest backup's copy was made, and its size.
#[derive(Default)]
struct Newest {
    taken: AtomicU64,
    size: AtomicU64,
}

impl Newest {
    fn is(&self, taken: u64, size: u64) {
        self.taken.store(taken, Ordering::Relaxed);
        self.size.store(size, Ordering::Relaxed);
    }

    fn text(&self, m: &Metrics) -> String {
        let Metrics {
            of,
            newest,
            size,
            labels,
            ..
        } = m;
        format!(
            "# HELP {newest} When the newest backup of {of} outside the cluster was made\n\
             # TYPE {newest} gauge\n{newest}{labels} {}\n\
             # HELP {size} The size of the newest backup of {of}\n\
             # TYPE {size} gauge\n{size}{labels} {}\n",
            self.taken.load(Ordering::Relaxed),
            self.size.load(Ordering::Relaxed)
        )
    }
}

/// Uploads each new copy, encrypted to `recipient`, until it's told to
/// stop. The bucket itself says which copies are in it, so a restart
/// uploads nothing twice.
pub async fn run(
    bucket: &Bucket,
    keys: &Keys,
    recipient: &str,
    source: &Source<'_>,
    metrics: Metrics,
) -> Result<()> {
    let newest = Arc::new(Newest::default());
    let shown = newest.clone();
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", metrics.port)).await?;
    let metrics = Arc::new(metrics);
    let app = Router::new().route(
        "/metrics",
        get(move || {
            let (shown, metrics) = (shown.clone(), metrics.clone());
            async move { shown.text(&metrics) }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });

    let work = async {
        let mut known = false;
        loop {
            let wait = match turn(bucket, keys, recipient, source, &newest, &mut known).await {
                Ok(()) => LOOK,
                Err(e) => {
                    eprintln!("no backup: {e:#}; trying again in {}s", RETRY.as_secs());
                    RETRY
                }
            };
            tokio::time::sleep(wait).await;
        }
    };
    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        () = work => {}
        _ = stop.recv() => {}
    }
    Ok(())
}

async fn turn(
    bucket: &Bucket,
    keys: &Keys,
    recipient: &str,
    source: &Source<'_>,
    newest: &Newest,
    known: &mut bool,
) -> Result<()> {
    if !*known {
        let objects = bucket::objects(bucket, keys).await?;
        if let Some(b) = named(&objects, &source.prefix, source.suffix).last() {
            newest.is(b.taken, b.size);
        }
        *known = true;
    }
    let Some(taken) = (source.copied)()? else {
        return Ok(());
    };
    if taken <= newest.taken.load(Ordering::Relaxed) {
        return Ok(());
    }
    let sealed = seal(&(source.pack)()?, recipient)?;
    let key = format!("{}{taken}{}", source.prefix, source.suffix);
    let size = sealed.len() as u64;
    bucket::store(bucket, keys)?
        .put(&bucket.bucket, &key, sealed)
        .await?;
    newest.is(taken, size);
    println!("put {key} ({})", crate::fs::human(size));
    Ok(())
}

/// The bucket and the keys a container has in its environment: endpoint,
/// region, bucket, access key, secret key and public key, under `names`.
pub fn from_env(names: [&str; 6]) -> Result<(Bucket, Keys, String)> {
    let env = |name: &str| {
        std::env::var(name)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .with_context(|| format!("{name} is not set"))
    };
    let [endpoint, region, bucket, access_key, secret_key, recipient] = names.map(env);
    Ok((
        Bucket {
            endpoint: endpoint?,
            region: region?,
            bucket: bucket?,
            ..Bucket::default_for("")
        },
        Keys {
            access_key: access_key?,
            secret_key: secret_key?,
        },
        recipient?,
    ))
}

/// The default store, where the keys are kept.
pub fn store() -> Result<crate::secret::Store> {
    crate::secret::Store::open("")
}

/// What the default store has under `<field>.<context>`.
pub fn kept(field: &str, context: &str) -> Result<Option<Value>> {
    let store = store()?;
    if !store.exists() {
        return Ok(None);
    }
    let all = store.get()?;
    Ok(crate::secret::field(&all, &format!("{field}.{context}")).cloned())
}

pub fn kept_keys(field: &str, context: &str) -> Result<Option<Keys>> {
    Ok(kept(field, context)?.as_ref().and_then(Keys::from_vault))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_say_when_the_newest_was_made() {
        let m = |labels: &str| Metrics {
            port: 0,
            of: "the vault".into(),
            newest: "n",
            size: "s",
            labels: labels.into(),
        };
        let n = Newest::default();
        assert!(n.text(&m("")).contains("\nn 0\n"));
        n.is(1_798_545_603, 42);
        assert!(n.text(&m("")).contains("\nn 1798545603\n"));
        let text = n.text(&m("{database=\"iam-db\"}"));
        assert!(text.contains("\ns{database=\"iam-db\"} 42\n"), "{text}");
    }

    #[test]
    fn a_backup_is_known_by_its_name() {
        let objects: Vec<(String, u64)> = [
            "iam-db-200.x",
            "iam-db-100.x",
            "console-db-300.x",
            "iam-db-x.x",
        ]
        .map(|k| (k.to_string(), 1))
        .to_vec();
        let found = named(&objects, "iam-db-", ".x");
        assert_eq!(
            found.iter().map(|b| b.taken).collect::<Vec<_>>(),
            [100, 200]
        );
    }
}
