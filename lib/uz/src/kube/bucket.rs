// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! A bucket outside the cluster for its backups, set up through UpCloud's
//! API: what `uz kube snapshot apply` (etcd's, #103) and `uz kube vault
//! apply` (Vaultwarden's, #262) share.
//!
//! Three users go with a [`Bucket`]: the one whose key is in the cluster
//! puts and lists and can't read or delete ([`write_only`] shows it), the
//! reader's key is only ever in the vault, and the setup user's key lives
//! for one run. The bucket keeps every version of what's written to it, and
//! its lifecycle expires them.

use super::snapshot::{Bucket, Keys};
use anyhow::{Context, Result, bail};
use cloud::object_storage as os;
use reqwest::{Method, StatusCode};
use serde_json::Value;
use std::future::Future;
use std::time::{Duration, Instant};

/// The empty object [`write_only`] puts, to show the cluster's key can't
/// read or delete it. It isn't named like a backup.
pub const PROBE: &str = super::snapshot::PROBE;

/// The bucket's S3 API, as `keys` see it.
pub fn store(bucket: &Bucket, keys: &Keys) -> Result<crate::fs::Store> {
    if bucket.endpoint.is_empty() {
        bail!("the bucket has no endpoint yet: `apply` writes it in");
    }
    Ok(
        crate::fs::Store::new(&bucket.endpoint, &keys.access_key, &keys.secret_key)
            .in_region(&bucket.region),
    )
}

/// What's in the bucket's folder: each object's key and size.
pub async fn objects(bucket: &Bucket, keys: &Keys) -> Result<Vec<(String, u64)>> {
    let prefix = if bucket.folder.is_empty() {
        String::new()
    } else {
        format!("{}/", bucket.folder.trim_matches('/'))
    };
    let listing = store(bucket, keys)?
        .list(&bucket.bucket, &prefix, true)
        .await
        .with_context(|| format!("listing the {} bucket", bucket.bucket))?;
    Ok(listing
        .objects
        .into_iter()
        .map(|o| (o.key, o.size))
        .collect())
}

/// Tries `f` until it works, for up to two minutes: a new key or policy
/// takes a while to reach the whole service.
pub async fn until_ok<T, F, Fut>(what: &str, f: F) -> Result<T>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let started = Instant::now();
    loop {
        match f().await {
            Ok(v) => return Ok(v),
            Err(e) if started.elapsed() < Duration::from_secs(120) => {
                eprintln!("waiting for {what} ({e:#})");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
            Err(e) => return Err(e).with_context(|| format!("{what} doesn't work")),
        }
    }
}

/// The object storage service of the account that `bucket` names, made when
/// it isn't there, once it runs and has an endpoint.
pub async fn service(creds: &Value, bucket: &Bucket) -> Result<os::Service> {
    let mut service = match os::find_service(creds, &bucket.service).await? {
        Some(s) => s,
        None => {
            println!(
                "making the {} object storage in {}...",
                bucket.service, bucket.region
            );
            os::create_service(creds, &bucket.service, &bucket.region).await?
        }
    };
    let started = Instant::now();
    while service.state != "running" || service.endpoint.is_none() {
        if started.elapsed() > Duration::from_secs(900) {
            bail!(
                "the {} object storage is still {:?} after 15 minutes",
                service.name,
                service.state
            );
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
        service = os::service(creds, &service.uuid).await?;
    }
    if service.region != bucket.region {
        bail!(
            "the {} object storage is in {}, and the bucket's file says {}",
            service.name,
            service.region,
            bucket.region
        );
    }
    Ok(service)
}

/// A bucket's place in the account: whose API calls set it up, and what
/// its users' inline policy is called.
pub struct Setup<'a> {
    pub creds: &'a Value,
    /// The service's id.
    pub uuid: &'a str,
    pub bucket: &'a Bucket,
    /// The name of the users' inline policy, e.g. `etcd-snapshots`.
    pub policy: &'a str,
    users: Vec<os::User>,
}

impl<'a> Setup<'a> {
    /// Makes the bucket when it isn't there, and reads the service's users.
    pub async fn open(
        creds: &'a Value,
        uuid: &'a str,
        bucket: &'a Bucket,
        policy: &'a str,
    ) -> Result<Setup<'a>> {
        if !os::buckets(creds, uuid).await?.contains(&bucket.bucket) {
            os::create_bucket(creds, uuid, &bucket.bucket).await?;
            println!("made the bucket {}", bucket.bucket);
        }
        let users = os::users(creds, uuid).await?;
        Ok(Setup {
            creds,
            uuid,
            bucket,
            policy,
            users,
        })
    }

    /// The service's user `name`, made when it isn't there, with the
    /// inline policy `policy` in place of the one it had.
    async fn user_with(&self, name: &str, policy: &Value) -> Result<os::User> {
        let user = match self.users.iter().find(|u| u.username == name) {
            Some(u) => u.clone(),
            None => {
                os::create_user(self.creds, self.uuid, name).await?;
                println!("made the user {name}");
                os::User {
                    username: name.to_string(),
                    access_keys: Vec::new(),
                }
            }
        };
        os::put_user_policy(self.creds, self.uuid, name, self.policy, policy).await?;
        Ok(user)
    }

    /// The user whose key the cluster holds, and that key: the one of
    /// `known` the user has, else a new one.
    pub async fn writer(
        &self,
        known: impl IntoIterator<Item = Option<Keys>>,
    ) -> Result<(os::User, Keys)> {
        let name = self.bucket.user();
        let user = self
            .user_with(&name, &os::writer_policy(&self.bucket.bucket))
            .await?;
        let known = known
            .into_iter()
            .flatten()
            .find(|k| user.access_keys.contains(&k.access_key));
        let keys = match known {
            Some(k) => k,
            None => {
                let made = os::create_access_key(self.creds, self.uuid, &name).await?;
                println!("made a new access key for {name}");
                Keys {
                    access_key: made.id,
                    secret_key: made.secret,
                }
            }
        };
        Ok((user, keys))
    }

    /// Deletes `user`'s access keys but `keep`.
    pub async fn only(&self, user: &os::User, keep: &Keys) -> Result<()> {
        for old in user.access_keys.iter().filter(|id| **id != keep.access_key) {
            os::delete_access_key(self.creds, self.uuid, &user.username, old).await?;
            println!("deleted {}'s old access key {old}", user.username);
        }
        Ok(())
    }

    /// The read key: the one of `known` the reader has, else a new one,
    /// which `keep` puts in the vault, `field` there (never the cluster),
    /// or it is deleted again. The reader's other keys go.
    pub async fn reader(
        &self,
        known: impl IntoIterator<Item = Option<Keys>>,
        field: &str,
        keep: impl FnOnce(&Keys) -> Result<()>,
    ) -> Result<Keys> {
        let name = self.bucket.reader();
        let reader = self
            .user_with(&name, &os::reader_policy(&self.bucket.bucket))
            .await?;
        let known = known
            .into_iter()
            .flatten()
            .find(|k| reader.access_keys.contains(&k.access_key));
        let read = match known {
            Some(k) => k,
            None => {
                let made = os::create_access_key(self.creds, self.uuid, &name).await?;
                let k = Keys {
                    access_key: made.id,
                    secret_key: made.secret,
                };
                if let Err(e) = keep(&k) {
                    os::delete_access_key(self.creds, self.uuid, &name, &k.access_key).await?;
                    return Err(e).context(
                        "the new read key couldn't go in the vault, its one place outside the \
                         cluster, so it's deleted again",
                    );
                }
                println!(
                    "made a read key for restores: it's in the vault ({field}), not the cluster"
                );
                k
            }
        };
        until_ok("the read key", || objects(self.bucket, &read)).await?;
        self.only(&reader, &read).await?;
        Ok(read)
    }

    /// Has the bucket keep every version of what's written to it, and
    /// expire each object after keep_days and what was written over or
    /// deleted the same many days later, as the `read` key sees it.
    /// Changing that takes the setup user, with a key made for this and
    /// deleted after.
    pub async fn keep_versions(&self, read: &Keys) -> Result<()> {
        let bucket = self.bucket;
        let seen = store(bucket, read)?;
        let versioned = seen.versioning(&bucket.bucket).await? == "Enabled";
        let want = Some(bucket.keep_days);
        let lifecycle = seen.expiry(&bucket.bucket).await? == want
            && seen.noncurrent_expiry(&bucket.bucket).await? == want;
        let says = format!(
            "{}: keeps every version; what's in it expires after {} days, and what was written \
             over or deleted {} days later",
            bucket.bucket, bucket.keep_days, bucket.keep_days
        );
        if versioned && lifecycle {
            println!("{says}");
            return Ok(());
        }
        let name = bucket.setup_user();
        let setup = self
            .user_with(&name, &os::setup_policy(&bucket.bucket))
            .await?;
        // Keys an interrupted run left.
        for old in &setup.access_keys {
            os::delete_access_key(self.creds, self.uuid, &name, old).await?;
        }
        let made = os::create_access_key(self.creds, self.uuid, &name).await?;
        let admin = store(
            bucket,
            &Keys {
                access_key: made.id.clone(),
                secret_key: made.secret,
            },
        )?;
        let outcome = async {
            if !versioned {
                until_ok("the setup key", || admin.enable_versioning(&bucket.bucket)).await?;
            }
            until_ok("the setup key", || {
                admin.expire_versions_after(&bucket.bucket, bucket.keep_days)
            })
            .await
        }
        .await;
        os::delete_access_key(self.creds, self.uuid, &name, &made.id).await?;
        outcome?;
        println!("{says}");
        Ok(())
    }
}

/// Shows `whose` key puts and can't get or delete: it puts the empty
/// [`PROBE`] and tries both, until the policy has reached the whole
/// service.
pub async fn write_only(bucket: &Bucket, keys: &Keys, whose: &str) -> Result<()> {
    let s = store(bucket, keys)?;
    let started = Instant::now();
    loop {
        s.put(&bucket.bucket, PROBE, Vec::new())
            .await
            .with_context(|| format!("{whose} key can't put in the bucket"))?;
        let get = s.status_of(Method::GET, &bucket.bucket, PROBE).await?;
        let delete = s.status_of(Method::DELETE, &bucket.bucket, PROBE).await?;
        let denied = StatusCode::FORBIDDEN;
        if get == denied && delete == denied {
            println!("{whose} key puts, and can't get or delete (both HTTP 403)");
            return Ok(());
        }
        if started.elapsed() > Duration::from_secs(120) {
            bail!(
                "{whose} key still reads (HTTP {get}) or deletes (HTTP {delete}) what's in \
                 the bucket"
            );
        }
        eprintln!("waiting for {whose} policy (get: HTTP {get}, delete: HTTP {delete})");
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}
