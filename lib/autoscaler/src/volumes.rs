// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Leftover volumes (#18): every [`EVERY`], the Lease holder lists each
//! provider's volumes and deletes the ones left over, as
//! [`cloud::leftover`] judges them (attached to no server, named by no PV
//! of this cluster, not protected, ready, over an hour old), once it has
//! seen each one left over for [`GRACE_SECS`] in a row. A volume that's
//! only between two pods, or between its CSI driver making it and its PV,
//! is named or attached again long before that.
//!
//! Without this cluster's PVs nothing is deleted; a provider that can't be
//! listed starts its count again. Each deletion is said on the log, with
//! the volume's name, id, size, location, age and labels, and counted on
//! `/metrics`. `uz vm volumes` shows the same from a terminal.
//!
//! It takes every volume of the account for this cluster's. With another
//! cluster in the same account, run it with `--no-volume-sweep`.

use crate::metrics::Metrics;
use anyhow::{Context, Result};
use cloud::leftover::{self, judge};
use k8s_openapi::api::core::v1::Secret;
use kube::Api;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use uz::kube::groups::{NAMESPACE, TOKENS};

/// How often to look.
const EVERY: Duration = Duration::from_secs(600);
/// How long a volume is seen left over, in a row, before it's deleted.
pub const GRACE_SECS: i64 = leftover::MIN_AGE_SECS;

const LEFTOVERS: &str = "uz_autoscaler_leftover_volumes";
const LEFTOVER_GB: &str = "uz_autoscaler_leftover_volumes_gb";
const DELETED: &str = "uz_autoscaler_volumes_deleted_total";

/// When each volume (by id) was first seen left over, in one provider.
type Seen = BTreeMap<String, i64>;

/// Takes this round's leftovers into `seen` (dropping the ones no longer
/// left over), and returns the ones left over for [`GRACE_SECS`] in a row.
pub fn due(seen: &mut Seen, leftovers: &[String], now: i64) -> Vec<String> {
    seen.retain(|id, _| leftovers.contains(id));
    leftovers
        .iter()
        .filter(|id| now - *seen.entry((*id).clone()).or_insert(now) >= GRACE_SECS)
        .cloned()
        .collect()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Looks every [`EVERY`] for as long as the autoscaler runs; acts only
/// while `leader`.
pub async fn sweep(client: kube::Client, leader: Arc<AtomicBool>, metrics: Arc<Metrics>) {
    let mut seen: BTreeMap<String, Seen> = BTreeMap::new();
    let mut said = String::new();
    loop {
        tokio::time::sleep(EVERY).await;
        if !leader.load(Ordering::SeqCst) {
            // The next holder counts afresh, and so does this one.
            seen.clear();
            continue;
        }
        match round(&client, &leader, &metrics, &mut seen).await {
            Ok(()) => said.clear(),
            Err(e) => {
                seen.clear();
                let e = format!("{e:#}");
                if e != said {
                    eprintln!("uzcode-autoscaler: leftover volumes: {e}");
                    said = e;
                }
            }
        }
    }
}

async fn round(
    client: &kube::Client,
    leader: &AtomicBool,
    metrics: &Metrics,
    seen: &mut BTreeMap<String, Seen>,
) -> Result<()> {
    let secret: Secret = Api::namespaced(client.clone(), NAMESPACE)
        .get(TOKENS)
        .await
        .with_context(|| format!("reading {NAMESPACE}/{TOKENS}"))?;
    let tokens: BTreeMap<String, Value> = secret
        .data
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(k, v)| Some((k, serde_json::from_slice(&v.0).ok()?)))
        .collect();
    let request = http::Request::get("/api/v1/persistentvolumes").body(Vec::new())?;
    let pvs: Value = client
        .request(request)
        .await
        .context("listing the PersistentVolumes")?;
    if !pvs["items"].is_array() {
        anyhow::bail!("the PersistentVolumes came back without items");
    }
    let named = leftover::named_by(&pvs);
    seen.retain(|p, _| tokens.contains_key(p));
    for (name, credentials) in &tokens {
        let Ok(provider) = cloud::Provider::parse(name) else {
            continue;
        };
        let volumes = match provider.list_volumes(credentials).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("uzcode-autoscaler: leftover volumes: listing {name}'s: {e}");
                seen.remove(name);
                continue;
            }
        };
        let now = now();
        let leftovers: Vec<&cloud::Volume> = volumes
            .iter()
            .filter(|v| judge(v, &named, now).is_leftover())
            .collect();
        let labels = [("provider", name.as_str())];
        metrics.set(LEFTOVERS, &labels, leftovers.len() as f64);
        let gb: u64 = leftovers.iter().map(|v| v.size_gb).sum();
        metrics.set(LEFTOVER_GB, &labels, gb as f64);
        let ids: Vec<String> = leftovers.iter().map(|v| v.id.clone()).collect();
        let due = due(seen.entry(name.clone()).or_default(), &ids, now);
        for volume in leftovers.iter().filter(|v| due.contains(&v.id)) {
            if !leader.load(Ordering::SeqCst) {
                return Ok(());
            }
            let what = format!(
                "{} ({}, {} GB, {}, {} old, {})",
                volume.name,
                volume.id,
                volume.size_gb,
                volume.location,
                leftover::age_secs(volume, now).map_or_else(|| "?".into(), leftover::age_text),
                leftover::labels_text(volume),
            );
            match provider.delete_volume(credentials, &volume.id).await {
                Ok(()) => {
                    println!(
                        "uzcode-autoscaler: deleted {name} volume {what}: attached to no server \
                         and named by no PV for an hour"
                    );
                    metrics.add(DELETED, &labels);
                    if let Some(s) = seen.get_mut(name) {
                        s.remove(&volume.id);
                    }
                }
                Err(e) => eprintln!("uzcode-autoscaler: deleting {name} volume {what}: {e}"),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_goes_only_after_an_hour_left_over_in_a_row() {
        let mut seen = Seen::new();
        let ids = |s: &[&str]| s.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(due(&mut seen, &ids(&["a", "b"]), 1_000).is_empty());
        assert!(due(&mut seen, &ids(&["a", "b"]), 1_000 + GRACE_SECS - 1).is_empty());
        // b was named or attached again for a round: it starts over.
        assert_eq!(
            due(&mut seen, &ids(&["a"]), 1_000 + GRACE_SECS),
            ids(&["a"])
        );
        assert!(due(&mut seen, &ids(&["a", "b"]), 1_000 + GRACE_SECS + 1).len() == 1);
        assert_eq!(
            due(&mut seen, &ids(&["b"]), 1_000 + 2 * GRACE_SECS + 1),
            ids(&["b"])
        );
        assert!(!seen.contains_key("a"));
    }
}
