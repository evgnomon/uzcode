// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The cluster's part of the recovery kit (#156, [`uz::kube::kit`]): the
//! Lease holder reads the Secrets that only live here every [`EVERY`], and
//! when one of them changed since the last kit, or that's a day old, puts a
//! new one in the bucket outside the cluster, encrypted to public keys whose
//! private halves aren't here.
//!
//! Without `uz-autoscaler/recovery-kit` (`uz kube kit apply`) there's no
//! kit, and it does nothing.

use crate::lease::status;
use crate::metrics::Metrics;
use anyhow::{Context, Result};
use k8s_openapi::api::core::v1::Secret;
use kube::Api;
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uz::kube::groups::NAMESPACE;
use uz::kube::kit::{self, AGAIN_SECS, NEWEST_METRIC, Part, SECRETS, Settings};
use uz::kube::snapshot::Keys;

const EVERY: Duration = Duration::from_secs(60);

/// The last kit this copy put there.
struct Last {
    values: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    settings: Settings,
    made: u64,
}

/// Whether a new kit is due.
fn due(last: Option<&Last>, part: &Part, settings: &Settings) -> bool {
    last.is_none_or(|l| {
        l.values != part.values
            || l.settings != *settings
            || part.made.saturating_sub(l.made) >= AGAIN_SECS
    })
}

async fn secret(client: &kube::Client, namespace: &str, name: &str) -> Result<Option<Value>> {
    match Api::<Secret>::namespaced(client.clone(), namespace)
        .get(name)
        .await
    {
        Ok(s) => Ok(Some(serde_json::to_value(s)?)),
        Err(e) if status(&e) == Some(404) => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {namespace}/{name}")),
    }
}

async fn turn(client: &kube::Client, last: &mut Option<Last>) -> Result<()> {
    let Some(found) = secret(client, NAMESPACE, kit::SECRET).await? else {
        return Ok(());
    };
    let (settings, keys): (Settings, Keys) =
        kit::from_secret(&found).context("uz-autoscaler/recovery-kit")?;
    let mut part = Part {
        context: settings.bucket.bucket.trim_end_matches("-kit").to_string(),
        made: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        ..Default::default()
    };
    for (namespace, name) in SECRETS {
        let place = format!("{namespace}/{name}");
        // A cluster without a bastion has no bastion's keys.
        if let Some(found) = secret(client, namespace, name).await? {
            part.add_secret(&place, &found)?;
        }
    }
    if !due(last.as_ref(), &part, &settings) {
        return Ok(());
    }
    let sealed = kit::seal(&part, &settings.recipients)?;
    uz::kube::bucket::store(&settings.bucket, &keys)?
        .put(&settings.bucket.bucket, &kit::object(part.made), sealed)
        .await
        .context("putting the kit in its bucket")?;
    println!(
        "put a recovery kit of {} Secrets in {}",
        part.values.len(),
        settings.bucket.bucket
    );
    *last = Some(Last {
        values: part.values,
        settings,
        made: part.made,
    });
    Ok(())
}

/// Looks every [`EVERY`] for as long as the autoscaler runs.
pub async fn watch(client: kube::Client, leader: Arc<AtomicBool>, metrics: Arc<Metrics>) {
    let mut last = None;
    let mut said = String::new();
    loop {
        // One that lost the Lease starts over when it has it again: another
        // copy's kit may be newer than its last.
        if !leader.load(Ordering::SeqCst) {
            last = None;
        } else {
            match turn(&client, &mut last).await {
                Ok(()) => {
                    if let Some(l) = &last {
                        metrics.set(NEWEST_METRIC, &[], l.made as f64);
                    }
                    said.clear();
                }
                Err(e) => {
                    let e = format!("{e:#}");
                    if e != said {
                        eprintln!("uzcode-autoscaler: no recovery kit ({e})");
                        said = e;
                    }
                }
            }
        }
        tokio::time::sleep(EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_kit_is_due_when_something_changed_or_a_day_passed() {
        let settings = Settings {
            bucket: kit::default_bucket("core"),
            recipients: vec!["age1".into()],
        };
        let part = |token: &str, made: u64| {
            let mut p = Part {
                made,
                ..Default::default()
            };
            p.add_secret("a/b", &json!({"data": {"token": token}}))
                .unwrap();
            p
        };
        let last = Last {
            values: part("dG9r", 0).values,
            settings: settings.clone(),
            made: 1000,
        };
        assert!(due(None, &part("dG9r", 1000), &settings));
        assert!(!due(Some(&last), &part("dG9r", 1060), &settings));
        assert!(due(Some(&last), &part("bmV3", 1060), &settings));
        assert!(due(
            Some(&last),
            &part("dG9r", 1000 + AGAIN_SECS),
            &settings
        ));
        let other = Settings {
            recipients: vec!["age2".into()],
            ..settings
        };
        assert!(due(Some(&last), &part("dG9r", 1060), &other));
    }
}
