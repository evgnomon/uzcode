// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! One round: the vault and the cluster read, the difference written, and
//! what uses a changed Secret restarted.

use crate::plan::{Data, Found, Place, Plan, plan};
use anyhow::{Context, Result};
use k8s_openapi::ByteString;
use k8s_openapi::api::apps::v1::{DaemonSet, Deployment, StatefulSet};
use k8s_openapi::api::core::v1::{Namespace, PodSpec, Secret};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, ListParams, Patch, PatchParams, PostParams};
use kube::{Client, ResourceExt};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uz::bitwarden::Vault;
use uz::kube::roles::vault_sync::{MANAGED_BY, MANAGER, OPT_IN, PENDING};
use zeroize::Zeroizing;

/// The annotation a restart changes on a workload's pods.
const RESTARTED: &str = "uzcode.ai/vault-sync-restart";

/// How a round went.
#[derive(Default)]
pub struct Report {
    /// The Secrets that are as the vault says, once it's done.
    pub synced: usize,
    pub problems: Vec<String>,
    /// What it did, for the log: names only.
    pub done: Vec<String>,
}

/// The namespaces that take Secrets from the vault.
async fn opted_in(client: &Client) -> Result<BTreeSet<String>> {
    let labelled = ListParams::default().labels(&format!("{OPT_IN}=true"));
    let found = Api::<Namespace>::all(client.clone())
        .list(&labelled)
        .await
        .context("listing the namespaces")?;
    Ok(found.iter().map(ResourceExt::name_any).collect())
}

fn read(secret: Secret) -> Found {
    let label = |k: &str| secret.metadata.labels.as_ref()?.get(k).cloned();
    let noted = |k: &str| secret.metadata.annotations.as_ref()?.get(k).cloned();
    Found {
        ours: label(MANAGED_BY).as_deref() == Some(MANAGER),
        pending: noted(PENDING).is_some(),
        data: secret
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v.0)))
            .collect(),
    }
}

async fn secrets(
    client: &Client,
    namespaces: &BTreeSet<String>,
    problems: &mut Vec<String>,
) -> (BTreeSet<String>, BTreeMap<Place, Found>) {
    let mut open = BTreeSet::new();
    let mut found = BTreeMap::new();
    for ns in namespaces {
        // One namespace that can't be read doesn't hold up the others.
        match Api::<Secret>::namespaced(client.clone(), ns)
            .list(&ListParams::default())
            .await
        {
            Ok(list) => {
                open.insert(ns.clone());
                for secret in list {
                    found.insert((ns.clone(), secret.name_any()), read(secret));
                }
            }
            Err(e) => problems.push(format!("{ns}: its Secrets can't be read: {e}")),
        }
    }
    (open, found)
}

/// A Secret as the vault says, marked as waiting for its restarts: should
/// vault-sync stop halfway, the next round still does them.
fn secret(place: &Place, data: &Data) -> Secret {
    Secret {
        metadata: ObjectMeta {
            name: Some(place.1.clone()),
            namespace: Some(place.0.clone()),
            labels: Some(BTreeMap::from([(MANAGED_BY.into(), MANAGER.into())])),
            annotations: Some(BTreeMap::from([(PENDING.into(), "true".into())])),
            ..Default::default()
        },
        data: Some(
            data.iter()
                .map(|(k, v)| (k.clone(), ByteString(v.to_vec())))
                .collect(),
        ),
        ..Default::default()
    }
}

/// The patch that makes a Secret's data `data` and nothing else: a key
/// that left the item goes.
fn change(before: &Data, data: &Data) -> Value {
    let mut keys = serde_json::Map::new();
    for gone in before.keys().filter(|k| !data.contains_key(*k)) {
        keys.insert(gone.clone(), Value::Null);
    }
    for (key, value) in data {
        keys.insert(key.clone(), json!(ByteString(value.to_vec())));
    }
    json!({"metadata": {"annotations": {PENDING: "true"}}, "data": keys})
}

/// Whether a pod reads the Secret `name`: its environment, or a volume.
/// One it only pulls its image with takes effect without a restart.
fn uses(pod: &PodSpec, name: &str) -> bool {
    let containers = pod
        .containers
        .iter()
        .chain(pod.init_containers.iter().flatten());
    let in_env = |c: &k8s_openapi::api::core::v1::Container| {
        let one = c.env.iter().flatten().any(|e| {
            e.value_from
                .as_ref()
                .and_then(|v| v.secret_key_ref.as_ref())
                .is_some_and(|r| r.name == name)
        });
        let all = c
            .env_from
            .iter()
            .flatten()
            .any(|e| e.secret_ref.as_ref().is_some_and(|r| r.name == name));
        one || all
    };
    let in_volume = pod.volumes.iter().flatten().any(|v| {
        let whole = v
            .secret
            .as_ref()
            .is_some_and(|s| s.secret_name.as_deref() == Some(name));
        let part = v.projected.as_ref().is_some_and(|p| {
            p.sources
                .iter()
                .flatten()
                .any(|s| s.secret.as_ref().is_some_and(|s| s.name == name))
        });
        whole || part
    });
    in_volume || containers.into_iter().any(in_env)
}

/// Restarts, a pod at a time as each rolls out, what in the Secret's
/// namespace uses it: their names.
async fn restart(client: &Client, (ns, name): &Place) -> Result<Vec<String>> {
    // The time of the restart, from the Secret's own version: the same for
    // a round that has to do it again.
    let version = Api::<Secret>::namespaced(client.clone(), ns)
        .get_metadata(name)
        .await?
        .resource_version()
        .unwrap_or_default();
    let patch = Patch::Strategic(json!({"spec": {"template": {"metadata": {"annotations": {
        RESTARTED: format!("{name}.{version}"),
    }}}}}));
    let all = ListParams::default();
    let params = PatchParams::default();
    let mut done = Vec::new();
    macro_rules! restart {
        ($kind:ty, $label:literal) => {
            let api = Api::<$kind>::namespaced(client.clone(), ns);
            for w in api.list(&all).await? {
                let pod = w.spec.as_ref().and_then(|s| pod_of(&s.template));
                if pod.is_some_and(|p| uses(p, name)) {
                    api.patch(&w.name_any(), &params, &patch).await?;
                    done.push(format!(concat!($label, "/{}"), w.name_any()));
                }
            }
        };
    }
    restart!(Deployment, "deployment");
    restart!(StatefulSet, "statefulset");
    restart!(DaemonSet, "daemonset");
    let settled = json!({"metadata": {"annotations": {PENDING: null}}});
    Api::<Secret>::namespaced(client.clone(), ns)
        .patch(name, &params, &Patch::Merge(settled))
        .await?;
    Ok(done)
}

fn pod_of(template: &k8s_openapi::api::core::v1::PodTemplateSpec) -> Option<&PodSpec> {
    template.spec.as_ref()
}

/// Writes one Secret, and restarts what uses it.
async fn write(
    client: &Client,
    place: &Place,
    data: Option<(&Data, Option<&Found>)>,
) -> Result<String> {
    let api = Api::<Secret>::namespaced(client.clone(), &place.0);
    let what = match data {
        Some((data, None)) => {
            // `create`, so one somebody made meanwhile isn't overwritten.
            api.create(&PostParams::default(), &secret(place, data))
                .await?;
            "made"
        }
        Some((data, Some(before))) => {
            let patch = Patch::Merge(change(&before.data, data));
            api.patch(&place.1, &PatchParams::default(), &patch).await?;
            "changed"
        }
        None => "changed before",
    };
    let restarted = restart(client, place)
        .await
        .context("restarting what uses it")?;
    let restarted = if restarted.is_empty() {
        "nothing uses it yet".to_string()
    } else {
        format!("restarted {}", restarted.join(", "))
    };
    Ok(format!("{}/{} {what}; {restarted}", place.0, place.1))
}

/// One round, on what's in the vault now.
pub async fn round(client: &Client, vault: &Vault) -> Result<Report> {
    let mut report = Report::default();
    let namespaces = opted_in(client).await?;
    let (open, found) = secrets(client, &namespaces, &mut report.problems).await;
    let Plan {
        create,
        update,
        restart,
        same,
        problems,
    } = plan(vault, &open, &found);
    report.synced = same;
    report.problems.extend(problems);
    let work = create
        .iter()
        .map(|(p, d)| (p, Some((d, None))))
        .chain(update.iter().map(|(p, d)| (p, Some((d, found.get(p))))))
        .chain(restart.iter().map(|p| (p, None)));
    for (place, data) in work {
        match write(client, place, data).await {
            Ok(line) => {
                report.synced += 1;
                report.done.push(line);
            }
            Err(e) => report
                .problems
                .push(format!("{}/{}: {e:#}", place.0, place.1)),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(spec: Value) -> PodSpec {
        serde_json::from_value(spec).unwrap()
    }

    #[test]
    fn a_pod_uses_a_secret_in_its_environment_or_a_volume() {
        for spec in [
            json!({"containers": [{"name": "a", "envFrom": [{"secretRef": {"name": "s"}}]}]}),
            json!({"containers": [{"name": "a", "env": [{"name": "X", "valueFrom": {
                "secretKeyRef": {"name": "s", "key": "k"}}}]}]}),
            json!({"containers": [], "initContainers": [{"name": "a", "envFrom": [
                {"secretRef": {"name": "s"}}]}]}),
            json!({"containers": [], "volumes": [{"name": "v", "secret": {"secretName": "s"}}]}),
            json!({"containers": [], "volumes": [{"name": "v", "projected": {"sources": [
                {"secret": {"name": "s"}}]}}]}),
        ] {
            assert!(uses(&pod(spec.clone()), "s"), "{spec}");
            assert!(!uses(&pod(spec), "other"));
        }
        let pulls = json!({"containers": [], "imagePullSecrets": [{"name": "s"}]});
        assert!(!uses(&pod(pulls), "s"));
    }

    #[test]
    fn a_change_takes_out_the_keys_that_left_the_item() {
        let data = |pairs: &[(&str, &str)]| -> Data {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), Zeroizing::new(v.as_bytes().to_vec())))
                .collect()
        };
        let patch = change(&data(&[("a", "1"), ("b", "2")]), &data(&[("b", "3")]));
        assert_eq!(patch["data"], json!({"a": null, "b": "Mw=="}));
        assert_eq!(patch["metadata"]["annotations"][PENDING], "true");
    }
}
