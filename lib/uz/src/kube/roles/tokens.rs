// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `tokens`: no pod holds a service account token unless it talks to the
//! API server (#23, milestone "No pod holds more than it needs"). A pod
//! broken into then has no API credentials to climb with.
//!
//! Each role gives its pods `automountServiceAccountToken: false`, and its
//! namespaces' `default` ServiceAccount the same ([`no_token_account`]), so
//! a pod a chart or someone else starts there gets none either. Only those
//! on [`MAY_MOUNT`] keep theirs, each with why.
//!
//! * `tokens/check`: every running pod in the namespaces the roles look
//!   after ([`CHECKED`]) holds no token the API server takes, or is on
//!   [`MAY_MOUNT`]. It changes nothing, so `uz kube sync -C -t tokens`
//!   says what's off. Pods in other namespaces (your own apps) are named
//!   in a note, not failed.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::kube::cluster::Cluster;
use crate::kube::get_json;
use crate::kube::roles::static_site::Found;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;

/// The audiences the API server takes a token for: k3s's own and the
/// default one. A projected token for none is for the API server too.
pub const API_AUDIENCES: [&str; 2] = ["https://kubernetes.default.svc.cluster.local", "k3s"];

/// Who may hold an API token: a namespace, and its workload (`Kind/name`
/// of the pod's owner, a Deployment for a ReplicaSet's pods) or `None`
/// for every pod in it, and what it does with the API.
pub const MAY_MOUNT: [(&str, Option<&str>, &str); 16] = [
    (
        "kube-system",
        Some("Deployment/coredns"),
        "k3s's DNS: watches the Services it answers for",
    ),
    (
        "kube-system",
        Some("Deployment/metrics-server"),
        "k3s's: serves the nodes' and pods' metrics through the API",
    ),
    (
        "kube-system",
        Some("Deployment/local-path-provisioner"),
        "k3s's: makes the local-path class's volumes",
    ),
    (
        "kube-system",
        Some("Deployment/traefik"),
        "k3s's ingress, on a cluster that still runs it: watches the Ingresses",
    ),
    (
        "kube-system",
        Some("Deployment/hcloud-csi-controller"),
        "its sidecars make, attach and grow the volumes the claims ask for",
    ),
    (
        "cert-manager",
        None,
        "makes the certificates: watches Certificates and Gateways, writes their Secrets",
    ),
    (
        "envoy-gateway-system",
        Some("Deployment/envoy-gateway"),
        "the edge's controller: turns Gateways and routes into the Envoys' config",
    ),
    (
        "cnpg-system",
        Some("Deployment/cnpg-cloudnative-pg"),
        "the database operator: runs the databases' pods and volumes",
    ),
    (
        "console",
        Some("Cluster/console-db"),
        "CloudNativePG's instance manager reads its Cluster and reports its state",
    ),
    (
        "iam",
        Some("Cluster/iam-db"),
        "CloudNativePG's instance manager reads its Cluster and reports its state",
    ),
    (
        "obs",
        Some("Deployment/kube-state-metrics"),
        "watches every object of the cluster to say what state it's in",
    ),
    (
        "obs",
        Some("Deployment/vmsingle"),
        "finds what to scrape with Kubernetes service discovery",
    ),
    (
        "obs-agents",
        Some("DaemonSet/vl-collector"),
        "adds each log line's pod, namespace and labels from the API",
    ),
    (
        "uz-autoscaler",
        Some("DaemonSet/uz-autoscaler"),
        "watches pods and nodes, and replaces nodes",
    ),
    (
        "ci-system",
        Some("Deployment/uz-ci"),
        "starts and cleans up the CI jobs' pods",
    ),
    (
        "vault-sync",
        Some("Deployment/vault-sync"),
        "writes the vault's items into Secrets, and restarts what uses them",
    ),
];

/// The namespaces the roles look after, which [`check`] fails on.
pub const CHECKED: [&str; 20] = [
    "kube-system",
    "cert-manager",
    "envoy-gateway-system",
    "cnpg-system",
    "console",
    "iam",
    "clusterlean",
    "vaultwarden",
    "vault-sync",
    "forgejo",
    "registry",
    "rustfs",
    "mail",
    "dns",
    "obs",
    "obs-agents",
    "uz-autoscaler",
    "ci",
    "ci-system",
    "workspace",
];

/// The `default` ServiceAccount of `namespace`, mounting no token: what
/// runs there without an account of its own gets none.
pub fn no_token_account(namespace: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "default", "namespace": namespace},
        "automountServiceAccountToken": false,
    })
}

/// A Namespace and its [`no_token_account`], as one List.
pub fn namespace_without_token(namespace: Value) -> Value {
    let name = namespace["metadata"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [namespace, no_token_account(&name)],
    })
}

/// Whether `workload` (`Kind/name`) in `ns` may hold an API token.
pub fn may_mount(ns: &str, workload: &str) -> bool {
    MAY_MOUNT
        .iter()
        .any(|(n, w, _)| *n == ns && w.is_none_or(|w| w == workload))
}

/// What's wrong with a pod spec a role builds, `workload` (`Kind/name`)
/// in `ns`: it mounts a token, and isn't on [`MAY_MOUNT`]. For the roles'
/// tests.
pub fn spec_problem(ns: &str, workload: &str, spec: &Value) -> Option<String> {
    if may_mount(ns, workload) || spec["automountServiceAccountToken"] == false {
        return None;
    }
    Some(format!(
        "{ns}/{workload} mounts a service account token, and isn't on tokens::MAY_MOUNT"
    ))
}

/// The pod specs of the workloads in `objects` (a List or one object),
/// as `Kind/name` and the spec, in the namespace each is in.
pub fn workload_specs(objects: &Value) -> Vec<(String, String, Value)> {
    let items = match objects["items"].as_array() {
        Some(items) => items.clone(),
        None => vec![objects.clone()],
    };
    items
        .iter()
        .filter_map(|o| {
            let spec = if o["kind"] == "Pod" {
                &o["spec"]
            } else {
                &o["spec"]["template"]["spec"]
            };
            spec.is_object().then(|| {
                (
                    o["metadata"]["namespace"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    format!(
                        "{}/{}",
                        o["kind"].as_str().unwrap_or_default(),
                        o["metadata"]["name"].as_str().unwrap_or_default()
                    ),
                    spec.clone(),
                )
            })
        })
        .collect()
}

/// The problems of every workload in `objects` ([`spec_problem`]), for
/// the roles' tests.
pub fn problems(objects: &Value) -> Vec<String> {
    workload_specs(objects)
        .iter()
        .filter_map(|(ns, w, spec)| spec_problem(ns, w, spec))
        .collect()
}

/// The workload a running pod is of, as `Kind/name`: its owner, or the
/// Deployment of its ReplicaSet (the name without the hash), or
/// `Pod/name` when nothing owns it.
pub fn workload(pod: &Value) -> String {
    let name = pod["metadata"]["name"].as_str().unwrap_or_default();
    let Some(owner) = pod["metadata"]["ownerReferences"]
        .as_array()
        .and_then(|o| o.iter().find(|o| o["controller"] == true).or(o.first()))
    else {
        return format!("Pod/{name}");
    };
    let kind = owner["kind"].as_str().unwrap_or("Pod");
    let owner_name = owner["name"].as_str().unwrap_or(name);
    if kind == "ReplicaSet" {
        let deployment = owner_name.rsplit_once('-').map_or(owner_name, |(d, _)| d);
        return format!("Deployment/{deployment}");
    }
    format!("{kind}/{owner_name}")
}

/// Whether a running pod holds a token the API server takes: a projected
/// service account token for no audience or the API's.
pub fn holds_api_token(pod: &Value) -> bool {
    pod["spec"]["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|v| v["projected"]["sources"].as_array().into_iter().flatten())
        .filter_map(|src| src.get("serviceAccountToken"))
        .any(|t| {
            let audience = t["audience"].as_str().unwrap_or_default();
            audience.is_empty() || API_AUDIENCES.contains(&audience)
        })
}

#[derive(Debug, Default)]
pub struct Findings {
    pub notes: Vec<String>,
    pub problems: Vec<String>,
}

/// What [`check`] finds in the cluster's pods, `sites`' among them.
pub fn findings(pods: &Value, sites: &[Found]) -> Findings {
    let mut found = Findings::default();
    let mut allowed = BTreeSet::new();
    let mut elsewhere = BTreeSet::new();
    let mut without = 0;
    let running = pods["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed")));
    for pod in running {
        let ns = pod["metadata"]["namespace"].as_str().unwrap_or_default();
        if !holds_api_token(pod) {
            without += 1;
            continue;
        }
        let workload = workload(pod);
        if may_mount(ns, &workload) {
            allowed.insert(format!("{ns}/{workload}"));
        } else if CHECKED.contains(&ns) || sites.iter().any(|s| s.namespace == ns) {
            let name = pod["metadata"]["name"].as_str().unwrap_or_default();
            found.problems.push(format!(
                "{ns}/{name} ({workload}) holds an API token, and isn't on tokens::MAY_MOUNT"
            ));
        } else {
            elsewhere.insert(format!("{ns}/{workload}"));
        }
    }
    found
        .notes
        .push(format!("{without} pod(s) without an API token"));
    if !allowed.is_empty() {
        found.notes.push(format!(
            "with one, because they use the API: {}",
            allowed.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    if !elsewhere.is_empty() {
        found.notes.push(format!(
            "outside the roles' namespaces, holding one: {}",
            elsewhere.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    found
}

/// The tasks that start the roles' pods.
pub const AFTER: [&str; 24] = [
    "envoy_gateway/install*",
    "hcloud_csi/install*",
    "forgejo/install*",
    "registry/install*",
    "rustfs/install*",
    "cnpg/install*",
    "console/install*",
    "iam/install*",
    "databases/install*",
    "clusterlean/install*",
    "static_site/install*",
    "vaultwarden/install*",
    "vault_sync/install*",
    "mail/install*",
    "dns/install*",
    "obs/node-exporter*",
    "obs/kube-state-metrics*",
    "obs/metrics*",
    "obs/alerts*",
    "obs/logs*",
    "obs/log-collector*",
    "workspace/policy*",
    "ci/policy*",
    "autoscaler/install*",
];

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>) {
    let c = cluster.clone();
    plan.add(
        Task::new(
            "tokens/check",
            "Check no pod holds a service account token unless it uses the API",
        )
        .tags(&["tokens", "security"])
        // After the tasks that start the roles' pods; a trailing `*`, so a
        // role without one leaves nothing to wait for.
        .after(AFTER)
        .run(move |ctx| async move { check(&ctx, &c).await }),
    );
}

async fn check(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let pods = get_json(ctx, cluster, &["get", "pods", "-A"]).await?;
    let found = findings(&pods, &cluster.static_sites);
    for note in &found.notes {
        ctx.note(note);
    }
    if found.problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!(
        "pods hold a service account token they don't need:\n- {}",
        found.problems.join("\n- ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(ns: &str, owner: (&str, &str), token: Option<&str>) -> Value {
        let mut p = json!({
            "metadata": {"namespace": ns, "name": format!("{}-x", owner.1),
                "ownerReferences": [{"kind": owner.0, "name": owner.1, "controller": true}]},
            "spec": {"volumes": []},
            "status": {"phase": "Running"},
        });
        if let Some(audience) = token {
            let mut t = json!({"path": "token"});
            if !audience.is_empty() {
                t["audience"] = json!(audience);
            }
            p["spec"]["volumes"] = json!([{"name": "t", "projected": {"sources": [
                {"serviceAccountToken": t}, {"configMap": {"name": "kube-root-ca.crt"}},
            ]}}]);
        }
        p
    }

    #[test]
    fn only_the_listed_hold_a_token() {
        let pods = json!({"items": [
            pod("obs", ("ReplicaSet", "vmsingle-788b7f756d"), Some("")),
            pod("obs", ("ReplicaSet", "vlsingle-684694658d"), Some("")),
            pod("console", ("Cluster", "console-db"), Some("")),
            // The console's StatefulSet of the same name may not.
            pod("console", ("StatefulSet", "console-db"), Some("k3s")),
            // The Envoys' xDS token isn't for the API server.
            pod("envoy-gateway-system", ("DaemonSet", "envoy-x"), Some("envoy-gateway.envoy-gateway-system.svc")),
            pod("mail", ("ReplicaSet", "stalwart-5cfc8f7c9b"), None),
            pod("evgnomon", ("ReplicaSet", "web-updater-1"), Some("")),
        ]});
        let found = findings(&pods, &[]);
        assert_eq!(found.problems.len(), 2, "{:?}", found.problems);
        assert!(found.problems[0].starts_with("obs/vlsingle-684694658d-x (Deployment/vlsingle)"));
        assert!(found.problems[1].contains("(StatefulSet/console-db)"));
        assert!(found.notes[0].starts_with("2 pod(s) without"));
        assert!(found.notes[2].contains("evgnomon/Deployment/web-updater"));
        // Unless that namespace is a static site's.
        let site = Found {
            namespace: "evgnomon".into(),
            data: None,
        };
        assert_eq!(findings(&pods, &[site]).problems.len(), 3);
    }

    #[test]
    fn a_namespace_comes_with_its_default_account_mounting_nothing() {
        let list = namespace_without_token(json!({"apiVersion": "v1", "kind": "Namespace",
            "metadata": {"name": "dns"}}));
        assert_eq!(list["items"][0]["kind"], "Namespace");
        let account = &list["items"][1];
        assert_eq!(
            account["metadata"],
            json!({"name": "default", "namespace": "dns"})
        );
        assert_eq!(account["automountServiceAccountToken"], false);
    }

    #[test]
    fn a_spec_mounts_nothing_or_is_listed() {
        let open = json!({"containers": []});
        let closed = json!({"automountServiceAccountToken": false});
        assert!(spec_problem("dns", "Deployment/pdns-1", &open).is_some());
        assert!(spec_problem("dns", "Deployment/pdns-1", &closed).is_none());
        assert!(spec_problem("uz-autoscaler", "DaemonSet/uz-autoscaler", &open).is_none());
        assert!(spec_problem("cert-manager", "Deployment/anything", &open).is_none());
    }
}
