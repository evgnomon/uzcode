// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `controllers`: the controllers run the control plane and what reads
//! every Secret, and nothing else (#151). Root on a controller reads every
//! Secret already (etcd and the key it's encrypted with are on its disk),
//! so that's the one place where something that reads every Secret
//! exposes nothing more, and where an app's container escape would expose
//! everything.
//!
//! Each controller's uzcode daemon taints its node
//! `uzcode.ai/zone=controllers:NoExecute` (`uz_daemon::kube::
//! controller_taint_step`), one at a time, once a worker can take the apps
//! and the pods kept on the controllers tolerate it. The zones' admission
//! policy lets only a namespace labelled [`NAMESPACE_LABEL`] tolerate it
//! (kube-system is never checked).
//!
//! * `controllers/k3s`: k3s's metrics-server tolerates the taint (CoreDNS
//!   gets it from `ha/coredns`, which owns the rest of its fields here).
//! * `controllers/check` fails while a pod outside [`ON_CONTROLLERS`] runs
//!   on a controller (once there's a worker to run it), or a pod whose
//!   ServiceAccount reads Secrets in every namespace runs anywhere but a
//!   controller.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::kube::cluster::{Cluster, Node, ZONE_TAINT_KEY};
use crate::kube::{apply_server_side, get_json, kubectl};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;

/// The controllers' zone (`uz_daemon::kube::ZONE_CONTROLLERS`).
pub const ZONE: &str = "controllers";

/// The namespace label that lets a namespace's pods tolerate the
/// controllers' taint (`uz_daemon::kube::ALSO_ZONE_PREFIX` + [`ZONE`]),
/// with `true`.
pub const NAMESPACE_LABEL: &str = "uzcode.ai/zone-controllers";

/// The task that checks, after the roles whose pods it checks.
pub const CHECK: &str = "controllers/check";

/// The toleration of the controllers' taint, by value as the zones'
/// policy wants it.
pub fn toleration() -> Value {
    json!({"key": ZONE_TAINT_KEY, "operator": "Equal", "value": ZONE, "effect": "NoExecute"})
}

/// What may run on a controller: a namespace, and its workload (a
/// Deployment's or DaemonSet's name) or `None` for every pod in it, and
/// why it's there.
pub const ON_CONTROLLERS: [(&str, Option<&str>, &str); 10] = [
    (
        "kube-system",
        None,
        "k3s's own (CoreDNS, metrics-server) and the hcloud CSI driver; the zones' policy \
         doesn't apply there, and whoever makes a pod there owns the cluster anyway",
    ),
    (
        "cert-manager",
        None,
        "reads and writes every certificate's Secret",
    ),
    (
        "envoy-gateway-system",
        Some("envoy-gateway"),
        "reads every Secret: the Gateways' certificates",
    ),
    (
        "cnpg-system",
        None,
        "reads every Secret: each database's credentials",
    ),
    (
        "uz-autoscaler",
        Some("uz-autoscaler"),
        "replaces the nodes, controllers too, with what a new controller joins with",
    ),
    (
        "vault-sync",
        Some("vault-sync"),
        "logs in to the vault and writes the Secrets pods use",
    ),
    (
        "obs",
        Some("kube-state-metrics"),
        "watches every object of the cluster, so it can say what's off when the workers are",
    ),
    ("obs", Some("vmalert"), "alerts when the workers are gone"),
    (
        "obs-agents",
        Some("node-exporter"),
        "every node's metrics, the controllers' too",
    ),
    (
        "obs-agents",
        Some("vl-collector"),
        "every node's logs, the controllers' too",
    ),
];

/// The tolerations of k3s's own Deployments (CoreDNS, metrics-server), and
/// the controllers' taint: the list is set as a whole, so k3s's are kept.
pub fn k3s_tolerations() -> Value {
    json!([
        {"key": "CriticalAddonsOnly", "operator": "Exists"},
        {"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"},
        // DNS and the API's metrics stay up on the controllers while the
        // workers are gone, for the autoscaler that replaces them.
        toleration(),
    ])
}

const METRICS_SERVER: &str = "metrics-server";

/// The field of k3s's metrics-server Deployment that's ours: its
/// tolerations.
fn metrics_server() -> Value {
    json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": METRICS_SERVER, "namespace": "kube-system"},
        "spec": {"template": {"spec": {"tolerations": k3s_tolerations()}}},
    })
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>) {
    let c = cluster.clone();
    plan.add(
        Task::new(
            "controllers/k3s",
            "Let k3s's metrics-server run on the controllers",
        )
        .tags(&["controllers"])
        .run(move |ctx| async move {
            // k3s runs without it when told to.
            let there = kubectl(&ctx, &c)
                .args(["-n", "kube-system", "get", "deployment", METRICS_SERVER])
                .args(["--ignore-not-found", "-o", "name"])
                .read_only()
                .output()
                .await?;
            if there.stdout.trim().is_empty() {
                return Ok(Outcome::Skipped("k3s runs no metrics-server".into()));
            }
            apply_server_side(&ctx, &c, &metrics_server().to_string()).await
        }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            CHECK,
            "Check the controllers run only the control plane and what reads every Secret",
        )
        .tags(&["controllers", "security"])
        .after([
            "controllers/k3s",
            "ha/coredns",
            "envoy_gateway/install",
            "cnpg/install",
            "autoscaler/install",
            "obs/node-exporter",
            "obs/kube-state-metrics",
            "obs/alerts",
            "obs/log-collector",
        ])
        .run(move |ctx| async move { check(&ctx, &c).await }),
    );
}

async fn check(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let pods = get_json(ctx, cluster, &["get", "pods", "-A"]).await?;
    let roles = get_json(ctx, cluster, &["get", "clusterroles"]).await?;
    let bindings = get_json(ctx, cluster, &["get", "clusterrolebindings"]).await?;
    let found = findings(&pods, &cluster.nodes, &roles, &bindings);
    for note in &found.notes {
        ctx.note(note);
    }
    if found.problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!(
        "the controllers aren't kept to the control plane and what reads every Secret:\n- {}",
        found.problems.join("\n- ")
    )
}

#[derive(Debug, Default)]
pub(crate) struct Findings {
    pub notes: Vec<String>,
    pub problems: Vec<String>,
}

/// Who a ClusterRoleBinding gives a role to, as far as pods go.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Subject {
    /// One ServiceAccount: its namespace and name.
    Account(String, String),
    /// Every ServiceAccount of a namespace (`system:serviceaccounts:NS`).
    Namespace(String),
    /// Every ServiceAccount (`system:serviceaccounts`).
    Every,
}

impl Subject {
    fn covers(&self, ns: &str, account: &str) -> bool {
        match self {
            Subject::Account(n, a) => n == ns && a == account,
            Subject::Namespace(n) => n == ns,
            Subject::Every => true,
        }
    }
}

/// Whether a ClusterRole lets its holder read Secrets: `get`, `list` or
/// `watch` on `secrets` in the core group, by any name.
fn reads_secrets(role: &Value) -> bool {
    let has = |v: &Value, wanted: &[&str]| {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|s| s == "*" || wanted.contains(&s))
    };
    role["rules"].as_array().into_iter().flatten().any(|r| {
        let named = r["resourceNames"].as_array().is_some_and(|n| !n.is_empty());
        has(&r["apiGroups"], &[""])
            && has(&r["resources"], &["secrets"])
            && has(&r["verbs"], &["get", "list", "watch"])
            && !named
    })
}

/// The ServiceAccounts that read Secrets in every namespace: those a
/// ClusterRoleBinding gives a ClusterRole that reads them
/// ([`reads_secrets`]). The role's name too, to say why.
fn secret_readers(roles: &Value, bindings: &Value) -> Vec<(Subject, String)> {
    let readers: BTreeSet<&str> = roles["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| reads_secrets(r))
        .filter_map(|r| r["metadata"]["name"].as_str())
        .collect();
    let mut found = Vec::new();
    for b in bindings["items"].as_array().into_iter().flatten() {
        let role = b["roleRef"]["name"].as_str().unwrap_or_default();
        if b["roleRef"]["kind"] != "ClusterRole" || !readers.contains(role) {
            continue;
        }
        for s in b["subjects"].as_array().into_iter().flatten() {
            let name = s["name"].as_str().unwrap_or_default();
            let subject = match s["kind"].as_str() {
                Some("ServiceAccount") => Subject::Account(
                    s["namespace"].as_str().unwrap_or_default().into(),
                    name.into(),
                ),
                Some("Group") if name == "system:serviceaccounts" => Subject::Every,
                Some("Group") => match name.strip_prefix("system:serviceaccounts:") {
                    Some(ns) => Subject::Namespace(ns.into()),
                    None => continue,
                },
                _ => continue,
            };
            found.push((subject, role.to_string()));
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The workload a pod is of: its DaemonSet's, StatefulSet's or Job's name,
/// its Deployment's (its ReplicaSet's, without the hash), or its own.
fn workload(pod: &Value) -> String {
    let name = pod["metadata"]["name"].as_str().unwrap_or_default();
    let Some(owner) = pod["metadata"]["ownerReferences"]
        .as_array()
        .and_then(|o| o.first())
    else {
        return name.to_string();
    };
    let owner_name = owner["name"].as_str().unwrap_or(name);
    if owner["kind"] == "ReplicaSet" {
        return owner_name
            .rsplit_once('-')
            .map_or(owner_name, |(d, _)| d)
            .to_string();
    }
    owner_name.to_string()
}

/// Whether a pod may run on a controller ([`ON_CONTROLLERS`]).
fn allowed(ns: &str, workload: &str) -> bool {
    ON_CONTROLLERS
        .iter()
        .any(|(n, w, _)| *n == ns && w.is_none_or(|w| w == workload))
}

/// What [`check`] finds in the pods, the nodes and the cluster's RBAC.
pub(crate) fn findings(pods: &Value, nodes: &[Node], roles: &Value, bindings: &Value) -> Findings {
    let mut found = Findings::default();
    let controllers: Vec<&str> = nodes
        .iter()
        .filter(|n| n.control_plane)
        .map(|n| n.name.as_str())
        .collect();
    // A cluster of controllers alone runs everything on them.
    let worker = nodes.iter().any(|n| {
        !n.control_plane
            && !n
                .taints
                .iter()
                .any(|t| t.effect == "NoSchedule" || t.effect == "NoExecute")
    });
    let readers = secret_readers(roles, bindings);
    let mut kept = 0;
    let mut readers_seen = BTreeSet::new();
    let running = pods["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed")));
    for pod in running {
        let ns = pod["metadata"]["namespace"].as_str().unwrap_or_default();
        let name = pod["metadata"]["name"].as_str().unwrap_or_default();
        let Some(node) = pod["spec"]["nodeName"].as_str().filter(|n| !n.is_empty()) else {
            continue;
        };
        let on_controller = controllers.contains(&node);
        let account = pod["spec"]["serviceAccountName"]
            .as_str()
            .unwrap_or("default");
        if let Some((_, role)) = readers.iter().find(|(s, _)| s.covers(ns, account)) {
            readers_seen.insert(format!("{ns}/{account}"));
            if !on_controller {
                found.problems.push(format!(
                    "{ns}/{name} runs on {node}, not a controller, as {ns}/{account}, which reads \
                     every Secret (ClusterRole {role})"
                ));
            }
        }
        if on_controller {
            if allowed(ns, &workload(pod)) {
                kept += 1;
            } else if worker {
                found.problems.push(format!(
                    "{ns}/{name} runs on the controller {node}; only the control plane and what \
                     reads every Secret may"
                ));
            }
        }
    }
    if !worker && !controllers.is_empty() {
        found
            .notes
            .push("no worker without a zone's taint: everything runs on the controllers".into());
    }
    found.notes.push(format!(
        "{kept} pod(s) on the controllers, each one that belongs there"
    ));
    if !readers_seen.is_empty() {
        found.notes.push(format!(
            "ServiceAccounts that read every Secret, on the controllers only: {}",
            readers_seen.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::cluster::Taint;

    fn node(name: &str, control_plane: bool, taint: Option<&str>) -> Node {
        Node {
            name: name.into(),
            control_plane,
            taints: taint
                .map(|z| Taint {
                    key: ZONE_TAINT_KEY.into(),
                    value: Some(z.into()),
                    effect: "NoExecute".into(),
                })
                .into_iter()
                .collect(),
            ..Default::default()
        }
    }

    fn pod(ns: &str, name: &str, owner: Option<(&str, &str)>, account: &str, node: &str) -> Value {
        let mut p = json!({
            "metadata": {"namespace": ns, "name": name},
            "spec": {"serviceAccountName": account, "nodeName": node},
            "status": {"phase": "Running"},
        });
        if let Some((kind, owner)) = owner {
            p["metadata"]["ownerReferences"] = json!([{"kind": kind, "name": owner}]);
        }
        p
    }

    fn rbac() -> (Value, Value) {
        let roles = json!({"items": [
            {"metadata": {"name": "cert-manager-controller-certificates"},
             "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch"]}]},
            {"metadata": {"name": "kube-state-metrics"},
             "rules": [{"apiGroups": [""], "resources": ["pods", "nodes"], "verbs": ["list", "watch"]}]},
            {"metadata": {"name": "one-secret"},
             "rules": [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["x"], "verbs": ["get"]}]},
            {"metadata": {"name": "admin-ish"},
             "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
        ]});
        let bindings = json!({"items": [
            {"roleRef": {"kind": "ClusterRole", "name": "cert-manager-controller-certificates"},
             "subjects": [{"kind": "ServiceAccount", "namespace": "cert-manager", "name": "cert-manager"}]},
            {"roleRef": {"kind": "ClusterRole", "name": "kube-state-metrics"},
             "subjects": [{"kind": "ServiceAccount", "namespace": "obs", "name": "kube-state-metrics"}]},
            {"roleRef": {"kind": "ClusterRole", "name": "one-secret"},
             "subjects": [{"kind": "ServiceAccount", "namespace": "web", "name": "default"}]},
            {"roleRef": {"kind": "ClusterRole", "name": "admin-ish"},
             "subjects": [{"kind": "Group", "name": "system:serviceaccounts:ci"},
                          {"kind": "User", "name": "someone"}]},
        ]});
        (roles, bindings)
    }

    #[test]
    fn who_reads_every_secret() {
        let (roles, bindings) = rbac();
        let readers: Vec<Subject> = secret_readers(&roles, &bindings)
            .into_iter()
            .map(|(s, _)| s)
            .collect();
        assert_eq!(
            readers,
            [
                Subject::Account("cert-manager".into(), "cert-manager".into()),
                Subject::Namespace("ci".into()),
            ]
        );
    }

    #[test]
    fn apps_on_a_controller_and_secret_readers_elsewhere_are_problems() {
        let (roles, bindings) = rbac();
        let nodes = [
            node("c1", true, Some(ZONE)),
            node("w1", false, None),
            node("ci1", false, Some("ci")),
        ];
        let pods = json!({"items": [
            pod("cert-manager", "cert-manager-abc-1", Some(("ReplicaSet", "cert-manager-abc")), "cert-manager", "c1"),
            pod("obs", "vmalert-5f-x", Some(("ReplicaSet", "vmalert-5f")), "vmalert", "c1"),
            pod("obs", "vmsingle-6d-x", Some(("ReplicaSet", "vmsingle-6d")), "vmsingle", "c1"),
            pod("kube-system", "coredns-1", Some(("ReplicaSet", "coredns-7b")), "coredns", "c1"),
            pod("evgnomon", "web-7d-x", Some(("ReplicaSet", "web-7d")), "default", "c1"),
            pod("cert-manager", "cert-manager-abc-2", Some(("ReplicaSet", "cert-manager-abc")), "cert-manager", "w1"),
            pod("ci", "job-1", None, "runner", "ci1"),
            pod("web", "web-1", None, "default", "w1"),
        ]});
        let found = findings(&pods, &nodes, &roles, &bindings);
        assert_eq!(found.problems.len(), 4, "{:?}", found.problems);
        assert!(found.problems[0].starts_with("obs/vmsingle-6d-x runs on the controller c1"));
        assert!(found.problems[1].starts_with("evgnomon/web-7d-x runs on the controller c1"));
        assert!(found.problems[2].starts_with("cert-manager/cert-manager-abc-2 runs on w1"));
        assert!(found.problems[3].starts_with("ci/job-1 runs on ci1"));
    }

    #[test]
    fn controllers_alone_run_everything() {
        let (roles, bindings) = rbac();
        let nodes = [node("c1", true, None), node("ci1", false, Some("ci"))];
        let pods = json!({"items": [pod("web", "web-1", None, "default", "c1")]});
        let found = findings(&pods, &nodes, &roles, &bindings);
        assert!(found.problems.is_empty(), "{:?}", found.problems);
    }

    #[test]
    fn a_pods_workload_is_its_deployment_or_set() {
        let rs = pod("ns", "web-7d-x", Some(("ReplicaSet", "web-7d")), "d", "n");
        assert_eq!(workload(&rs), "web");
        let ds = pod(
            "ns",
            "node-exporter-x",
            Some(("DaemonSet", "node-exporter")),
            "d",
            "n",
        );
        assert_eq!(workload(&ds), "node-exporter");
        assert_eq!(workload(&pod("ns", "bare", None, "d", "n")), "bare");
        assert!(allowed("obs", "kube-state-metrics"));
        assert!(!allowed("obs", "vmsingle"));
        assert!(allowed("cert-manager", "anything"));
    }

    #[test]
    fn k3s_keeps_its_tolerations() {
        let t = k3s_tolerations();
        assert_eq!(t.as_array().unwrap().len(), 3);
        assert_eq!(t[2], toleration());
        assert_eq!(
            metrics_server()["spec"]["template"]["spec"]["tolerations"],
            t
        );
    }
}
