// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `ha`: two of every system pod, on two nodes, spread across locations,
//! that a drain can't take both of (#107, ADR-0002). A role with two copies
//! stays served while a node is replaced only then.
//!
//! * CoreDNS, which k3s runs as one copy: two, spread by location too, and
//!   a PodDisruptionBudget. k3s owns the Deployment and puts its manifest
//!   back when it changes, so only the fields k3s leaves out are set here,
//!   by server-side apply: the replicas and the spread by location. k3s's
//!   own spread already keeps the copies on two nodes.
//! * The other roles build theirs with [`spread`] and [`pdb`].
//! * `ha/check` fails while a Deployment or StatefulSet with two or more
//!   copies has no PodDisruptionBudget, isn't kept on two nodes, or isn't
//!   spread by location, and notes the ones with a single copy.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::kube::cluster::Cluster;
use crate::kube::roles::controllers;
use crate::kube::{apply, apply_server_side, get_json};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::sync::Arc;

/// The node label each node has its own value of.
pub const HOST_KEY: &str = "kubernetes.io/hostname";
/// The node label of a node's location (`fsn1`, `hel1`, ...).
pub const REGION_KEY: &str = "topology.kubernetes.io/region";

const COREDNS: &str = "coredns";
const KUBE_SYSTEM: &str = "kube-system";
const COREDNS_REPLICAS: u32 = 2;

/// The task the check runs after; the roles whose pods it checks run
/// before it too.
pub const CHECK: &str = "ha/check";

/// A pod's `topologySpreadConstraints` for the pods `labels` select: never
/// two on one node while another node can take one, and across locations
/// where it can. Nodes the pod can't go to (other zones' taints, a
/// cordoned node) don't count, so a drain doesn't leave a copy pending.
/// Only the copies of the same revision count: a rollout's old pods,
/// about to go, would otherwise put both new ones on one node.
pub fn spread(labels: &Value) -> Value {
    let one = |key: &str, when: &str| {
        json!({
            "maxSkew": 1,
            "topologyKey": key,
            "whenUnsatisfiable": when,
            "nodeTaintsPolicy": "Honor",
            "labelSelector": {"matchLabels": labels},
            // A Deployment's pods have the first, a StatefulSet's the second.
            "matchLabelKeys": ["pod-template-hash", "controller-revision-hash"],
        })
    };
    json!([
        one(HOST_KEY, "DoNotSchedule"),
        one(REGION_KEY, "ScheduleAnyway")
    ])
}

/// A PodDisruptionBudget that lets a drain take one of the pods `labels`
/// select at a time.
pub fn pdb(name: &str, namespace: &str, labels: &Value) -> Value {
    json!({
        "apiVersion": "policy/v1",
        "kind": "PodDisruptionBudget",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "maxUnavailable": 1,
            "selector": {"matchLabels": labels},
        },
    })
}

fn coredns_labels() -> Value {
    json!({"k8s-app": "kube-dns"})
}

/// The fields of k3s's CoreDNS Deployment that are ours: its replicas,
/// the spread by location (k3s's manifest has neither), and its
/// tolerations, k3s's and the controllers' taint (#151), so DNS answers
/// on the controllers while the workers are gone.
fn coredns() -> Value {
    let region = &spread(&coredns_labels())[1];
    json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": COREDNS, "namespace": KUBE_SYSTEM},
        "spec": {
            "replicas": COREDNS_REPLICAS,
            "template": {"spec": {
                "topologySpreadConstraints": [region],
                "tolerations": controllers::k3s_tolerations(),
            }},
        },
    })
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>) {
    let c = cluster.clone();
    let manifest = coredns().to_string();
    plan.add(
        Task::new(
            "ha/coredns",
            "Run two copies of CoreDNS, spread by location",
        )
        .tags(&["ha", "dns"])
        .run(move |ctx| async move { apply_server_side(&ctx, &c, &manifest).await }),
    );

    let c = cluster.clone();
    let manifest = pdb(COREDNS, KUBE_SYSTEM, &coredns_labels()).to_string();
    plan.add(
        Task::new(
            "ha/coredns-pdb",
            "Let a drain take one copy of CoreDNS at a time",
        )
        .tags(&["ha", "dns"])
        .run(move |ctx| async move { apply(&ctx, &c, &manifest).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            CHECK,
            "Check every workload with two copies keeps them on two nodes, with a PDB",
        )
        .tags(&["ha"])
        .after([
            "ha/coredns",
            "ha/coredns-pdb",
            "envoy_gateway/install",
            "console/install",
            "cnpg/install",
            "cnpg/pdb",
            "autoscaler/install",
        ])
        .run(move |ctx| async move { check(&ctx, &c).await }),
    );
}

async fn check(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let workloads = get_json(ctx, cluster, &["get", "deployments,statefulsets", "-A"]).await?;
    let pdbs = get_json(ctx, cluster, &["get", "poddisruptionbudgets", "-A"]).await?;
    let found = findings(&workloads, &pdbs);
    ctx.note(&format!(
        "{} workload(s) with two or more copies, on two nodes, spread by location, with a PDB",
        found.ok
    ));
    if !found.single.is_empty() {
        ctx.note(&format!(
            "a single copy, down while its node is replaced: {}",
            found.single.join(", ")
        ));
    }
    if found.problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!(
        "workloads with two copies a node replacement can still take down:\n- {}",
        found.problems.join("\n- ")
    )
}

#[derive(Debug, Default)]
pub(crate) struct Findings {
    pub ok: usize,
    pub single: Vec<String>,
    pub problems: Vec<String>,
}

/// What [`check`] finds in a list of Deployments and StatefulSets and one
/// of PodDisruptionBudgets: the roles' tests run their manifests through
/// it, as both lists.
pub(crate) fn findings(workloads: &Value, pdbs: &Value) -> Findings {
    let items = |list: &Value| list["items"].as_array().cloned().unwrap_or_default();
    let pdbs: Vec<Value> = items(pdbs)
        .into_iter()
        .filter(|p| {
            p["kind"]
                .as_str()
                .is_none_or(|k| k == "PodDisruptionBudget")
        })
        .collect();
    let mut found = Findings::default();
    let kinds = ["Deployment", "StatefulSet"];
    let workloads = items(workloads)
        .into_iter()
        .filter(|w| w["kind"].as_str().is_some_and(|k| kinds.contains(&k)));
    for w in workloads {
        let ns = w["metadata"]["namespace"].as_str().unwrap_or_default();
        let name = format!(
            "{ns}/{}/{}",
            w["kind"].as_str().unwrap_or_default().to_ascii_lowercase(),
            w["metadata"]["name"].as_str().unwrap_or_default()
        );
        // Unset is one.
        let replicas = w["spec"]["replicas"].as_u64().unwrap_or(1);
        if replicas == 0 {
            continue;
        }
        if replicas == 1 {
            found.single.push(name);
            continue;
        }
        let pod = &w["spec"]["template"];
        let labels = &pod["metadata"]["labels"];
        let mut missing = Vec::new();
        let budgeted = pdbs
            .iter()
            .any(|p| p["metadata"]["namespace"] == ns && selects(&p["spec"]["selector"], labels));
        if !budgeted {
            missing.push("no PodDisruptionBudget");
        }
        if !keeps(&pod["spec"], HOST_KEY, true) {
            missing.push("may run both copies on one node");
        }
        if !keeps(&pod["spec"], REGION_KEY, false) {
            missing.push("isn't spread by location");
        }
        if missing.is_empty() {
            found.ok += 1;
        } else {
            found
                .problems
                .push(format!("{name} (x{replicas}): {}", missing.join(", ")));
        }
    }
    found
}

/// Whether `pod` keeps its copies apart by the node label `key`: a
/// topology spread or a pod anti-affinity on it, one the scheduler can't
/// break when `hard`.
fn keeps(pod: &Value, key: &str, hard: bool) -> bool {
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let spread = list(&pod["topologySpreadConstraints"])
        .iter()
        .any(|c| c["topologyKey"] == key && (!hard || c["whenUnsatisfiable"] == "DoNotSchedule"));
    let anti = &pod["affinity"]["podAntiAffinity"];
    let required = list(&anti["requiredDuringSchedulingIgnoredDuringExecution"])
        .iter()
        .any(|t| t["topologyKey"] == key);
    let preferred = list(&anti["preferredDuringSchedulingIgnoredDuringExecution"])
        .iter()
        .any(|t| t["podAffinityTerm"]["topologyKey"] == key);
    spread || required || (!hard && preferred)
}

/// Whether a label selector picks `labels`. An empty selector picks every
/// pod, as Kubernetes has it for a PodDisruptionBudget.
fn selects(selector: &Value, labels: &Value) -> bool {
    if !selector.is_object() {
        return false;
    }
    let label = |k: &str| labels[k].as_str();
    let matched = selector["matchLabels"]
        .as_object()
        .into_iter()
        .flatten()
        .all(|(k, v)| label(k) == v.as_str());
    let expressions = selector["matchExpressions"]
        .as_array()
        .into_iter()
        .flatten()
        .all(|e| {
            let key = e["key"].as_str().unwrap_or_default();
            let values: Vec<&str> = e["values"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            match (e["operator"].as_str(), label(key)) {
                (Some("In"), Some(v)) => values.contains(&v),
                (Some("NotIn"), Some(v)) => !values.contains(&v),
                (Some("NotIn"), None) => true,
                (Some("Exists"), found) => found.is_some(),
                (Some("DoesNotExist"), found) => found.is_none(),
                _ => false,
            }
        });
    matched && expressions
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workload(kind: &str, name: &str, replicas: u64, pod: Value) -> Value {
        json!({
            "kind": kind,
            "metadata": {"name": name, "namespace": "ns"},
            "spec": {
                "replicas": replicas,
                "template": {"metadata": {"labels": {"app": name}}, "spec": pod},
            },
        })
    }

    fn list(items: Vec<Value>) -> Value {
        json!({"items": items})
    }

    #[test]
    fn a_spread_with_a_budget_passes() {
        let labels = json!({"app": "web"});
        let w = workload(
            "Deployment",
            "web",
            2,
            json!({"topologySpreadConstraints": spread(&labels)}),
        );
        let found = findings(&list(vec![w]), &list(vec![pdb("web", "ns", &labels)]));
        assert_eq!(found.ok, 1);
        assert!(found.problems.is_empty(), "{:?}", found.problems);
    }

    #[test]
    fn a_soft_host_spread_and_no_budget_are_problems() {
        let soft = json!({"topologySpreadConstraints": [{
            "maxSkew": 1, "topologyKey": HOST_KEY, "whenUnsatisfiable": "ScheduleAnyway",
        }]});
        let w = workload("StatefulSet", "api", 2, soft);
        // A budget in another namespace is not its.
        let mut other = pdb("api", "elsewhere", &json!({"app": "api"}));
        other["metadata"]["namespace"] = json!("elsewhere");
        let found = findings(&list(vec![w]), &list(vec![other]));
        assert_eq!(found.ok, 0);
        assert_eq!(
            found.problems,
            [
                "ns/statefulset/api (x2): no PodDisruptionBudget, may run both copies on one node, \
              isn't spread by location"
            ]
        );
    }

    #[test]
    fn anti_affinity_keeps_copies_apart_too() {
        let pod = json!({"affinity": {"podAntiAffinity": {
            "requiredDuringSchedulingIgnoredDuringExecution": [{"topologyKey": HOST_KEY}],
            "preferredDuringSchedulingIgnoredDuringExecution": [
                {"weight": 100, "podAffinityTerm": {"topologyKey": REGION_KEY}},
            ],
        }}});
        assert!(keeps(&pod, HOST_KEY, true));
        assert!(keeps(&pod, REGION_KEY, false));
        // Preferred is not enough to keep two copies off one node.
        let pod = json!({"affinity": {"podAntiAffinity": {
            "preferredDuringSchedulingIgnoredDuringExecution": [
                {"weight": 100, "podAffinityTerm": {"topologyKey": HOST_KEY}},
            ],
        }}});
        assert!(!keeps(&pod, HOST_KEY, true));
    }

    #[test]
    fn single_copies_are_listed_and_none_are_skipped() {
        let found = findings(
            &list(vec![
                workload("Deployment", "db", 1, json!({})),
                workload("Deployment", "off", 0, json!({})),
            ]),
            &list(vec![]),
        );
        assert_eq!(found.single, ["ns/deployment/db"]);
        assert!(found.problems.is_empty());
    }

    #[test]
    fn selectors_match_like_kubernetes() {
        let labels = json!({"app": "web", "tier": "front"});
        assert!(selects(&json!({"matchLabels": {"app": "web"}}), &labels));
        assert!(!selects(&json!({"matchLabels": {"app": "db"}}), &labels));
        assert!(selects(&json!({}), &labels));
        assert!(!selects(&Value::Null, &labels));
        assert!(selects(
            &json!({"matchExpressions": [
                {"key": "tier", "operator": "In", "values": ["front", "back"]},
                {"key": "zone", "operator": "DoesNotExist"},
                {"key": "app", "operator": "NotIn", "values": ["db"]},
            ]}),
            &labels
        ));
        assert!(!selects(
            &json!({"matchExpressions": [{"key": "tier", "operator": "Exists"}, {"key": "x", "operator": "Exists"}]}),
            &labels
        ));
    }

    #[test]
    fn coredns_sets_only_what_k3s_leaves_out() {
        let d = coredns();
        assert_eq!(d["spec"]["replicas"], 2);
        let spec = d["spec"].as_object().unwrap();
        assert_eq!(spec.keys().collect::<Vec<_>>(), ["replicas", "template"]);
        let tsc = &d["spec"]["template"]["spec"]["topologySpreadConstraints"];
        assert_eq!(tsc.as_array().unwrap().len(), 1);
        assert_eq!(tsc[0]["topologyKey"], REGION_KEY);
        assert_eq!(
            tsc[0]["labelSelector"]["matchLabels"]["k8s-app"],
            "kube-dns"
        );
    }
}
