// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `edge_pods`: the ingress nodes, where an attacker from the internet
//! lands first, run no pod that could hand them the node or the cluster
//! (#27, milestone "No pod holds more than it needs"): none privileged,
//! none with the host's network, PID or IPC namespace, none mounting a
//! host path, none adding a capability, and none holding a token the API
//! server takes. Their logs and metrics come from `uzcoded` on the host
//! (#25, #26), so nothing there needs more.
//!
//! * `edge_pods/check`: every pod on a node of the ingress zone, whatever
//!   its namespace or role, holds none of that, or is on [`MAY_HOLD`]
//!   for what it holds. It runs after every task that starts a role's
//!   pods and changes nothing, so a later role that tolerates every taint
//!   can't bring a privileged pod back to the edge without the sync
//!   failing, naming it. `uz kube sync -C -t edge_pods` says what's off.
//!
//! A cluster from before #25 and #26 still has `obs-agents` on the edge
//! while the hosts take over its work ([`obs::agents_on_edge`]): its pods
//! there are named in a note until then. Once the namespace has lost its
//! zone label they are failures like any other.

use super::{obs, tokens};
use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::kube::cluster::{Cluster, ZONE_INGRESS, ZONE_LABEL};
use crate::kube::get_json;
use anyhow::{Result, bail};
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::Arc;

/// What a pod may hold on the ingress nodes anyway: its namespace, the
/// start of its workload (`Kind/name` of its owner, [`tokens::workload`]),
/// the capabilities it may add, and why.
pub const MAY_HOLD: [(&str, &str, &[&str], &str); 1] = [(
    "kube-system",
    "DaemonSet/svclb-",
    &["NET_ADMIN"],
    "k3s's ServiceLB publishes a LoadBalancer's ports on the node: NET_ADMIN \
     in its own network namespace sets up the forwarding from the node's \
     port to the Service, with no host namespace, no host path and no token",
)];

/// The capability Pod Security `restricted` lets a container add.
const RESTRICTED_CAPS: [&str; 1] = ["NET_BIND_SERVICE"];

/// One thing a pod holds that the edge must not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// A container runs privileged.
    Privileged(String),
    /// The pod shares the host's `network`, `PID` or `IPC` namespace.
    HostNamespace(&'static str),
    /// A volume is a path of the host's.
    HostPath(String),
    /// A container adds a capability.
    Capability(String, String),
    /// It holds a token the API server takes.
    ApiToken,
}

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Held::Privileged(c) => write!(f, "runs {c} privileged"),
            Held::HostNamespace(ns) => write!(f, "shares the host's {ns} namespace"),
            Held::HostPath(p) => write!(f, "mounts the host's {p}"),
            Held::Capability(c, cap) => write!(f, "adds {cap} to {c}"),
            Held::ApiToken => write!(f, "holds a token the API server takes"),
        }
    }
}

/// What `pod` holds that the edge must not have.
pub fn held(pod: &Value) -> Vec<Held> {
    let spec = &pod["spec"];
    let mut found = Vec::new();
    let containers = ["initContainers", "containers", "ephemeralContainers"]
        .iter()
        .flat_map(|k| spec[*k].as_array().into_iter().flatten());
    for c in containers {
        let name = c["name"].as_str().unwrap_or("?").to_string();
        let sc = &c["securityContext"];
        if sc["privileged"] == true {
            found.push(Held::Privileged(name.clone()));
        }
        for cap in sc["capabilities"]["add"].as_array().into_iter().flatten() {
            let cap = cap.as_str().unwrap_or_default();
            let bare = cap.strip_prefix("CAP_").unwrap_or(cap);
            if !RESTRICTED_CAPS.contains(&bare) {
                found.push(Held::Capability(name.clone(), bare.to_string()));
            }
        }
    }
    for (key, ns) in [
        ("hostNetwork", "network"),
        ("hostPID", "PID"),
        ("hostIPC", "IPC"),
    ] {
        if spec[key] == true {
            found.push(Held::HostNamespace(ns));
        }
    }
    for v in spec["volumes"].as_array().into_iter().flatten() {
        if let Some(path) = v["hostPath"]["path"].as_str() {
            found.push(Held::HostPath(path.to_string()));
        }
    }
    if tokens::holds_api_token(pod) {
        found.push(Held::ApiToken);
    }
    found
}

/// Whether `workload` in `ns` may hold `h` on the edge ([`MAY_HOLD`]).
fn may_hold(ns: &str, workload: &str, h: &Held) -> bool {
    MAY_HOLD.iter().any(|(n, w, caps, _)| {
        *n == ns
            && workload.starts_with(w)
            && matches!(h, Held::Capability(_, cap) if caps.contains(&cap.as_str()))
    })
}

#[derive(Debug, Default)]
pub struct Findings {
    pub notes: Vec<String>,
    pub problems: Vec<String>,
}

/// What [`check`] finds in the cluster's `pods` on the nodes `ingress`,
/// `agents_on_edge` while `obs-agents` is still handing its work there to
/// the hosts.
pub fn findings(pods: &Value, ingress: &BTreeSet<String>, agents_on_edge: bool) -> Findings {
    let mut found = Findings::default();
    let mut clean = 0;
    let mut allowed = BTreeSet::new();
    let mut leaving = Vec::new();
    let on_edge = pods["items"].as_array().into_iter().flatten().filter(|p| {
        !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed"))
            && p["spec"]["nodeName"]
                .as_str()
                .is_some_and(|n| ingress.contains(n))
    });
    for pod in on_edge {
        let ns = pod["metadata"]["namespace"].as_str().unwrap_or_default();
        let name = pod["metadata"]["name"].as_str().unwrap_or_default();
        let node = pod["spec"]["nodeName"].as_str().unwrap_or_default();
        let workload = tokens::workload(pod);
        let all = held(pod);
        let (ok, bad): (Vec<Held>, Vec<Held>) =
            all.into_iter().partition(|h| may_hold(ns, &workload, h));
        if bad.is_empty() {
            clean += 1;
            if !ok.is_empty() {
                allowed.insert(format!("{ns}/{workload}"));
            }
            continue;
        }
        let what = bad
            .iter()
            .map(Held::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let terminating = pod["metadata"]["deletionTimestamp"].is_string();
        if terminating || (agents_on_edge && ns == obs::AGENTS_NAMESPACE) {
            leaving.push(format!("{ns}/{name} on {node}"));
            continue;
        }
        found
            .problems
            .push(format!("{ns}/{name} on {node} ({workload}) {what}"));
    }
    found.notes.push(format!(
        "{clean} pod(s) on the ingress nodes, none privileged, with host access or an API token"
    ));
    if !allowed.is_empty() {
        found.notes.push(format!(
            "with a capability edge_pods::MAY_HOLD lets them add: {}",
            allowed.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    if !leaving.is_empty() {
        found.notes.push(format!(
            "leaving the edge (going, or obs-agents until the hosts do its work): {}",
            leaving.join(", ")
        ));
    }
    found
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>) {
    let c = cluster.clone();
    plan.add(
        Task::new(
            "edge_pods/check",
            "Check the ingress nodes run no privileged pod, no host access and no API token",
        )
        .tags(&["edge_pods", "edge", "security"])
        .when(
            !cluster.ingress_nodes().is_empty(),
            "the cluster has no ingress zone",
        )
        // After the tasks that start the roles' pods, and obs's hand-over
        // of the edge to the hosts; a trailing `*`, so a role without one
        // leaves nothing to wait for.
        .after(tokens::AFTER)
        .after(["envoy_gateway/verify*", "obs/namespace*"])
        .run(move |ctx| async move { check(&ctx, &c).await }),
    );
}

async fn check(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let selector = format!("{ZONE_LABEL}={ZONE_INGRESS}");
    let nodes = get_json(ctx, cluster, &["get", "nodes", "-l", &selector]).await?;
    let ingress: BTreeSet<String> = nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["metadata"]["name"].as_str().map(str::to_string))
        .collect();
    if ingress.is_empty() {
        return Ok(Outcome::Skipped("no node is in the ingress zone".into()));
    }
    let pods = get_json(ctx, cluster, &["get", "pods", "-A"]).await?;
    let agents = obs::agents_on_edge(ctx, cluster).await?;
    let found = findings(&pods, &ingress, agents);
    for note in &found.notes {
        ctx.note(note);
    }
    if found.problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!(
        "pods on the ingress nodes hold what the edge must not have:\n- {}",
        found.problems.join("\n- ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pod(ns: &str, owner: (&str, &str), node: &str, spec: Value) -> Value {
        let mut spec = spec;
        spec["nodeName"] = json!(node);
        json!({
            "metadata": {"namespace": ns, "name": format!("{}-x", owner.1),
                "ownerReferences": [{"kind": owner.0, "name": owner.1, "controller": true}]},
            "spec": spec,
            "status": {"phase": "Running"},
        })
    }

    fn edge() -> BTreeSet<String> {
        ["ingress-1".to_string()].into()
    }

    fn envoy(node: &str) -> Value {
        pod(
            "envoy-gateway-system",
            ("ReplicaSet", "envoy-uzcode-1-abc"),
            node,
            json!({
                "automountServiceAccountToken": false,
                "containers": [{"name": "envoy", "securityContext":
                    {"privileged": false, "capabilities": {"drop": ["ALL"]}}}],
                "volumes": [{"name": "sa-token", "projected": {"sources": [{"serviceAccountToken":
                    {"audience": "envoy-gateway.envoy-gateway-system.svc.cluster.local"}}]}}],
            }),
        )
    }

    fn svclb() -> Value {
        pod(
            "kube-system",
            ("DaemonSet", "svclb-envoy-uzcode-1-05b3f460"),
            "ingress-1",
            json!({
                "automountServiceAccountToken": false,
                "containers": [{"name": "lb-tcp-443", "ports": [{"hostPort": 443}],
                    "securityContext": {"capabilities": {"add": ["NET_ADMIN"]}}}],
                "securityContext": {"sysctls": [{"name": "net.ipv4.ip_forward", "value": "1"}]},
            }),
        )
    }

    fn node_exporter(node: &str) -> Value {
        pod(
            "obs-agents",
            ("DaemonSet", "node-exporter"),
            node,
            json!({
                "hostNetwork": true, "hostPID": true,
                "containers": [{"name": "node-exporter"}],
                "volumes": [{"name": "proc", "hostPath": {"path": "/proc"}}],
            }),
        )
    }

    #[test]
    fn a_clean_edge_passes_with_servicelb_named() {
        let pods = json!({"items": [envoy("ingress-1"), svclb()]});
        let found = findings(&pods, &edge(), false);
        assert!(found.problems.is_empty(), "{:?}", found.problems);
        assert!(found.notes[0].starts_with("2 pod(s)"));
        assert!(found.notes[1].contains("kube-system/DaemonSet/svclb-"));
    }

    #[test]
    fn a_privileged_pod_on_the_edge_fails_naming_it() {
        let rogue = pod(
            "evgnomon",
            ("DaemonSet", "anywhere"),
            "ingress-1",
            json!({
                "automountServiceAccountToken": false,
                "containers": [{"name": "sh", "securityContext": {"privileged": true}}],
            }),
        );
        let found = findings(
            &json!({"items": [envoy("ingress-1"), rogue]}),
            &edge(),
            false,
        );
        assert_eq!(
            found.problems,
            ["evgnomon/anywhere-x on ingress-1 (DaemonSet/anywhere) runs sh privileged"]
        );
    }

    #[test]
    fn host_namespaces_paths_and_capabilities_fail() {
        let found = findings(
            &json!({"items": [node_exporter("ingress-1")]}),
            &edge(),
            false,
        );
        assert_eq!(found.problems.len(), 1);
        let p = &found.problems[0];
        assert!(
            p.starts_with("obs-agents/node-exporter-x on ingress-1"),
            "{p}"
        );
        assert!(p.contains("shares the host's network namespace"), "{p}");
        assert!(p.contains("shares the host's PID namespace"), "{p}");
        assert!(p.contains("mounts the host's /proc"), "{p}");

        // ServiceLB may add NET_ADMIN, not more; another pod not even that.
        let mut lb = svclb();
        lb["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] =
            json!(["NET_ADMIN", "SYS_ADMIN"]);
        let mut other = svclb();
        other["metadata"]["namespace"] = json!("dns");
        let found = findings(&json!({"items": [lb, other]}), &edge(), false);
        assert_eq!(found.problems.len(), 2, "{:?}", found.problems);
        assert!(found.problems[0].ends_with("adds SYS_ADMIN to lb-tcp-443"));
        assert!(found.problems[1].ends_with("adds NET_ADMIN to lb-tcp-443"));
    }

    #[test]
    fn an_api_token_on_the_edge_fails() {
        let mut leaky = envoy("ingress-1");
        leaky["spec"]["volumes"][0]["projected"]["sources"][0]["serviceAccountToken"] =
            json!({"path": "token"});
        let mut k3s = envoy("ingress-1");
        k3s["spec"]["volumes"][0]["projected"]["sources"][0]["serviceAccountToken"]["audience"] =
            json!(tokens::API_AUDIENCES[1]);
        let found = findings(&json!({"items": [leaky, k3s]}), &edge(), false);
        assert_eq!(found.problems.len(), 2);
        assert!(
            found
                .problems
                .iter()
                .all(|p| p.ends_with("holds a token the API server takes"))
        );
    }

    #[test]
    fn only_the_ingress_nodes_are_looked_at() {
        let pods = json!({"items": [node_exporter("workers-1"), envoy("workers-1")]});
        let found = findings(&pods, &edge(), false);
        assert!(found.problems.is_empty());
        assert!(found.notes[0].starts_with("0 pod(s)"));
    }

    #[test]
    fn obs_agents_may_stay_only_while_handing_over() {
        let pods = json!({"items": [node_exporter("ingress-1")]});
        let waiting = findings(&pods, &edge(), true);
        assert!(waiting.problems.is_empty());
        assert!(
            waiting
                .notes
                .last()
                .unwrap()
                .contains("obs-agents/node-exporter-x on ingress-1")
        );
        assert_eq!(findings(&pods, &edge(), false).problems.len(), 1);

        // Another namespace gets no such leave.
        let mut other = node_exporter("ingress-1");
        other["metadata"]["namespace"] = json!("obs");
        assert_eq!(
            findings(&json!({"items": [other]}), &edge(), true)
                .problems
                .len(),
            1
        );

        // A pod on its way out is named, not failed.
        let mut going = node_exporter("ingress-1");
        going["metadata"]["deletionTimestamp"] = json!("2026-12-22T18:00:00Z");
        assert!(
            findings(&json!({"items": [going]}), &edge(), false)
                .problems
                .is_empty()
        );
    }
}
