// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Spreading the copies again (#158).
//!
//! When a node dies, its copies are made again on the nodes left, and the
//! host spread ([`uz::kube::roles::ha::spread`], `DoNotSchedule`) only
//! counts when a pod is scheduled: once the replacement is Ready, nothing
//! moves them back, and the next death of the node they piled up on takes
//! every copy at once. So each round, a workload (a Deployment or
//! StatefulSet) whose copies break their host spread, while a node they
//! could go to has room, has one copy evicted from the node with the most
//! of them, and the scheduler, keeping the spread, puts it on another. This
//! is what the descheduler's `RemovePodsViolatingTopologySpreadConstraint`
//! does, in the autoscaler that already sees it all.
//!
//! It moves one copy per round, and one of a workload only while all its
//! copies are Ready, of one revision (no rollout), none going or pending,
//! and not again within [`AGAIN_AFTER`]. Never
//!
//! * a pod with a volume other than its config and scratch (`emptyDir`,
//!   ConfigMaps, Secrets, projected, downward API): it can't move;
//! * a Postgres instance, a workspace, or a pod that keeps its node
//!   ([`scaledown::keeps`]);
//! * a workload without a hard host spread: the scheduler could put the
//!   copy right back;
//! * onto a node Ready less than [`SETTLE`], cordoned, or marked to be
//!   replaced, or one without room for the pod;
//! * while a copy is on a node that isn't Ready or is cordoned: that
//!   node's drain or fencing moves it;
//! * the copy of the autoscaler acting now, while another copy on that
//!   node can go instead.
//!
//! The eviction goes through the Eviction API, so PodDisruptionBudgets
//! hold.

use crate::decide::{self, Action, World, epoch, name, readiness, text};
use crate::moves;
use crate::placement::{self, HOST_LABEL};
use crate::scaledown;
use crate::scaleup::{self, Size};
use serde_json::Value;
use std::collections::BTreeMap;
use uz::kube::groups::REPLACE_ANNOTATION;

/// A node takes a moved copy once it's been Ready this long: its network
/// and DaemonSets are up.
pub const SETTLE: i64 = scaleup::SETTLE;
/// A workload a copy was moved of waits this long before the next.
pub const AGAIN_AFTER: i64 = 2 * 60;

/// The volumes a copy can leave behind.
const MOVABLE_VOLUMES: [&str; 5] = [
    "emptyDir",
    "configMap",
    "secret",
    "projected",
    "downwardAPI",
];

fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn pod_name(pod: &Value) -> String {
    format!(
        "{}/{}",
        text(pod, &["metadata", "namespace"]).unwrap_or_default(),
        text(pod, &["metadata", "name"]).unwrap_or_default()
    )
}

/// Whether it's a copy of a Deployment's or a StatefulSet's.
fn copy(pod: &Value) -> bool {
    list(&pod["metadata"]["ownerReferences"]).iter().any(|o| {
        o["controller"] == true && matches!(o["kind"].as_str(), Some("ReplicaSet" | "StatefulSet"))
    })
}

fn pod_ready(pod: &Value) -> bool {
    pod["status"]["phase"] == "Running"
        && list(&pod["status"]["conditions"])
            .iter()
            .any(|c| c["type"] == "Ready" && c["status"] == "True")
}

/// Whether its volumes stay behind without loss: none but config and
/// scratch.
fn no_volume(pod: &Value) -> bool {
    list(&pod["spec"]["volumes"]).iter().all(|v| {
        v.as_object().is_some_and(|o| {
            o.keys()
                .filter(|k| *k != "name")
                .all(|k| MOVABLE_VOLUMES.contains(&k.as_str()))
        })
    })
}

/// Whether the pod can be moved to spread its workload again.
fn can_move(pod: &Value) -> bool {
    copy(pod)
        && scaledown::movable(pod)
        && !scaledown::replicated_db(pod)
        && !scaledown::workspace(pod)
        && no_volume(pod)
}

/// Its revision: a rollout's copies differ in it.
fn revision(pod: &Value) -> (&str, &str) {
    let l = &pod["metadata"]["labels"];
    (
        l["pod-template-hash"].as_str().unwrap_or_default(),
        l["controller-revision-hash"].as_str().unwrap_or_default(),
    )
}

/// Its hard host spread's `maxSkew`, if it has one.
fn host_skew(pod: &Value) -> Option<i64> {
    list(&pod["spec"]["topologySpreadConstraints"])
        .iter()
        .find(|c| c["topologyKey"] == HOST_LABEL && c["whenUnsatisfiable"] != "ScheduleAnyway")
        .map(|c| c["maxSkew"].as_i64().unwrap_or(1).max(1))
}

/// Whether one of the pod's tolerations lets it on despite `taint`.
fn tolerated(pod: &Value, taint: &Value) -> bool {
    list(&pod["spec"]["tolerations"]).iter().any(|t| {
        let key = t["key"].as_str().unwrap_or_default();
        let exists = t["operator"] == "Exists";
        let key_ok = if key.is_empty() {
            exists
        } else {
            key == taint["key"]
                && (exists
                    || t["value"].as_str().unwrap_or_default()
                        == taint["value"].as_str().unwrap_or_default())
        };
        let effect = t["effect"].as_str().unwrap_or_default();
        key_ok && (effect.is_empty() || effect == taint["effect"])
    })
}

/// Whether the scheduler would put the pod on the node, room aside: it
/// selects the node and tolerates its taints. The host spread counts
/// only those nodes (`nodeTaintsPolicy: Honor`).
fn takes(pod: &Value, node: &Value) -> bool {
    placement::selects(pod, &decide::labels(node))
        && list(&node["spec"]["taints"])
            .iter()
            .filter(|t| matches!(t["effect"].as_str(), Some("NoSchedule" | "NoExecute")))
            .all(|t| tolerated(pod, t))
}

/// A node that takes pods now: Ready, not cordoned, fenced or going.
fn live(node: &Value) -> bool {
    !decide::fenced(node)
        && !decide::deleting(node)
        && node["spec"]["unschedulable"] != true
        && readiness(node).0
}

/// What the node has left for another pod.
fn room(node: &Value, pods: &[&Value]) -> Size {
    let asked = pods
        .iter()
        .filter(|p| !decide::finished(p))
        .fold(Size::default(), |s, p| s.plus(scaleup::requests(p)));
    scaleup::size_of(&node["status"]["allocatable"]).minus(asked)
}

/// The next copy to move, if any: one per round.
pub fn step(world: &World) -> Vec<Action> {
    let pods_on = decide::pods_by_node(&world.pods);
    let nodes: BTreeMap<&str, &Value> = world.nodes.iter().map(|n| (name(n), n)).collect();
    // Every pod of each Deployment and StatefulSet, placed or not.
    let mut workloads: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for pod in &world.pods {
        if copy(pod) && !decide::finished(pod) {
            workloads.entry(moves::workload(pod)).or_default().push(pod);
        }
    }
    for (workload, pods) in &workloads {
        if pods.len() < 2
            || world
                .spread_at
                .get(workload)
                .is_some_and(|at| world.now - at < AGAIN_AFTER)
        {
            continue;
        }
        let settled = pods.iter().all(|p| {
            can_move(p)
                && pod_ready(p)
                && !p["metadata"]["deletionTimestamp"].is_string()
                && revision(p) == revision(pods[0])
                && text(p, &["spec", "nodeName"])
                    .and_then(|n| nodes.get(n))
                    .is_some_and(|n| live(n))
        });
        let Some(skew) = host_skew(pods[0]).filter(|_| settled) else {
            continue;
        };
        // The copies on each node the scheduler would count.
        let mut counts: BTreeMap<&str, i64> = world
            .nodes
            .iter()
            .filter(|n| live(n) && takes(pods[0], n))
            .map(|n| (name(n), 0))
            .collect();
        for p in pods {
            if let Some(c) = text(p, &["spec", "nodeName"]).and_then(|n| counts.get_mut(n)) {
                *c += 1;
            }
        }
        let Some(min) = counts.values().min().copied() else {
            continue;
        };
        let Some((from, most)) = counts
            .iter()
            .max_by_key(|(n, c)| (**c, std::cmp::Reverse(**n)))
            .map(|(n, c)| (*n, *c))
        else {
            continue;
        };
        if most - min <= skew {
            continue;
        }
        let asks = scaleup::requests(pods[0]);
        let to: Vec<String> = counts
            .iter()
            .filter(|(_, c)| **c + 1 - min <= skew)
            .filter_map(|(n, _)| nodes.get(n).map(|node| (*n, *node)))
            .filter(|(_, node)| {
                readiness(node)
                    .1
                    .is_some_and(|since| world.now - since >= SETTLE)
                    && node["metadata"]["annotations"][REPLACE_ANNOTATION].is_null()
            })
            .filter(|(n, node)| {
                let on = pods_on.get(n).cloned().unwrap_or_default();
                room(node, &on).holds(asks)
            })
            .map(|(n, _)| n.to_string())
            .collect();
        if to.is_empty() {
            continue;
        }
        let here: Vec<&Value> = pods
            .iter()
            .copied()
            .filter(|p| text(p, &["spec", "nodeName"]) == Some(from))
            .collect();
        let leader = |p: &Value| world.leader_pod.as_deref() == Some(pod_name(p).as_str());
        let Some(pod) = here.iter().copied().max_by_key(|p| {
            (
                !leader(p),
                text(p, &["metadata", "creationTimestamp"]).and_then(epoch),
                pod_name(p),
            )
        }) else {
            continue;
        };
        let others = counts.len() - 1;
        return vec![Action::Spread {
            workload: workload.clone(),
            pod: pod_name(pod),
            node: from.to_string(),
            why: format!(
                "{from} runs {most} of its {} copies while {} {} {min}",
                pods.len(),
                if others == 1 {
                    "the other node"
                } else {
                    "another node"
                },
                if min == 0 { "runs" } else { "runs only" },
            )
            .replace(" runs 0", " runs none"),
            to,
        }];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: i64 = 1_800_000_000;

    fn at(secs_ago: i64) -> String {
        chrono::DateTime::from_timestamp(NOW - secs_ago, 0)
            .unwrap()
            .to_rfc3339()
    }

    fn node(name: &str, ready_for: i64) -> Value {
        json!({
            "metadata": {"name": name, "labels": {HOST_LABEL: name, "node-restriction.kubernetes.io/zone": "worker"}},
            "spec": {},
            "status": {
                "allocatable": {"cpu": "2", "memory": "4Gi"},
                "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": at(ready_for)}],
            },
        })
    }

    fn copy_of(app: &str, n: usize, node: &str, age: i64) -> Value {
        json!({
            "metadata": {
                "namespace": "uzcode", "name": format!("{app}-abc-{n}"),
                "labels": {"app": app, "pod-template-hash": "abc"},
                "ownerReferences": [{"kind": "ReplicaSet", "name": format!("{app}-abc"), "controller": true}],
                "creationTimestamp": at(age),
            },
            "spec": {
                "nodeName": node,
                "containers": [{"name": "c", "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}}}],
                "volumes": [{"name": "config", "configMap": {"name": "c"}}],
                "topologySpreadConstraints": uz::kube::roles::ha::spread(&json!({"app": app})),
            },
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
        })
    }

    /// Both copies of `console` on w-1, w-2 Ready for `ready_for`.
    fn piled(ready_for: i64) -> World {
        World {
            now: NOW,
            nodes: vec![node("w-1", 86400), node("w-2", ready_for)],
            pods: vec![
                copy_of("console", 1, "w-1", 600),
                copy_of("console", 2, "w-1", 300),
            ],
            ..World::default()
        }
    }

    fn moved(actions: &[Action]) -> Vec<String> {
        actions
            .iter()
            .map(|a| match a {
                Action::Spread { pod, node, to, .. } => {
                    format!("{pod} off {node} to {}", to.join(","))
                }
                other => format!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn two_copies_on_one_node_spread_once_the_new_node_settled() {
        assert_eq!(
            moved(&step(&piled(3600))),
            ["uzcode/console-abc-2 off w-1 to w-2"],
            "the youngest copy goes"
        );
        assert!(step(&piled(10)).is_empty(), "the new node settles first");
    }

    #[test]
    fn spread_copies_are_left_alone() {
        let mut w = piled(3600);
        w.pods[1]["spec"]["nodeName"] = json!("w-2");
        assert!(step(&w).is_empty());
    }

    #[test]
    fn one_copy_at_a_time() {
        let mut w = piled(3600);
        w.pods.push(copy_of("console", 3, "w-1", 0));
        w.pods[2]["status"] = json!({"phase": "Pending"});
        assert!(step(&w).is_empty(), "a copy coming up");

        let mut w = piled(3600);
        w.pods[0]["metadata"]["deletionTimestamp"] = json!(at(1));
        assert!(step(&w).is_empty(), "a copy going");

        let mut w = piled(3600);
        w.spread_at.insert("uzcode/console".into(), NOW - 30);
        assert!(step(&w).is_empty(), "moved one lately");
        w.spread_at
            .insert("uzcode/console".into(), NOW - AGAIN_AFTER);
        assert_eq!(step(&w).len(), 1);

        let mut w = piled(3600);
        w.pods
            .extend([copy_of("api", 1, "w-1", 600), copy_of("api", 2, "w-1", 300)]);
        assert_eq!(
            moved(&step(&w)),
            ["uzcode/api-abc-2 off w-1 to w-2"],
            "one per round"
        );
    }

    #[test]
    fn copies_with_a_volume_or_no_host_spread_stay() {
        let mut w = piled(3600);
        w.pods[0]["spec"]["volumes"] =
            json!([{"name": "d", "persistentVolumeClaim": {"claimName": "data"}}]);
        assert!(step(&w).is_empty(), "a volume");

        let mut w = piled(3600);
        for p in &mut w.pods {
            p["spec"]["topologySpreadConstraints"] = json!([]);
        }
        assert!(step(&w).is_empty(), "no spread the scheduler keeps");

        let mut w = piled(3600);
        w.pods[1]["metadata"]["labels"]["pod-template-hash"] = json!("def");
        assert!(step(&w).is_empty(), "a rollout");
    }

    #[test]
    fn only_to_a_node_that_takes_it() {
        let mut w = piled(3600);
        w.nodes[1]["spec"]["unschedulable"] = json!(true);
        assert!(step(&w).is_empty(), "cordoned");

        let mut w = piled(3600);
        w.nodes[1]["status"]["allocatable"] = json!({"cpu": "50m", "memory": "4Gi"});
        assert!(step(&w).is_empty(), "no room");

        let mut w = piled(3600);
        w.nodes[1]["spec"]["taints"] = json!([{"key": "node-restriction.kubernetes.io/zone", "value": "ci", "effect": "NoSchedule"}]);
        assert!(step(&w).is_empty(), "a taint it doesn't tolerate");
        for p in &mut w.pods {
            p["spec"]["tolerations"] =
                json!([{"key": "node-restriction.kubernetes.io/zone", "operator": "Exists"}]);
        }
        assert_eq!(step(&w).len(), 1, "tolerated");

        let mut w = piled(3600);
        for p in &mut w.pods {
            p["spec"]["nodeSelector"] = json!({HOST_LABEL: "w-1"});
        }
        assert!(step(&w).is_empty(), "not selected");

        let mut w = piled(3600);
        w.nodes[1]["metadata"]["annotations"] = json!({REPLACE_ANNOTATION: "1"});
        assert!(step(&w).is_empty(), "about to be replaced");
    }

    #[test]
    fn not_while_a_copy_is_on_a_node_being_drained() {
        let mut w = piled(3600);
        w.nodes[0]["spec"]["unschedulable"] = json!(true);
        assert!(step(&w).is_empty());
    }

    #[test]
    fn the_acting_autoscaler_goes_last() {
        let mut w = piled(3600);
        w.leader_pod = Some("uzcode/console-abc-2".into());
        assert_eq!(moved(&step(&w)), ["uzcode/console-abc-1 off w-1 to w-2"]);
    }

    #[test]
    fn three_copies_two_on_one_node_while_one_has_none() {
        let mut w = piled(3600);
        w.nodes.push(node("w-3", 86400));
        w.pods.push(copy_of("console", 3, "w-3", 600));
        assert_eq!(moved(&step(&w)), ["uzcode/console-abc-2 off w-1 to w-2"]);
        w.pods[1]["spec"]["nodeName"] = json!("w-2");
        assert!(step(&w).is_empty(), "one on each");
    }
}
