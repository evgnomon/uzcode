// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Scaling down, slowly (#95), for the groups with `min` and `max`.
//!
//! A node is idle when nothing runs on it but DaemonSets (and static
//! pods), or pods a controller makes again elsewhere that together ask for
//! less than [`IDLE_ASKS`]. A Job's pod or a bare pod never counts as
//! idle, so no job is ever moved. A node idle for its group's `idle` goes,
//! one per group at a time, never below `min`, and never
//!
//! * one holding a local volume (any PV pinned to it, local-path's too);
//! * the group's last node where a volume of the group's pods is;
//! * one whose location has fewer of the group's nodes than another of
//!   its locations: the spread only ever gets better;
//! * one with a pod annotated [`KEEP_ANNOTATION`]`: "true"` (or
//!   cluster-autoscaler's `safe-to-evict: "false"`);
//! * one running a workspace (`uz ws`, see [`workspace`]): it asks for
//!   nothing, but someone may be in it, and moving it cuts their SSH
//!   sessions just to save a node (#136). Rotation and a dead node still
//!   move it.
//!
//! It's cordoned and marked [`REMOVING_ANNOTATION`], its single-pod
//! services move one at a time ([`crate::moves`], only in the group's
//! `rotate_window` if it has one), the rest of its pods are evicted (so
//! PodDisruptionBudgets hold), then its server and its Node are deleted. A drain that doesn't finish in [`DRAIN_FOR`], or a pod that
//! mustn't move landing on it meanwhile, undoes it: uncordoned, marked
//! [`DRAIN_FAILED_ANNOTATION`], tried again after another `idle`. A node
//! leaving this way isn't dead: no replacement comes.

use crate::decide::{self, Action, Member, ServerRef, World};
use crate::moves;
use crate::placement::{HOST_LABEL, Need};
use crate::scaleup::{self, Size};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use uz::kube::groups::{self, GROUP_LABEL, Group, parse_duration};

/// A pod annotated with this set to `"true"` keeps its node.
pub const KEEP_ANNOTATION: &str = "uzcode.ai/keep-node";
/// Cluster-autoscaler's, kept for charts that already say it.
pub const SAFE_TO_EVICT: &str = "cluster-autoscaler.kubernetes.io/safe-to-evict";
/// On a node being removed: when it was cordoned for it (seconds since
/// the epoch).
pub const REMOVING_ANNOTATION: &str = "uzcode.ai/scale-down";
/// On a node whose removal was undone: when.
pub const DRAIN_FAILED_ANNOTATION: &str = "uzcode.ai/drain-failed";
/// A drain this long that isn't done is undone.
pub const DRAIN_FOR: i64 = 10 * 60;
/// What the pods a controller makes again elsewhere may ask for together
/// on a node that's idle.
pub const IDLE_ASKS: Size = Size {
    cpu: 100,
    memory: 128 << 20,
};
/// A group's `idle` when it can't be read.
const IDLE_DEFAULT: i64 = 30 * 60;

fn annotation<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v["metadata"]["annotations"][key].as_str()
}

fn stamp(node: &Value, key: &str) -> Option<i64> {
    annotation(node, key)?.trim().parse().ok()
}

/// Since when a node is being removed, if it is.
pub fn removing(node: &Value) -> Option<i64> {
    stamp(node, REMOVING_ANNOTATION)
}

fn drain_failed(node: &Value) -> Option<i64> {
    stamp(node, DRAIN_FAILED_ANNOTATION)
}

fn pod_name(pod: &Value) -> String {
    format!(
        "{}/{}",
        pod["metadata"]["namespace"].as_str().unwrap_or_default(),
        pod["metadata"]["name"].as_str().unwrap_or_default()
    )
}

/// Whether a pod asks to keep its node.
pub fn keeps(pod: &Value) -> bool {
    annotation(pod, KEEP_ANNOTATION) == Some("true")
        || annotation(pod, SAFE_TO_EVICT) == Some("false")
}

/// Whether a pod is a workspace's (`uz ws`): its label, in its namespace.
pub fn workspace(pod: &Value) -> bool {
    pod["metadata"]["namespace"] == workspace_spec::NAMESPACE
        && pod["metadata"]["labels"][workspace_spec::LABEL].is_string()
}

/// Whether a pod holds its node against scaling down: one that wouldn't
/// be made again elsewhere ([`movable`]), or a workspace, which would but
/// isn't moved just to save a node.
pub fn stays(pod: &Value) -> bool {
    !movable(pod) || workspace(pod)
}

/// Whether a pod is one a controller makes again elsewhere once evicted:
/// a ReplicaSet's, a StatefulSet's or a ReplicationController's, or a
/// Postgres instance of a CloudNativePG Cluster (see [`replicated_db`]). A
/// Job's pod or a bare one would be lost.
pub fn movable(pod: &Value) -> bool {
    !keeps(pod)
        && (replicated_db(pod)
            || pod["metadata"]["ownerReferences"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|o| {
                    o["controller"] == true
                        && matches!(
                            o["kind"].as_str(),
                            Some("ReplicaSet" | "StatefulSet" | "ReplicationController")
                        )
                }))
}

/// Whether a pod is a Postgres instance of a CloudNativePG Cluster
/// (console-db, #109): the operator makes it again on its own volume once
/// it's evicted, and its PodDisruptionBudget holds a primary's eviction
/// until the operator has switched it over to a replica. So it's evicted
/// like any other copy, never deleted the way a single-pod workload is
/// moved, which would fail the primary over instead.
pub fn replicated_db(pod: &Value) -> bool {
    pod["metadata"]["ownerReferences"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|o| {
            o["controller"] == true
                && o["kind"] == "Cluster"
                && o["apiVersion"]
                    .as_str()
                    .is_some_and(|v| v.starts_with("postgresql.cnpg.io/"))
        })
}

/// The pods on a node that a drain has to move: not a DaemonSet's, not
/// static, not finished.
pub fn to_move<'a>(pods: &[&'a Value]) -> Vec<&'a Value> {
    pods.iter()
        .copied()
        .filter(|p| !decide::node_bound(p) && !decide::finished(p))
        .collect()
}

/// Whether what runs on a node leaves it idle: only DaemonSets, or pods
/// that move, aren't workspaces ([`stays`]) and ask for less than
/// [`IDLE_ASKS`] together.
pub fn idle(pods: &[&Value]) -> bool {
    let left = to_move(pods);
    let asks = left
        .iter()
        .fold(Size::default(), |s, p| s.plus(scaleup::requests(p)));
    !left.iter().any(|p| stays(p)) && asks.cpu < IDLE_ASKS.cpu && asks.memory < IDLE_ASKS.memory
}

/// The PVs pinned to this one node: local-path's and any other local
/// volume, by its hostname or its name, whatever their phase.
pub fn local_volumes(node: &Value, pvs: &[Value]) -> Vec<String> {
    let name = node["metadata"]["name"].as_str().unwrap_or_default();
    let host = node["metadata"]["labels"][HOST_LABEL]
        .as_str()
        .unwrap_or(name);
    let names = |e: &Value, key: &str, value: &str| {
        e["key"] == key
            && e["operator"] == "In"
            && e["values"]
                .as_array()
                .is_some_and(|v| v.iter().any(|v| v == value))
    };
    pvs.iter()
        .filter(|pv| {
            let terms = &pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"];
            terms.as_array().into_iter().flatten().any(|t| {
                t["matchExpressions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|e| names(e, HOST_LABEL, host))
                    || t["matchFields"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|e| names(e, "metadata.name", name))
            })
        })
        .filter_map(|pv| pv["metadata"]["name"].as_str().map(str::to_string))
        .collect()
}

/// The nodes of groups that follow the load that are idle now, Ready and
/// schedulable: the autoscaler keeps since when each has been.
pub fn idle_now(world: &World) -> BTreeSet<String> {
    let pods_on = decide::pods_by_node(&world.pods);
    world
        .nodes
        .iter()
        .filter(|n| {
            n["metadata"]["labels"][GROUP_LABEL]
                .as_str()
                .and_then(|g| world.groups.get(g))
                .is_some_and(|g| decide::managed(g) && scaleup::scalable(g))
        })
        .filter(|n| {
            !decide::fenced(n)
                && removing(n).is_none()
                && n["metadata"]["deletionTimestamp"].is_null()
                && n["spec"]["unschedulable"] != true
                && decide::readiness(n).0
        })
        .filter_map(|n| {
            let name = n["metadata"]["name"].as_str()?;
            let pods = pods_on.get(name).cloned().unwrap_or_default();
            idle(&pods).then(|| name.to_string())
        })
        .collect()
}

/// What to do next with a node being removed: its server is `None` when
/// the provider can't say, `Some(None)` when it's gone.
pub fn step(
    world: &World,
    group_name: &str,
    group: &Group,
    node: &Value,
    pods: &[&Value],
    server: Option<Option<ServerRef>>,
) -> Option<Action> {
    let node_name = node["metadata"]["name"].as_str().unwrap_or_default();
    let since = removing(node).unwrap_or(world.now);
    let undo = |why: String| {
        Some(Action::Undo {
            group: group_name.into(),
            node: node_name.into(),
            why,
        })
    };
    let remove = |server: Option<ServerRef>| {
        Some(Action::Remove {
            group: group_name.into(),
            node: node_name.into(),
            server,
        })
    };
    if matches!(server, Some(None)) {
        return remove(None);
    }
    if !scaleup::scalable(group) {
        return undo(format!("{group_name} doesn't follow the load any more"));
    }
    let left = to_move(pods);
    if let Some(p) = left.iter().find(|p| stays(p)) {
        return undo(format!(
            "{} landed on it, and {}",
            pod_name(p),
            if keeps(p) {
                "it asks to keep its node"
            } else if workspace(p) {
                "it's a workspace someone may be in"
            } else {
                "nothing would make it again elsewhere"
            }
        ));
    }
    let attached: Vec<&str> = world
        .attachments
        .iter()
        .filter(|a| a["spec"]["nodeName"] == node_name)
        .map(|a| {
            a["spec"]["source"]["persistentVolumeName"]
                .as_str()
                .unwrap_or("?")
        })
        .collect();
    // Single-pod services first, one at a time, each seen back before
    // the next goes or the node does.
    if let Some(next) = moves::next(world, group_name, group, node, pods)
        && (!next.is_empty() || world.now - since <= DRAIN_FOR)
    {
        return next.into_iter().next();
    }
    if left.is_empty() && attached.is_empty() {
        return server.and_then(remove);
    }
    if world.now - since > DRAIN_FOR {
        let mut what: Vec<String> = left.iter().map(|p| pod_name(p)).collect();
        what.extend(attached.iter().map(|v| format!("volume {v}")));
        return undo(format!(
            "the drain didn't finish in {}m: {} still there",
            DRAIN_FOR / 60,
            what.join(", ")
        ));
    }
    if left.is_empty() {
        // Its volumes are still detaching.
        return None;
    }
    Some(Action::Drain {
        group: group_name.into(),
        node: node_name.into(),
        pods: left.iter().map(|p| pod_name(p)).collect(),
    })
}

/// The idle node of a quiet group that may go now, if any, and what keeps
/// the others that have been idle long enough. `mine` are the group's
/// members, `needs` the volumes its pods are bound to.
pub fn choose(
    world: &World,
    group_name: &str,
    group: &Group,
    mine: &[Member],
    needs: &[Need],
    pods_on: &BTreeMap<&str, Vec<&Value>>,
) -> (Option<Action>, Option<Action>) {
    let idle_for = parse_duration(&group.idle)
        .map(|s| s as i64)
        .unwrap_or(IDLE_DEFAULT);
    let serving: Vec<&Member> = mine
        .iter()
        .filter(|m| m.takes_pods.is_some() && !m.name.is_empty())
        .collect();
    let floor = group.floor() as usize;
    if serving.len() <= floor {
        return (None, None);
    }
    let count = |location: &str| mine.iter().filter(|m| m.location == location).count();
    let locations: BTreeSet<&str> = group
        .providers
        .iter()
        .flat_map(|o| o.locations.iter().map(String::as_str))
        .collect();
    let most = locations.iter().map(|l| count(l)).max().unwrap_or(0);
    let mut picks = Vec::new();
    let mut kept = Vec::new();
    for m in &serving {
        let Some(since) = world.idle_since.get(&m.name).copied() else {
            continue;
        };
        if world.now - since < idle_for {
            continue;
        }
        let Some(node) = world
            .nodes
            .iter()
            .find(|n| n["metadata"]["name"] == m.name.as_str())
        else {
            continue;
        };
        if drain_failed(node).is_some_and(|t| world.now - t < idle_for) {
            continue;
        }
        let local = local_volumes(node, &world.pvs);
        if !local.is_empty() {
            kept.push(format!(
                "{} holds local volume {}",
                m.name,
                local.join(", ")
            ));
            continue;
        }
        let pods = pods_on.get(m.name.as_str()).cloned().unwrap_or_default();
        if let Some(p) = pods.iter().find(|p| !decide::finished(p) && keeps(p)) {
            kept.push(format!("{}'s pod {} asks to keep it", m.name, pod_name(p)));
            continue;
        }
        let window = group.rotate_window.as_deref();
        let singles = moves::singles(&pods, world);
        if !singles.is_empty() && !groups::in_window(window, world.now) {
            let on: Vec<String> = singles.iter().map(|p| moves::workload(p)).collect();
            kept.push(format!(
                "{} runs {} on volumes, which can't run twice: it goes in rotate_window {} UTC",
                m.name,
                on.join(", "),
                window.unwrap_or_default()
            ));
            continue;
        }
        let labels = m.takes_pods.as_ref().expect("serving");
        let last = needs.iter().filter(|n| !n.local()).find(|n| {
            n.met_by(labels)
                && !serving
                    .iter()
                    .any(|o| o.name != m.name && o.takes_pods.as_ref().is_some_and(|l| n.met_by(l)))
        });
        if let Some(n) = last {
            kept.push(format!(
                "{} is {group_name}'s last node where volume {} of {} is ({})",
                m.name,
                n.volume,
                n.pod,
                n.place()
            ));
            continue;
        }
        // The spread only gets better: a node goes from where the group
        // has the most.
        if locations.contains(m.location.as_str()) && count(&m.location) < most {
            continue;
        }
        picks.push((since, m.name.as_str(), m.location.as_str()));
    }
    let report = (!kept.is_empty()).then(|| Action::Report {
        group: group_name.into(),
        reason: "IdleKept",
        message: format!("idle, and kept: {}", kept.join("; ")),
    });
    picks.sort();
    let pick = picks.first().map(|(since, name, location)| {
        let left = serving.len() - 1;
        let alone = !mine
            .iter()
            .any(|m| m.name != *name && m.location == *location);
        Action::ScaleDown {
            group: group_name.into(),
            node: name.to_string(),
            why: format!(
                "idle for {}m, nothing but DaemonSets on it; {left} node(s) stay (min {floor}){}",
                (world.now - since) / 60,
                if alone {
                    format!(", none left in {location}")
                } else {
                    String::new()
                }
            ),
        }
    });
    (pick, report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn idle_is_daemonsets_or_a_little_that_moves() {
        let ds = json!({"metadata": {"ownerReferences": [{"kind": "DaemonSet", "controller": true}]},
            "spec": {"containers": [{"resources": {"requests": {"cpu": "1"}}}]}, "status": {"phase": "Running"}});
        let done = json!({"metadata": {"ownerReferences": [{"kind": "Job", "controller": true}]},
            "status": {"phase": "Succeeded"}});
        assert!(idle(&[&ds, &done]));
        assert!(idle(&[]));
        let job = json!({"metadata": {"ownerReferences": [{"kind": "Job", "controller": true}]},
            "status": {"phase": "Running"}});
        assert!(!idle(&[&ds, &job]));
        let bare = json!({"metadata": {}, "status": {"phase": "Running"}});
        assert!(!idle(&[&bare]));
        let mut small = json!({"metadata": {"ownerReferences": [{"kind": "ReplicaSet", "controller": true}]},
            "spec": {"containers": [{"resources": {"requests": {"cpu": "50m", "memory": "32Mi"}}}]},
            "status": {"phase": "Running"}});
        assert!(idle(&[&ds, &small]));
        small["spec"]["containers"][0]["resources"]["requests"]["cpu"] = json!("500m");
        assert!(!idle(&[&small]));
    }

    #[test]
    fn a_workspace_keeps_its_node_busy() {
        let ws = json!({"metadata": {"namespace": "workspace", "labels": {"uzcode.ai/workspace": "dev"},
            "ownerReferences": [{"kind": "ReplicaSet", "controller": true}]},
            "spec": {"containers": [{"resources": {}}]}, "status": {"phase": "Running"}});
        // It moves when it must (rotation, a dead node), but it isn't idle.
        assert!(movable(&ws) && workspace(&ws) && stays(&ws));
        assert!(!idle(&[&ws]));
        // The label elsewhere is not a workspace.
        let mut other = ws.clone();
        other["metadata"]["namespace"] = json!("ci");
        assert!(!stays(&other) && idle(&[&other]));
        // Once it's gone the node is idle again.
        let mut done = ws.clone();
        done["status"]["phase"] = json!("Succeeded");
        assert!(idle(&[&done]));
    }

    #[test]
    fn a_postgres_instance_is_evicted_like_a_copy() {
        let db = json!({"metadata": {"ownerReferences": [{
            "apiVersion": "postgresql.cnpg.io/v1", "kind": "Cluster", "name": "console-db",
            "controller": true,
        }]}});
        assert!(replicated_db(&db) && movable(&db));
        // Another operator's Cluster is not one.
        let other = json!({"metadata": {"ownerReferences": [{
            "apiVersion": "example.com/v1", "kind": "Cluster", "controller": true,
        }]}});
        assert!(!replicated_db(&other) && !movable(&other));
    }

    #[test]
    fn a_pod_keeps_its_node_by_annotation() {
        let mut p =
            json!({"metadata": {"ownerReferences": [{"kind": "ReplicaSet", "controller": true}]}});
        assert!(movable(&p));
        p["metadata"]["annotations"] = json!({KEEP_ANNOTATION: "true"});
        assert!(keeps(&p) && !movable(&p));
        p["metadata"]["annotations"] = json!({SAFE_TO_EVICT: "false"});
        assert!(keeps(&p));
    }

    #[test]
    fn local_volumes_by_hostname_or_name() {
        let node = json!({"metadata": {"name": "ci-1", "labels": {HOST_LABEL: "ci-1"}}});
        let pvs = vec![
            json!({"metadata": {"name": "local-1"}, "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [
                {"matchExpressions": [{"key": HOST_LABEL, "operator": "In", "values": ["ci-1"]}]}]}}}}),
            json!({"metadata": {"name": "local-2"}, "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [
                {"matchExpressions": [{"key": HOST_LABEL, "operator": "In", "values": ["ci-2"]}]}]}}}}),
            json!({"metadata": {"name": "hcloud"}, "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [
                {"matchExpressions": [{"key": "csi.hetzner.cloud/location", "operator": "In", "values": ["nbg1"]}]}]}}}}),
        ];
        assert_eq!(local_volumes(&node, &pvs), ["local-1"]);
    }
}
