// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Single-pod services move on purpose (#108).
//!
//! Forgejo, Stalwart, RustFS and the like run as one pod on a volume only
//! one node can attach (`ReadWriteOnce`), so they can't be served twice,
//! and the volume pins them to its location. A node being drained
//! (rotated out, or removed for being idle) has them moved first, one at
//! a time ([`next`]), and only then the rest:
//!
//! 1. Its successor (or another node of the group where the volume is) is
//!    Ready, and the old node is cordoned; [`crate::rotate`] and
//!    [`crate::scaledown`] see to both.
//! 2. The node is marked [`MOVING_ANNOTATION`] and the pod is deleted: no
//!    budget is asked, the pod can't run twice anyway.
//! 3. Once a pod on the same claims is Ready on another node, the move is
//!    done, and its gap (pod deleted to pod Ready again) goes on the
//!    group's events and in the metrics. One not back in [`MOVE_WAIT`] is
//!    said, and the drain goes on.
//!
//! Planned moves happen only in the group's `rotate_window`, when it has
//! one. An unplanned one (the node died) is the fencing's: it deletes the
//! pods at once ([`crate::decide`]); the autoscaler remembers each such
//! pod ([`World::moves`]) and measures its gap the same way, from when the
//! node went down.

use crate::decide::{Action, World, epoch, name, text};
use crate::scaledown;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uz::kube::groups::{self, Group};

/// On a node being drained: the single-pod workload being moved off it,
/// as JSON ([`Moving`]).
pub const MOVING_ANNOTATION: &str = "uzcode.ai/moving";
/// A planned move not Ready again after this is said, and the drain goes on.
pub const MOVE_WAIT: i64 = 10 * 60;
/// An unplanned move not Ready again after this is said, and forgotten.
pub const LOST_AFTER: i64 = 30 * 60;

/// A single-pod workload on its way from one node to another.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Moving {
    pub group: String,
    /// The node it leaves.
    pub node: String,
    /// When it stopped serving: its pod deleted (planned), or its node
    /// down (unplanned). Seconds since the epoch.
    pub since: i64,
    /// `namespace/name` of the pod that went.
    pub pod: String,
    /// `namespace/name` of its Deployment or StatefulSet.
    pub workload: String,
    /// The claims it mounts that one node at a time can use, in its
    /// namespace: the pod that has them next is the same service.
    pub claims: Vec<String>,
    /// Moved on purpose, not after its node died.
    #[serde(default)]
    pub planned: bool,
}

impl Moving {
    /// What a node's [`MOVING_ANNOTATION`] says, if it has one.
    pub fn of(node: &Value) -> Option<Moving> {
        let text = node["metadata"]["annotations"][MOVING_ANNOTATION].as_str()?;
        serde_json::from_str(text).ok()
    }

    pub fn to_text(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    fn namespace(&self) -> &str {
        self.pod
            .split_once('/')
            .map(|(ns, _)| ns)
            .unwrap_or_default()
    }
}

fn pod_name(pod: &Value) -> String {
    format!(
        "{}/{}",
        text(pod, &["metadata", "namespace"]).unwrap_or_default(),
        name(pod)
    )
}

fn terminating(pod: &Value) -> bool {
    pod["metadata"]["deletionTimestamp"].is_string()
}

/// The claims of `pod` only one node can use at a time: `ReadWriteOnce`
/// or `ReadWriteOncePod`, and not a local volume (that one can't move at
/// all, [`scaledown::local_volumes`]).
pub fn single_claims(pod: &Value, pvcs: &[Value], pvs: &[Value]) -> Vec<String> {
    let ns = text(pod, &["metadata", "namespace"]).unwrap_or_default();
    let mut out = Vec::new();
    for volume in pod["spec"]["volumes"].as_array().into_iter().flatten() {
        let Some(claim) = volume["persistentVolumeClaim"]["claimName"].as_str() else {
            continue;
        };
        let Some(pvc) = pvcs
            .iter()
            .find(|c| c["metadata"]["namespace"] == ns && c["metadata"]["name"] == claim)
        else {
            continue;
        };
        let modes: Vec<&str> = pvc["spec"]["accessModes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let shared = !modes.is_empty()
            && modes
                .iter()
                .all(|m| matches!(*m, "ReadWriteMany" | "ReadOnlyMany"));
        let local = pvc["spec"]["volumeName"].as_str().is_some_and(|v| {
            pvs.iter()
                .find(|p| p["metadata"]["name"] == v)
                .is_some_and(local_pv)
        });
        if !shared && !local && !out.iter().any(|c| c == claim) {
            out.push(claim.to_string());
        }
    }
    out
}

/// Whether a PV is pinned to one host by name.
fn local_pv(pv: &Value) -> bool {
    let terms = &pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"];
    let terms = terms.as_array().cloned().unwrap_or_default();
    !terms.is_empty()
        && terms.iter().all(|t| {
            t["matchExpressions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|e| e["key"] == crate::placement::HOST_LABEL)
                || t["matchFields"].as_array().is_some_and(|f| !f.is_empty())
        })
}

/// The pods on a node that are single-pod workloads moved on purpose:
/// made again by their controller, on a claim one node at a time can use,
/// and not going already. Sorted by name, so the order is the same each
/// round.
pub fn singles<'a>(pods: &[&'a Value], world: &World) -> Vec<&'a Value> {
    let mut out: Vec<&Value> = scaledown::to_move(pods)
        .into_iter()
        .filter(|p| scaledown::movable(p) && !terminating(p))
        // A Postgres instance has a replica: it's drained, not moved.
        .filter(|p| !scaledown::replicated_db(p))
        .filter(|p| !single_claims(p, &world.pvcs, &world.pvs).is_empty())
        .collect();
    out.sort_by_key(|p| pod_name(p));
    out
}

/// Which workload a pod is of, `namespace/name`: its StatefulSet, or the
/// Deployment its ReplicaSet is of (the ReplicaSet's name less its
/// `pod-template-hash`).
pub fn workload(pod: &Value) -> String {
    let ns = text(pod, &["metadata", "namespace"]).unwrap_or_default();
    let owner = pod["metadata"]["ownerReferences"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|o| o["controller"] == true);
    let Some(owner) = owner else {
        return pod_name(pod);
    };
    let owner_name = owner["name"].as_str().unwrap_or_default();
    let hash = pod["metadata"]["labels"]["pod-template-hash"]
        .as_str()
        .unwrap_or_default();
    let base = match owner["kind"].as_str() {
        Some("ReplicaSet") if !hash.is_empty() => owner_name
            .strip_suffix(&format!("-{hash}"))
            .unwrap_or(owner_name),
        _ => owner_name,
    };
    format!("{ns}/{base}")
}

/// When a pod's Ready condition last turned true, if it's Ready now.
fn ready_since(pod: &Value) -> Option<i64> {
    let c = pod["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|c| c["type"] == "Ready")?;
    if c["status"] != "True" {
        return None;
    }
    c["lastTransitionTime"].as_str().and_then(epoch)
}

/// The pod that took over from `moving`: on its claims, on another node,
/// Ready; with its node and when it became Ready.
pub fn arrived(pods: &[Value], moving: &Moving) -> Option<(String, String, i64)> {
    let ns = moving.namespace();
    pods.iter()
        .filter(|p| text(p, &["metadata", "namespace"]) == Some(ns))
        .filter(|p| !terminating(p))
        .filter(|p| {
            text(p, &["spec", "nodeName"]).is_some_and(|n| !n.is_empty() && n != moving.node)
        })
        .filter(|p| {
            p["spec"]["volumes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["persistentVolumeClaim"]["claimName"].as_str())
                .any(|c| moving.claims.iter().any(|m| m == c))
        })
        .find_map(|p| {
            let at = ready_since(p)?;
            Some((
                name(p).to_string(),
                text(p, &["spec", "nodeName"])?.to_string(),
                at,
            ))
        })
}

/// Whether `moving` is over: back on another node (with its gap), or not
/// back after `wait`.
fn landed(world: &World, moving: &Moving, wait: i64) -> Option<Action> {
    let done = |to: Option<String>, gap: Option<i64>| Action::Moved {
        moving: moving.clone(),
        to,
        gap,
    };
    if let Some((_, to, at)) = arrived(&world.pods, moving) {
        return Some(done(Some(to), Some((at - moving.since).max(0))));
    }
    (world.now - moving.since > wait).then(|| done(None, None))
}

/// The unplanned moves the autoscaler remembers that are over.
pub fn unplanned(world: &World) -> Vec<Action> {
    world
        .moves
        .iter()
        .filter_map(|m| landed(world, m, LOST_AFTER))
        .collect()
}

/// The single-pod workloads that would go off a dead node now, from when
/// it went down: its Ready condition's change, or `now` while it still
/// says Ready (its Node was deleted).
pub fn of_dead(world: &World, group_name: &str, node: &Value, pods: &[&Value]) -> Vec<Moving> {
    let (ready, changed) = crate::decide::readiness(node);
    let since = if ready {
        world.now
    } else {
        changed.unwrap_or(world.now)
    };
    // Going already or not, each comes back on another node.
    let mut gone: Vec<&Value> = scaledown::to_move(pods)
        .into_iter()
        .filter(|p| scaledown::movable(p) && !scaledown::replicated_db(p))
        .filter(|p| !single_claims(p, &world.pvcs, &world.pvs).is_empty())
        .collect();
    gone.sort_by_key(|p| pod_name(p));
    gone.into_iter()
        .map(|p| Moving {
            group: group_name.into(),
            node: name(node).into(),
            since,
            pod: pod_name(p),
            workload: workload(p),
            claims: single_claims(p, &world.pvcs, &world.pvs),
            planned: false,
        })
        .collect()
}

/// What's next for the single-pod workloads of a cordoned node being
/// drained, before anything else on it goes: `None` once none is left
/// there, so the rest is drained. `Some` with nothing in it is waiting for
/// one to be Ready again.
pub fn next(
    world: &World,
    group_name: &str,
    group: &Group,
    node: &Value,
    pods: &[&Value],
) -> Option<Vec<Action>> {
    let node_name = name(node);
    if let Some(moving) = Moving::of(node) {
        if let Some(done) = landed(world, &moving, MOVE_WAIT) {
            return Some(vec![done]);
        }
        // Its delete didn't go through: again.
        let stuck = pods
            .iter()
            .any(|p| pod_name(p) == moving.pod && !terminating(p));
        if stuck {
            return Some(vec![Action::Move { moving }]);
        }
        return Some(Vec::new());
    }
    let singles = singles(pods, world);
    let first = singles.first()?;
    let window = group.rotate_window.as_deref();
    if !groups::in_window(window, world.now) {
        let on: Vec<String> = singles.iter().map(|p| workload(p)).collect();
        return Some(vec![Action::Report {
            group: group_name.into(),
            reason: "MoveWaits",
            message: format!(
                "{node_name} is being drained, and runs {} on volumes, which can't run twice: \
                 they move in {group_name}'s rotate_window, {} UTC",
                on.join(", "),
                window.unwrap_or_default()
            ),
        }]);
    }
    Some(vec![Action::Move {
        moving: Moving {
            group: group_name.into(),
            node: node_name.into(),
            since: world.now,
            pod: pod_name(first),
            workload: workload(first),
            claims: single_claims(first, &world.pvcs, &world.pvs),
            planned: true,
        },
    }])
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

    fn pod(name: &str, node: &str, claim: &str, ready: Option<i64>) -> Value {
        json!({
            "metadata": {"namespace": "forgejo", "name": name,
                "labels": {"pod-template-hash": "5d8f"},
                "ownerReferences": [{"kind": "ReplicaSet", "name": "forgejo-5d8f", "controller": true}]},
            "spec": {"nodeName": node, "volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": claim}}]},
            "status": {"phase": "Running", "conditions": [
                {"type": "Ready", "status": if ready.is_some() { "True" } else { "False" },
                 "lastTransitionTime": at(ready.unwrap_or(0))}
            ]},
        })
    }

    fn world(pods: Vec<Value>) -> World {
        World {
            now: NOW,
            pods,
            pvcs: vec![
                json!({"metadata": {"namespace": "forgejo", "name": "data"},
                    "spec": {"accessModes": ["ReadWriteOnce"], "volumeName": "pvc-1"}}),
                json!({"metadata": {"namespace": "forgejo", "name": "shared"},
                    "spec": {"accessModes": ["ReadWriteMany"], "volumeName": "pvc-2"}}),
            ],
            ..World::default()
        }
    }

    fn group(window: Option<&str>) -> Group {
        let mut g: Group = serde_json::from_value(json!({
            "role": "worker", "size": 2,
            "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["nbg1"]}],
        }))
        .unwrap();
        g.rotate_window = window.map(String::from);
        g
    }

    fn node(moving: Option<&Moving>) -> Value {
        let mut n = json!({"metadata": {"name": "w-1", "annotations": {}}, "spec": {"unschedulable": true}});
        if let Some(m) = moving {
            n["metadata"]["annotations"][MOVING_ANNOTATION] = json!(m.to_text());
        }
        n
    }

    #[test]
    fn a_pod_on_a_shared_or_no_volume_is_no_single() {
        let w = world(vec![
            pod("forgejo-a", "w-1", "data", Some(100)),
            pod("web-a", "w-1", "shared", Some(100)),
        ]);
        let pods: Vec<&Value> = w.pods.iter().collect();
        let s = singles(&pods, &w);
        assert_eq!(s.len(), 1);
        assert_eq!(name(s[0]), "forgejo-a");
        assert_eq!(workload(s[0]), "forgejo/forgejo");
    }

    #[test]
    fn singles_move_one_at_a_time_then_the_rest_drains() {
        let g = group(None);
        let mut w = world(vec![pod("forgejo-a", "w-1", "data", Some(100))]);
        let pods: Vec<Value> = w.pods.clone();
        let refs: Vec<&Value> = pods.iter().collect();
        let Some(actions) = next(&w, "workers", &g, &node(None), &refs) else {
            panic!()
        };
        let [Action::Move { moving }] = actions.as_slice() else {
            panic!("{actions:?}")
        };
        assert_eq!(moving.pod, "forgejo/forgejo-a");
        assert_eq!(moving.claims, ["data"]);
        assert_eq!(moving.since, NOW);
        assert!(moving.planned);

        // Deleted and gone: waiting for it to be Ready elsewhere.
        let mut m = moving.clone();
        m.since = NOW - 40;
        let marked = node(Some(&m));
        w.pods.clear();
        assert_eq!(next(&w, "workers", &g, &marked, &[]), Some(Vec::new()));
        // Its delete didn't go through: again.
        assert!(matches!(
            next(&w, "workers", &g, &marked, &refs).as_deref(),
            Some([Action::Move { .. }])
        ));
        // Not Ready yet on w-2.
        w.pods = vec![pod("forgejo-b", "w-2", "data", None)];
        assert_eq!(next(&w, "workers", &g, &marked, &[]), Some(Vec::new()));
        // Ready 5 s ago: down for 35 s.
        w.pods = vec![pod("forgejo-b", "w-2", "data", Some(5))];
        let Some(actions) = next(&w, "workers", &g, &marked, &[]) else {
            panic!()
        };
        assert_eq!(
            actions,
            [Action::Moved {
                moving: m.clone(),
                to: Some("w-2".into()),
                gap: Some(35)
            }]
        );
        // None left: the rest is drained.
        assert_eq!(next(&w, "workers", &g, &node(None), &[]), None);
        // Never back: said after MOVE_WAIT, and the drain goes on.
        w.pods.clear();
        m.since = NOW - MOVE_WAIT - 1;
        assert!(matches!(
            next(&w, "workers", &g, &node(Some(&m)), &[]).as_deref(),
            Some([Action::Moved {
                to: None,
                gap: None,
                ..
            }])
        ));
    }

    #[test]
    fn planned_moves_wait_for_the_rotate_window() {
        let w = world(vec![pod("forgejo-a", "w-1", "data", Some(100))]);
        let refs: Vec<&Value> = w.pods.iter().collect();
        // NOW is 08:00 UTC.
        let actions = next(
            &w,
            "workers",
            &group(Some("02:00-05:00")),
            &node(None),
            &refs,
        );
        assert!(
            matches!(
                actions.as_deref(),
                Some([Action::Report {
                    reason: "MoveWaits",
                    ..
                }])
            ),
            "{actions:?}"
        );
        let actions = next(
            &w,
            "workers",
            &group(Some("07:00-09:00")),
            &node(None),
            &refs,
        );
        assert!(matches!(actions.as_deref(), Some([Action::Move { .. }])));
    }

    #[test]
    fn an_unplanned_move_is_measured_from_when_its_node_went_down() {
        let mut w = world(vec![pod("forgejo-a", "w-1", "data", Some(900))]);
        let mut dead = node(None);
        dead["status"] = json!({"conditions": [
            {"type": "Ready", "status": "Unknown", "lastTransitionTime": at(70)}
        ]});
        let refs: Vec<&Value> = w.pods.iter().collect();
        let moves = of_dead(&w, "workers", &dead, &refs);
        assert_eq!(moves.len(), 1);
        assert_eq!(moves[0].since, NOW - 70);
        assert!(!moves[0].planned);
        w.moves = moves.clone();
        // The old pod, still on the dead node, doesn't count.
        assert!(unplanned(&w).is_empty());
        w.pods = vec![pod("forgejo-b", "w-2", "data", Some(10))];
        assert_eq!(
            unplanned(&w),
            [Action::Moved {
                moving: moves[0].clone(),
                to: Some("w-2".into()),
                gap: Some(60)
            }]
        );
    }
}
