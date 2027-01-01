// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What the autoscaler does next, from what it sees: a pure function of
//! the cluster's Nodes, Pods and volumes, and the providers' servers, so
//! every decision is tested without a cluster.
//!
//! A node of a group (worker or ingress) is dead when
//!
//! * forcefully killed: its server is gone, its server is off and it's
//!   not Ready, or it's been NotReady longer than the group's
//!   `dead_after`;
//! * gracefully killed: its Node was deleted (the [`FINALIZER`] keeps it
//!   until it's dealt with), or it's been cordoned and drained.
//!
//! A dead node is fenced: its server is powered off, then the Node is
//! tainted `node.kubernetes.io/out-of-service:NoExecute` and its pods are
//! deleted, so they and their volumes move at once, never with two
//! writers. Once its volumes are detached, its server and Node are
//! deleted. Meanwhile the group, short of a node, gets a new one where
//! the dead node's volumes are ([`placement`]).
//!
//! A group's size counts its live nodes and its servers that are still
//! joining. A server with the group's labels and no Node after
//! [`ORPHAN_AFTER`] is deleted. A group with `min` and `max` grows past
//! `min` for pods no node takes, and for lasting pressure ([`scaleup`]),
//! and shrinks back, slowly, when its nodes are idle ([`scaledown`]): a
//! node removed that way isn't dead and isn't replaced.
//!
//! Controllers are replaced on purpose, add first and one at a time,
//! keeping etcd's quorum ([`controller_changes`]); a dead one is fenced
//! and its etcd member removed before a new one joins. Out-of-date nodes are
//! rotated, one per group at a time, new before old ([`rotate`]). The
//! bastion, no node, is replaced add first by its server and Floating IP
//! ([`bastion`]). Copies piled up on one node by a death are spread
//! again, one at a time ([`spread`]).

use crate::bastion;
use crate::moves::{self, Moving};
use crate::placement::{self, Labels, Need, Place};
use crate::rotate;
use crate::scaledown;
use crate::scaleup::{self, Size};
use crate::spread;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use uz::kube::groups::{
    CheckIn, FINALIZER, FLOATING_IPS_ANNOTATION, GROUP_LABEL, Group, Groups, PROVIDER_LABEL,
    Purpose, REGION_LABEL, REPLACE_ANNOTATION, Role, SERVER_CLUSTER_LABEL, SERVER_GROUP_LABEL,
    parse_duration,
};

/// The taint that lets a dead node's pods and volumes go at once.
pub const OUT_OF_SERVICE: &str = "node.kubernetes.io/out-of-service";
pub const OUT_OF_SERVICE_VALUE: &str = "nodeshutdown";
/// When the autoscaler declared a node dead (seconds since the epoch) and
/// why, and the volumes its pods had, which its replacement has to reach.
pub const DEAD_ANNOTATION: &str = "uzcode.ai/dead";
pub const NEEDS_ANNOTATION: &str = "uzcode.ai/needs";
/// The label k3s's CSI driver for Hetzner gave hand-made nodes before
/// [`PROVIDER_LABEL`].
const OLD_PROVIDER_LABEL: &str = "provider";
const UNSCHEDULABLE_TAINT: &str = "node.kubernetes.io/unschedulable";

/// A server with the group's labels and no Node this long is deleted; a
/// younger one is still joining.
pub const ORPHAN_AFTER: i64 = 10 * 60;
/// A node cordoned and drained this long is gone on purpose.
pub const DRAINED_AFTER: i64 = 2 * 60;
/// A fenced node whose volumes are still attached after this is deleted
/// anyway.
pub const RELEASE_AFTER: i64 = 3 * 60;

/// Why a node is dead.
#[derive(Debug, Clone, PartialEq)]
pub enum Death {
    /// Its Node was deleted.
    Deleted,
    /// Its server is gone.
    ServerGone,
    /// Its server is off and it isn't Ready.
    PoweredOff,
    /// NotReady this many seconds.
    NotReady(i64),
    /// Cordoned and drained.
    Drained,
}

impl Death {
    pub fn tag(&self) -> &'static str {
        match self {
            Death::Deleted => "deleted",
            Death::ServerGone => "server-gone",
            Death::PoweredOff => "powered-off",
            Death::NotReady(_) => "not-ready",
            Death::Drained => "drained",
        }
    }

    pub fn text(&self) -> String {
        match self {
            Death::Deleted => "its Node was deleted".into(),
            Death::ServerGone => "its server is gone".into(),
            Death::PoweredOff => "its server is off".into(),
            Death::NotReady(secs) => format!("NotReady for {}m{:02}s", secs / 60, secs % 60),
            Death::Drained => "cordoned and drained".into(),
        }
    }
}

/// A server at its provider.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerRef {
    pub provider: String,
    pub id: String,
    pub name: String,
    pub location: String,
    pub off: bool,
}

impl ServerRef {
    pub(crate) fn of(s: &cloud::Server) -> ServerRef {
        ServerRef {
            provider: s.provider.clone(),
            id: s.id.clone(),
            name: s.name.clone(),
            location: s.location.clone(),
            off: matches!(s.status.as_str(), "off" | "stopped"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Put the [`FINALIZER`] on a group's node.
    Finalize { node: String },
    /// Take it off a node no group of ours has any more.
    Unfinalize { node: String },
    /// Power the server off (unless it's gone or off), taint the Node
    /// out-of-service and delete its pods.
    Fence {
        group: String,
        node: String,
        why: Death,
        server: Option<ServerRef>,
        needs: Vec<Need>,
        /// Its single-pod workloads, measured until they're back
        /// ([`moves`]).
        moves: Vec<Moving>,
    },
    /// Delete a fenced node's server and Node.
    Release {
        group: String,
        node: String,
        server: Option<ServerRef>,
    },
    /// Make a node of the group in the first of `places` with room.
    Create {
        group: String,
        places: Vec<Place>,
        why: String,
        /// `size` (short of its size or `min`), `pending` (pods no node
        /// takes) or `pressure`.
        cause: &'static str,
    },
    /// Delete a server with the group's labels that never became a Node.
    DeleteOrphan {
        group: String,
        server: ServerRef,
        age: i64,
    },
    /// Cordon an idle node, mark it [`scaledown::REMOVING_ANNOTATION`]
    /// and evict what's left on it.
    ScaleDown {
        group: String,
        node: String,
        why: String,
    },
    /// Evict these pods (`namespace/name`) of a node being removed, as
    /// their PodDisruptionBudgets allow.
    Drain {
        group: String,
        node: String,
        pods: Vec<String>,
    },
    /// Delete a drained node's server, then its Node: no replacement.
    Remove {
        group: String,
        node: String,
        server: Option<ServerRef>,
    },
    /// Give up removing a node: uncordon it and mark when.
    Undo {
        group: String,
        node: String,
        why: String,
    },
    /// Give a group's Floating IP to one of its nodes: a free one, or one
    /// on a node that can't keep it (dead, going, not Ready).
    Assign {
        group: String,
        /// The address, and what the provider calls it.
        ip: String,
        ip_id: String,
        purpose: &'static str,
        node: String,
        server: ServerRef,
        /// The node it's taken from, if a node of the group holds it.
        from: Option<String>,
    },
    /// Retire a controller being replaced (#101): cordon it, mark it
    /// [`RETIRING_ANNOTATION`] and evict these pods; with `remove_member`,
    /// have k3s remove its etcd member ([`ETCD_REMOVE_ANNOTATION`]) and,
    /// once it's gone, delete its server and Node.
    Retire {
        group: String,
        node: String,
        pods: Vec<String>,
        remove_member: bool,
        server: Option<ServerRef>,
    },
    /// Delete a replaced controller's server and Node: its etcd member is
    /// removed already.
    Replaced {
        group: String,
        node: String,
        server: Option<ServerRef>,
    },
    /// Have k3s remove a dead, fenced controller's etcd member
    /// ([`ETCD_REMOVE_ANNOTATION`]) and wait until it says it did (#124).
    RemoveMember { group: String, node: String },
    /// Delete a dead controller's server and Node: it's fenced, and no
    /// etcd member any more (#124).
    Dropped {
        group: String,
        node: String,
        server: Option<ServerRef>,
    },
    /// Mark an out-of-date node to be replaced ([`REPLACE_ANNOTATION`]):
    /// its successor comes up first ([`rotate`]).
    MarkReplace {
        group: String,
        node: String,
        why: String,
    },
    /// Rotate a node out now that its successor is Ready: cordon it, mark
    /// it [`rotate::ROTATING_ANNOTATION`] and evict these pods.
    Rotate {
        group: String,
        node: String,
        successor: String,
        pods: Vec<String>,
    },
    /// Delete a rotated-out node's server, then its Node; `took` is how
    /// long since it was marked.
    Rotated {
        group: String,
        node: String,
        server: Option<ServerRef>,
        took: Option<i64>,
    },
    /// Move a single-pod workload off a cordoned node being drained
    /// (#108): mark the node [`moves::MOVING_ANNOTATION`] and delete the
    /// pod.
    Move { moving: Moving },
    /// A single-pod workload is back on another node (`to`), down `gap`
    /// seconds, or isn't after its wait (`None`). A planned move's node
    /// loses its [`moves::MOVING_ANNOTATION`].
    Moved {
        moving: Moving,
        to: Option<String>,
        gap: Option<i64>,
    },
    /// Delete a bastion's server that holds none of its group's IPs any
    /// more: the one a new bastion replaced, or a new one that never
    /// checked in ([`bastion`]). Its check-in goes with it.
    DeleteBastion {
        group: String,
        server: ServerRef,
        why: String,
        /// A new one that never checked in (with the vault's keys).
        missed: bool,
    },
    /// Evict a copy of a workload from a node with more of its copies
    /// than its host spread allows, so the scheduler puts it on one of
    /// `to` ([`spread`], #158).
    Spread {
        workload: String,
        pod: String,
        node: String,
        to: Vec<String>,
        why: String,
    },
    /// Say something on the group's events, with no change.
    Report {
        group: String,
        reason: &'static str,
        message: String,
    },
}

/// What the autoscaler sees.
#[derive(Debug, Clone, Default)]
pub struct World {
    /// Seconds since the epoch.
    pub now: i64,
    pub cluster_id: String,
    pub groups: Groups,
    pub nodes: Vec<Value>,
    pub pods: Vec<Value>,
    pub pvcs: Vec<Value>,
    pub pvs: Vec<Value>,
    /// The StorageClasses, for where a claim not bound yet can be made.
    pub classes: Vec<Value>,
    pub attachments: Vec<Value>,
    /// Each provider's servers; `None` when they couldn't be listed.
    pub servers: BTreeMap<String, Option<Vec<cloud::Server>>>,
    /// When each server (`provider/id`) was first seen, for a provider
    /// that doesn't say when it made one.
    pub first_seen: BTreeMap<String, i64>,
    /// Each provider's server types, as `cloud::Provider::list_server_types`
    /// has them, for the size of a new node.
    pub catalog: BTreeMap<String, Vec<Value>>,
    /// Each node's CPU and memory in use, from metrics-server.
    pub usage: BTreeMap<String, Size>,
    /// The groups under pressure: since when, and how ([`pressures`]).
    pub pressure: BTreeMap<String, (i64, String)>,
    /// Since when each node idle now has been ([`scaledown::idle_now`]).
    pub idle_since: BTreeMap<String, i64>,
    /// The Floating IPs of each provider a group has one at; `None` when
    /// they couldn't be listed.
    pub floating_ips: BTreeMap<String, Option<Vec<cloud::FloatingIp>>>,
    /// The single-pod workloads a dead node's fencing moved that aren't
    /// back yet, which the autoscaler remembers ([`moves::unplanned`]).
    pub moves: Vec<Moving>,
    /// What each bastion group's new bastion comes up with, as `uz
    /// bastion apply` delivered it (the bundle, TOML), by group.
    pub bastion_bundles: BTreeMap<String, String>,
    /// What new bastions said once they were up, by server name.
    pub checkins: BTreeMap<String, CheckIn>,
    /// When each bastion group last had a new bastion that never checked
    /// in, which the autoscaler remembers.
    pub bastion_misses: BTreeMap<String, i64>,
    /// Whether each controller's API answered `/readyz` this round, by
    /// node name; a controller not asked isn't in it (#112).
    pub api_ready: BTreeMap<String, bool>,
    /// The node the autoscaler acting now runs on: the API's Floating IP
    /// goes elsewhere, so the controller holding it never takes the Lease
    /// down with it (#112).
    pub leader_node: Option<String>,
    /// The pod of the autoscaler acting now (`namespace/name`): moved to
    /// spread its workload only when no other copy can go ([`spread`]).
    pub leader_pod: Option<String>,
    /// When a copy of each workload was last moved to spread it
    /// ([`spread`]), which the autoscaler remembers.
    pub spread_at: BTreeMap<String, i64>,
}

/// Whether a controller's API answers, as far as this round knows: one
/// that failed `/readyz` doesn't, whatever its Node says.
pub(crate) fn api_answers(world: &World, node: &str) -> bool {
    world.api_ready.get(node) != Some(&false)
}

/// A group whose nodes the autoscaler makes, fences and replaces as
/// [`decide`] says. Controllers are replaced one at a time, keeping etcd's
/// quorum ([`controller_changes`]), and the bastion, no node, by its
/// server and Floating IP ([`bastion`]).
pub fn managed(group: &Group) -> bool {
    matches!(group.role, Role::Worker | Role::Ingress)
}

/// k3s's condition on a controller's Node: its etcd member votes (it's
/// no learner any more).
const ETCD_VOTER: &str = "EtcdIsVoter";
/// k3s removes a controller's etcd member once its Node has this
/// (`true`), then names the member it removed in the other.
pub const ETCD_REMOVE_ANNOTATION: &str = "etcd.k3s.cattle.io/remove";
pub const ETCD_REMOVED_ANNOTATION: &str = "etcd.k3s.cattle.io/removed-node-name";
/// k3s names a controller's etcd member on its Node once its etcd started,
/// and takes the name off once the member is removed.
const ETCD_NAME_ANNOTATION: &str = "etcd.k3s.cattle.io/node-name";
/// On the controller that reset etcd's quorum (#104): when (seconds since
/// the epoch). Every other controller made before is no etcd member any
/// more. uzcoded's quorum recovery puts it there.
pub const ETCD_RESET_ANNOTATION: &str = "uzcode.ai/etcd-reset";
/// On a controller being replaced: since when it's cordoned and drained.
pub const RETIRING_ANNOTATION: &str = "uzcode.ai/retiring";
/// How long a retiring controller's pods get to go before its etcd member
/// is removed anyway; what's left goes with its Node.
pub const RETIRE_DRAIN_FOR: i64 = 5 * 60;

fn stamp(node: &Value, key: &str) -> Option<i64> {
    let text = node["metadata"]["annotations"][key].as_str()?;
    Some(text.trim().parse().unwrap_or(0))
}

/// Since when a node is to be replaced ([`REPLACE_ANNOTATION`]), if it is.
pub fn replacing(node: &Value) -> Option<i64> {
    stamp(node, REPLACE_ANNOTATION)
}

fn retiring(node: &Value) -> Option<i64> {
    stamp(node, RETIRING_ANNOTATION)
}

/// Whether a controller's etcd member votes, as k3s says.
fn voter(node: &Value) -> bool {
    node["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["type"] == ETCD_VOTER && c["status"] == "True")
}

/// Since when a controller's etcd member is what it is (voter or not).
fn voter_since(node: &Value) -> Option<i64> {
    node["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|c| c["type"] == ETCD_VOTER)?["lastTransitionTime"]
        .as_str()
        .and_then(epoch)
}

/// Whether k3s removed a controller's etcd member.
fn member_removed(node: &Value) -> bool {
    node["metadata"]["annotations"][ETCD_REMOVED_ANNOTATION]
        .as_str()
        .is_some_and(|n| !n.is_empty())
}

pub(crate) fn text<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_str()
}

pub(crate) fn epoch(time: &str) -> Option<i64> {
    uz::kube::groups::created_epoch(time)
}

pub(crate) fn name(node: &Value) -> &str {
    text(node, &["metadata", "name"]).unwrap_or_default()
}

pub(crate) fn label<'a>(node: &'a Value, key: &str) -> Option<&'a str> {
    node["metadata"]["labels"][key].as_str()
}

pub fn labels(node: &Value) -> Labels {
    node["metadata"]["labels"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
        .collect()
}

fn taints(node: &Value) -> Vec<Value> {
    node["spec"]["taints"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

pub fn fenced(node: &Value) -> bool {
    taints(node).iter().any(|t| t["key"] == OUT_OF_SERVICE)
        && node["metadata"]["annotations"][DEAD_ANNOTATION].is_string()
}

/// When it was fenced, from [`DEAD_ANNOTATION`] (`<epoch> <why>`).
fn fenced_at(node: &Value) -> Option<i64> {
    node["metadata"]["annotations"][DEAD_ANNOTATION]
        .as_str()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

pub(crate) fn deleting(node: &Value) -> bool {
    node["metadata"]["deletionTimestamp"].is_string()
}

fn has_finalizer(node: &Value) -> bool {
    node["metadata"]["finalizers"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|f| f == FINALIZER)
}

/// Whether it's Ready, and since when its Ready condition is what it is.
pub(crate) fn readiness(node: &Value) -> (bool, Option<i64>) {
    let ready = node["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["type"] == "Ready");
    match ready {
        Some(c) => (
            c["status"] == "True",
            c["lastTransitionTime"].as_str().and_then(epoch),
        ),
        None => (
            false,
            text(node, &["metadata", "creationTimestamp"]).and_then(epoch),
        ),
    }
}

/// Whether a pod is one only its node runs: a DaemonSet's or a static one.
pub(crate) fn node_bound(pod: &Value) -> bool {
    pod["metadata"]["ownerReferences"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|o| o["kind"] == "DaemonSet" || o["kind"] == "Node")
        || pod["metadata"]["annotations"]["kubernetes.io/config.mirror"].is_string()
}

pub(crate) fn finished(pod: &Value) -> bool {
    matches!(
        pod["status"]["phase"].as_str(),
        Some("Succeeded" | "Failed")
    )
}

/// What a node's server looks like at its provider.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Lookup {
    Found(ServerRef),
    Gone,
    Unknown,
}

/// Each provider's list, unless it can't be trusted: a list that has none
/// of the two or more nodes that say they're there is a wrong token or
/// project, not every server gone at once.
pub(crate) fn trusted_servers(world: &World) -> BTreeMap<String, Option<Vec<cloud::Server>>> {
    let mut out = world.servers.clone();
    for (provider, servers) in out.iter_mut() {
        let Some(list) = servers else { continue };
        let claimed: Vec<&str> = world
            .nodes
            .iter()
            .filter(|n| provider_of(n) == Some(provider.as_str()))
            .map(name)
            .collect();
        if claimed.len() >= 2 && !claimed.iter().any(|n| list.iter().any(|s| s.name == *n)) {
            *servers = None;
        }
    }
    out
}

pub(crate) fn provider_of(node: &Value) -> Option<&str> {
    label(node, PROVIDER_LABEL).or(label(node, OLD_PROVIDER_LABEL))
}

pub(crate) fn lookup(
    node: &Value,
    servers: &BTreeMap<String, Option<Vec<cloud::Server>>>,
) -> Lookup {
    let node_name = name(node);
    let find =
        |list: &Vec<cloud::Server>| list.iter().find(|s| s.name == node_name).map(ServerRef::of);
    match provider_of(node) {
        Some(p) => match servers.get(p) {
            Some(Some(list)) => find(list).map_or(Lookup::Gone, Lookup::Found),
            _ => Lookup::Unknown,
        },
        None => {
            let mut all_listed = true;
            for list in servers.values() {
                match list {
                    Some(list) => {
                        if let Some(s) = find(list) {
                            return Lookup::Found(s);
                        }
                    }
                    None => all_listed = false,
                }
            }
            if all_listed && !servers.is_empty() {
                Lookup::Gone
            } else {
                Lookup::Unknown
            }
        }
    }
}

/// Whether a node of `group` is dead, and why.
pub(crate) fn death(
    node: &Value,
    group: &Group,
    server: &Lookup,
    pods: &[&Value],
    now: i64,
) -> Option<Death> {
    if deleting(node) {
        return Some(Death::Deleted);
    }
    let (ready, since) = readiness(node);
    match server {
        Lookup::Gone => return Some(Death::ServerGone),
        Lookup::Found(s) if s.off && !ready => return Some(Death::PoweredOff),
        _ => {}
    }
    if !ready {
        let dead_after = parse_duration(group.dead_after()).unwrap_or(300) as i64;
        let for_secs = now - since.unwrap_or(now);
        if for_secs > dead_after {
            return Some(Death::NotReady(for_secs));
        }
        return None;
    }
    let cordoned_at = taints(node)
        .iter()
        .find(|t| t["key"] == UNSCHEDULABLE_TAINT)
        .and_then(|t| t["timeAdded"].as_str().and_then(epoch));
    let drained = pods.iter().all(|p| node_bound(p) || finished(p));
    if node["spec"]["unschedulable"] == true
        && drained
        && cordoned_at.is_some_and(|t| now - t > DRAINED_AFTER)
    {
        return Some(Death::Drained);
    }
    None
}

/// A node that counts toward its group's size.
pub(crate) struct Member {
    /// Its Node's name; empty for a server not yet a node.
    pub(crate) name: String,
    pub(crate) provider: String,
    pub(crate) location: String,
    /// Its labels, if it can take pods now (Ready and schedulable), or
    /// will once it joins.
    pub(crate) takes_pods: Option<Labels>,
    /// Still coming up: a server not yet a node, a new node not Ready, or
    /// Ready so shortly the scheduler may not have tried it yet.
    pub(crate) coming_up: bool,
    /// What the pods on it ask for.
    pub(crate) used: Size,
    /// Since when it's Ready, if it is.
    pub(crate) ready_since: Option<i64>,
}

/// What the pods on a node ask for, the finished ones aside.
fn asked(pods: &[&Value]) -> Size {
    pods.iter()
        .filter(|p| !finished(p))
        .fold(Size::default(), |s, p| s.plus(scaleup::requests(p)))
}

/// A group's Ready, schedulable nodes, each with what its pods ask.
fn serving<'a>(
    world: &'a World,
    group_name: &str,
    pods_on: &BTreeMap<&str, Vec<&Value>>,
) -> Vec<(&'a Value, Size)> {
    world
        .nodes
        .iter()
        .filter(|n| label(n, GROUP_LABEL) == Some(group_name))
        .filter(|n| !fenced(n) && !deleting(n) && n["spec"]["unschedulable"] != true)
        .filter(|n| readiness(n).0)
        .map(|n| {
            let pods = pods_on.get(name(n)).cloned().unwrap_or_default();
            (n, asked(&pods))
        })
        .collect()
}

pub(crate) fn pods_by_node(pods: &[Value]) -> BTreeMap<&str, Vec<&Value>> {
    let mut on: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for pod in pods {
        if let Some(node) = text(pod, &["spec", "nodeName"]) {
            on.entry(node).or_default().push(pod);
        }
    }
    on
}

/// The live nodes and the pods placed on them, for a pending pod's spread
/// and pod affinity.
fn scene(world: &World) -> scaleup::Scene<'_> {
    let live: Vec<&Value> = world
        .nodes
        .iter()
        .filter(|n| !fenced(n) && !deleting(n))
        .collect();
    let index: BTreeMap<&str, usize> = live.iter().enumerate().map(|(i, n)| (name(n), i)).collect();
    scaleup::Scene {
        nodes: live.iter().map(|n| labels(n)).collect(),
        pods: world
            .pods
            .iter()
            .filter(|p| !finished(p) && !p["metadata"]["deletionTimestamp"].is_string())
            .filter_map(|p| Some((p, *index.get(text(p, &["spec", "nodeName"])?)?)))
            .collect(),
    }
}

/// `a, b, c and 4 more`.
fn some(pods: &[String]) -> String {
    let mut text = pods.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if pods.len() > 3 {
        text.push_str(&format!(" and {} more", pods.len() - 3));
    }
    text
}

/// What a group that follows the load and is at least at `min` needs for
/// it: nodes for the pending pods (`stuck`) no node coming up takes, up to
/// `max`; else one more after [`scaleup::PRESSURE_FOR`] of pressure.
fn load(
    world: &World,
    group_name: &str,
    group: &Group,
    mine: &[Member],
    stuck: &[scaleup::Waiting],
    room_of: &dyn Fn(&str, &Group, &Place) -> Option<Size>,
    reports: &mut Vec<Action>,
) -> Vec<Action> {
    let max = group.max.unwrap_or_default() as usize;
    let room = max.saturating_sub(mine.len());
    let count = |location: &str| mine.iter().filter(|m| m.location == location).count();
    let size = |p: &Place| room_of(group_name, group, p);
    let mut creates = Vec::new();
    if !stuck.is_empty() {
        let coming: Vec<(Place, Option<Size>)> = mine
            .iter()
            .filter(|m| m.coming_up && m.takes_pods.is_some())
            .map(|m| {
                let place = (m.provider.clone(), m.location.clone());
                let free = size(&place).map(|s| s.minus(m.used));
                (place, free)
            })
            .collect();
        let plan = scaleup::plan(stuck, &coming, &size, &count, room);
        for (places, pods) in plan.new {
            creates.push(Action::Create {
                group: group_name.into(),
                places,
                why: format!(
                    "for {} pending pod(s) no node takes: {}",
                    pods.len(),
                    some(&pods)
                ),
                cause: "pending",
            });
        }
        if !plan.left.is_empty() {
            reports.push(Action::Report {
                group: group_name.into(),
                reason: "AtMax",
                message: format!(
                    "{} pending pod(s) need another node, and {group_name} is at its max \
                     ({max}): {}",
                    plan.left.len(),
                    some(&plan.left)
                ),
            });
        }
        return creates;
    }
    let Some((since, how)) = world.pressure.get(group_name) else {
        return creates;
    };
    // The pressure has to outlast the newest node, which takes its share
    // of new pods.
    let settled = mine.iter().filter_map(|m| m.ready_since).max().unwrap_or(0);
    let lasted = world.now - since.max(&settled);
    if lasted < scaleup::PRESSURE_FOR || mine.iter().any(|m| m.coming_up) {
        return creates;
    }
    if room == 0 {
        reports.push(Action::Report {
            group: group_name.into(),
            reason: "AtMax",
            message: format!("under pressure ({how}), and at its max ({max})"),
        });
        return creates;
    }
    match placement::choose(group_name, group, count, &[], &[]) {
        Ok(places) => creates.push(Action::Create {
            group: group_name.into(),
            places,
            why: format!("under pressure for {}m: {how}", lasted / 60),
            cause: "pressure",
        }),
        Err(why) => reports.push(Action::Report {
            group: group_name.into(),
            reason: "NoPlace",
            message: format!("under pressure ({how}), and no place for another node: {why}"),
        }),
    }
    creates
}

/// The groups that follow the load and whose nodes are under pressure
/// now ([`scaleup::pressure`]), and how.
pub fn pressures(world: &World) -> BTreeMap<String, String> {
    let pods_on = pods_by_node(&world.pods);
    world
        .groups
        .iter()
        .filter(|(_, g)| managed(g) && scaleup::scalable(g))
        .filter_map(|(name, _)| {
            let nodes = serving(world, name, &pods_on);
            Some((name.clone(), scaleup::pressure(&nodes, &world.usage)?))
        })
        .collect()
}

/// The group's Floating IPs (addresses) a node's server holds now.
pub(crate) fn held_by(world: &World, group: &Group, server: &ServerRef) -> Vec<String> {
    let Some(Some(list)) = world.floating_ips.get(&server.provider) else {
        return Vec::new();
    };
    group
        .floating_ips
        .iter()
        .filter(|ip| !ip.ip.is_empty())
        .filter(|ip| {
            list.iter()
                .any(|f| f.ip == ip.ip && f.server.as_deref() == Some(server.id.as_str()))
        })
        .map(|ip| ip.ip.clone())
        .collect()
}

/// The IPs a node going on purpose (its Node deleted, or drained) still
/// serves: it's Ready, its server runs, and it holds some of its group's
/// Floating IPs. Such a node is replaced add first.
fn handing_over(
    world: &World,
    group: &Group,
    node: &Value,
    why: &Death,
    server: &Lookup,
) -> Option<Vec<String>> {
    if !matches!(why, Death::Deleted | Death::Drained) || !readiness(node).0 {
        return None;
    }
    let Lookup::Found(s) = server else {
        return None;
    };
    let ips = held_by(world, group, s);
    (!s.off && !ips.is_empty()).then_some(ips)
}

/// Whether a provider's Floating IP can go to a server.
fn reaches(ip: &cloud::FloatingIp, server: &ServerRef) -> bool {
    ip.provider == server.provider
        && cloud::Provider::parse(&server.provider)
            .is_ok_and(|p| p.network_zone(&server.location) == ip.network_zone)
}

/// Whether a node's host answers on a group's Floating IP, as its uzcoded
/// says ([`FLOATING_IPS_ANNOTATION`]). A node that says nothing (an
/// older uzcoded) is taken at its word for the edge's IPs, never for the
/// API's: kubectl through it would just time out (#112).
fn answers_on(node: &Value, ip: &uz::kube::groups::FloatingIp) -> bool {
    // An egress IP is never on an interface: the holder only sends from
    // it (SNAT), and the replies are its connections' (#113).
    if ip.purpose == Purpose::Egress {
        return true;
    }
    match node["metadata"]["annotations"][FLOATING_IPS_ANNOTATION].as_str() {
        Some(list) => list.split(',').any(|a| a.trim() == ip.ip),
        None => ip.purpose != Purpose::Api,
    }
}

/// What [`ip_moves`] decided: the IPs to give, what to say, and whether an
/// IP waits for a node coming up (so the next round comes sooner).
#[derive(Debug, Default)]
pub struct IpMoves {
    pub assigns: Vec<Action>,
    pub reports: Vec<Action>,
    /// Each group's IPs held by a node that can serve them.
    pub held: BTreeMap<String, usize>,
    pub waiting: bool,
}

/// Where each group's Floating IPs go (#100). An IP is held when it's on
/// the server of a node of its group that can serve it: Ready,
/// schedulable, not fenced, deleted, being removed or to be replaced
/// ([`REPLACE_ANNOTATION`]), its server on. Any
/// other IP is free, and goes to such a node that holds the fewest of the
/// group's IPs, in its network zone. One taken from a node that still
/// serves (going on purpose, or cordoned) only goes to a node Ready for
/// [`scaleup::SETTLE`], so its pods are up first. The API's IP (#112) is
/// held by a controller whose API answers `/readyz` ([`World::api_ready`])
/// and not the one the autoscaler runs on, while another can take it, so a
/// controller retiring or failing moves it at once. Nothing here frees or
/// deletes an IP: a node that goes leaves it on its server until it's
/// moved, and its server is deleted only after it's taken off.
pub fn ip_moves(world: &World) -> IpMoves {
    let servers = trusted_servers(world);
    let leader = world.leader_node.as_deref();
    let mut out = IpMoves::default();
    // The bastion's IP goes to a new bastion once it checked in
    // ([`bastion`]): no node holds it.
    for (group_name, group) in world.groups.iter().filter(|(_, g)| g.role != Role::Bastion) {
        let wanted: Vec<_> = group
            .floating_ips
            .iter()
            .filter(|ip| !ip.ip.is_empty())
            .collect();
        if wanted.is_empty() {
            continue;
        }
        struct Holder<'a> {
            node: &'a str,
            value: &'a Value,
            server: ServerRef,
            /// Ready, its server on, not fenced: it answers on what it holds.
            serving: bool,
            /// Serving, and may take an IP.
            takes: bool,
            settled: bool,
            holds: usize,
        }
        let mut holders: Vec<Holder> = Vec::new();
        for node in world
            .nodes
            .iter()
            .filter(|n| label(n, GROUP_LABEL) == Some(group_name.as_str()))
        {
            let Lookup::Found(server) = lookup(node, &servers) else {
                continue;
            };
            let (ready, since) = readiness(node);
            // A controller whose API fails `/readyz` serves no API, Ready
            // or not: its IP moves at once, not after `dead_after` (#112).
            let serving = ready && !server.off && !fenced(node) && api_answers(world, name(node));
            let takes = serving
                && !deleting(node)
                && node["spec"]["unschedulable"] != true
                && scaledown::removing(node).is_none()
                && replacing(node).is_none();
            let settled = takes && since.is_none_or(|t| world.now - t >= scaleup::SETTLE);
            holders.push(Holder {
                node: name(node),
                value: node,
                server,
                serving,
                takes,
                settled,
                holds: 0,
            });
        }
        // First what's held, then the free ones to the nodes with fewest.
        let mut free = Vec::new();
        for ip in &wanted {
            let Some((provider, _)) = group.ip_home(ip) else {
                continue;
            };
            let Some(Some(list)) = world.floating_ips.get(&provider) else {
                continue;
            };
            let Some(found) = list.iter().find(|f| f.ip == ip.ip) else {
                out.reports.push(Action::Report {
                    group: group_name.clone(),
                    reason: "FloatingIpMissing",
                    message: format!(
                        "Floating IP {} for {} isn't one of {provider}'s; `uz kube group apply` \
                         makes the ones groups.yaml lists without an address",
                        ip.ip,
                        ip.purpose.name()
                    ),
                });
                continue;
            };
            let holder = found.server.as_deref().and_then(|id| {
                holders
                    .iter()
                    .position(|h| h.server.id == id && h.server.provider == found.provider)
            });
            // The API's IP leaves the autoscaler's own node once another
            // controller is settled to take it, so killing the one holding
            // it never also waits out the Lease (#112).
            let on_leader = |h: &Holder| ip.purpose == Purpose::Api && Some(h.node) == leader;
            match holder {
                Some(h)
                    if holders[h].takes
                        && answers_on(holders[h].value, ip)
                        && !(on_leader(&holders[h])
                            && holders.iter().any(|o| {
                                !on_leader(o)
                                    && o.settled
                                    && reaches(found, &o.server)
                                    && answers_on(o.value, ip)
                            })) =>
                {
                    holders[h].holds += 1;
                    *out.held.entry(group_name.clone()).or_default() += 1;
                }
                _ => free.push((ip, found, holder)),
            }
        }
        for (ip, found, holder) in free {
            let still_serving = holder.is_some_and(|h| holders[h].serving);
            let api = ip.purpose == Purpose::Api;
            let taker = holders
                .iter()
                .enumerate()
                .filter(|(i, h)| {
                    h.takes
                        && reaches(found, &h.server)
                        && answers_on(h.value, ip)
                        && Some(*i) != holder
                })
                .filter(|(_, h)| h.settled || !still_serving)
                .min_by_key(|(_, h)| (api && Some(h.node) == leader, h.holds))
                .map(|(i, _)| i);
            let Some(t) = taker else {
                // A node of the group coming up will take it.
                let coming = holders.iter().any(|h| h.takes && !h.settled)
                    || world.nodes.iter().any(|n| {
                        label(n, GROUP_LABEL) == Some(group_name.as_str())
                            && !readiness(n).0
                            && !fenced(n)
                            && text(n, &["metadata", "creationTimestamp"])
                                .and_then(epoch)
                                .is_some_and(|t| world.now - t < ORPHAN_AFTER)
                    })
                    || servers.values().flatten().flatten().any(|s| {
                        s.labels.get(SERVER_GROUP_LABEL) == Some(group_name)
                            && s.labels.get(SERVER_CLUSTER_LABEL) == Some(&world.cluster_id)
                            && !world.nodes.iter().any(|n| name(n) == s.name)
                    });
                out.waiting |= coming;
                continue;
            };
            holders[t].holds += 1;
            out.assigns.push(Action::Assign {
                group: group_name.clone(),
                ip: ip.ip.clone(),
                ip_id: found.id.clone(),
                purpose: ip.purpose.name(),
                node: holders[t].node.into(),
                server: holders[t].server.clone(),
                from: holder.map(|h| holders[h].node.to_string()),
            });
        }
    }
    out
}

/// Everything to do now, in order: give Floating IPs, release fenced
/// nodes, fence dead ones, make what groups are short of, delete orphans,
/// and keep finalizers.
pub fn decide(world: &World) -> Vec<Action> {
    let ip = ip_moves(world);
    let servers = trusted_servers(world);
    let pods_on = pods_by_node(&world.pods);
    let node_names: BTreeSet<&str> = world.nodes.iter().map(name).collect();

    let mut releases = Vec::new();
    let mut removals = Vec::new();
    let mut rotations = Vec::new();
    // Groups with a node dying, dead or being removed: none of theirs is
    // removed for being idle meanwhile.
    let mut busy: BTreeSet<&str> = BTreeSet::new();
    let mut fences = Vec::new();
    let mut reports = Vec::new();
    let mut finalizers = Vec::new();
    let mut members: BTreeMap<&str, Vec<Member>> = BTreeMap::new();
    // The volumes the dead nodes of each group had.
    let mut dead_needs: BTreeMap<&str, Vec<Need>> = BTreeMap::new();

    for node in &world.nodes {
        let node_name = name(node);
        let group = label(node, GROUP_LABEL)
            .and_then(|g| world.groups.get_key_value(g))
            .filter(|(_, g)| managed(g));
        let Some((group_name, group)) = group else {
            if has_finalizer(node) {
                finalizers.push(Action::Unfinalize {
                    node: node_name.into(),
                });
            }
            continue;
        };
        let pods = pods_on.get(node_name).cloned().unwrap_or_default();
        if fenced(node) {
            busy.insert(group_name);
            let needs: Vec<Need> = node["metadata"]["annotations"][NEEDS_ANNOTATION]
                .as_str()
                .and_then(|t| serde_json::from_str::<Vec<Value>>(t).ok())
                .unwrap_or_default()
                .iter()
                .filter_map(Need::from_json)
                .collect();
            dead_needs.entry(group_name).or_default().extend(needs);
            let attached = world
                .attachments
                .iter()
                .any(|a| a["spec"]["nodeName"] == node_name);
            let left = pods.iter().any(|p| !finished(p));
            let waited = fenced_at(node).is_some_and(|t| world.now - t > RELEASE_AFTER);
            if (!attached && !left) || waited {
                // Its server is deleted with it, so not while the provider
                // can't say where it is.
                let server = match lookup(node, &servers) {
                    Lookup::Found(s) => Some(Some(s)),
                    Lookup::Gone => Some(None),
                    Lookup::Unknown => None,
                };
                if let Some(server) = server {
                    releases.push(Action::Release {
                        group: group_name.clone(),
                        node: node_name.into(),
                        server,
                    });
                }
            }
            continue;
        }
        if rotate::rotating(node).is_some() {
            // Being rotated out, its successor Ready: never counted, and
            // fenced only if it dies on the way.
            let server = lookup(node, &servers);
            let dead = death(node, group, &server, &pods, world.now);
            if dead.is_none() || dead == Some(Death::Drained) {
                busy.insert(group_name);
                rotations.extend(rotate::step(world, group_name, group, node, &pods, &server));
                continue;
            }
        }
        if scaledown::removing(node).is_some() {
            // Leaving on purpose, not dead: never fenced, never counted.
            busy.insert(group_name);
            let server = match lookup(node, &servers) {
                Lookup::Found(s) => Some(Some(s)),
                Lookup::Gone => Some(None),
                Lookup::Unknown => None,
            };
            removals.extend(scaledown::step(
                world, group_name, group, node, &pods, server,
            ));
            continue;
        }
        if !deleting(node) && !has_finalizer(node) {
            finalizers.push(Action::Finalize {
                node: node_name.into(),
            });
        }
        let server = lookup(node, &servers);
        match death(node, group, &server, &pods, world.now) {
            Some(why) => {
                busy.insert(group_name);
                if let Some(ips) = handing_over(world, group, node, &why, &server) {
                    // Add first: it serves its IPs until a new node is
                    // Ready and holds them ([`ip_moves`]), and is fenced
                    // only then. Meanwhile it doesn't count, so the new
                    // node is made.
                    reports.push(Action::Report {
                        group: group_name.clone(),
                        reason: "Handover",
                        message: format!(
                            "{node_name} is going ({}) and holds {}: it keeps serving until \
                             a new node is Ready and holds them, then it goes",
                            why.text(),
                            ips.join(", ")
                        ),
                    });
                    continue;
                }
                let needs = placement::needs_of(&pods, &world.pvcs, &world.pvs, &world.classes);
                let gone = moves::of_dead(world, group_name, node, &pods);
                fences.push((group_name.as_str(), node, why, server, needs, gone));
            }
            None => {
                let (ready, since) = readiness(node);
                let schedulable = node["spec"]["unschedulable"] != true;
                // A node that just joined isn't Ready yet, nor has the
                // labels its zone and its CSI driver give it: it takes
                // pods in a moment, with the labels its place gives.
                let joining = text(node, &["metadata", "creationTimestamp"])
                    .and_then(epoch)
                    .is_some_and(|t| world.now - t < ORPHAN_AFTER);
                let location = label(node, REGION_LABEL).unwrap_or_default();
                let takes_pods = (schedulable && (ready || joining)).then(|| {
                    let mut l = match provider_of(node) {
                        Some(p) if !location.is_empty() => {
                            placement::labels_at(group_name, group, p, location)
                        }
                        _ => Labels::new(),
                    };
                    l.extend(labels(node));
                    l
                });
                let settled = ready && since.is_none_or(|t| world.now - t >= scaleup::SETTLE);
                members.entry(group_name).or_default().push(Member {
                    name: node_name.into(),
                    provider: provider_of(node).unwrap_or_default().into(),
                    location: location.into(),
                    takes_pods,
                    coming_up: joining && !settled,
                    used: asked(&pods),
                    ready_since: if ready { since } else { None },
                });
            }
        }
    }

    // A dead node deleted on purpose is always dealt with; the others only
    // while they're not half the cluster: that's the controllers or the
    // network failing, not the nodes, and fencing would make it worse.
    let suspect = fences
        .iter()
        .filter(|(_, _, why, _, _, _)| *why != Death::Deleted)
        .count();
    let limit = (world.nodes.len() / 2).max(1);
    let mut fence_actions = Vec::new();
    for (group_name, node, why, server, needs, gone) in fences {
        // A dead node not fenced now still counts: its pods stay on it
        // until it is, so a replacement wouldn't take them.
        let unfenced = Member {
            name: name(node).into(),
            provider: provider_of(node).unwrap_or_default().into(),
            location: label(node, REGION_LABEL).unwrap_or_default().into(),
            takes_pods: None,
            coming_up: false,
            used: Size::default(),
            ready_since: None,
        };
        if why != Death::Deleted && suspect > limit {
            members.entry(group_name).or_default().push(unfenced);
            continue;
        }
        let server = match server {
            Lookup::Found(s) => Some(s),
            Lookup::Gone => None,
            Lookup::Unknown if why == Death::Deleted => {
                // Its Node is going either way; the power comes off once
                // the provider answers.
                reports.push(Action::Report {
                    group: group_name.into(),
                    reason: "ProviderUnreachable",
                    message: format!(
                        "{} was deleted, but its server can't be looked up to power it off; \
                         trying again",
                        name(node)
                    ),
                });
                members.entry(group_name).or_default().push(unfenced);
                continue;
            }
            Lookup::Unknown => {
                reports.push(Action::Report {
                    group: group_name.into(),
                    reason: "ProviderUnreachable",
                    message: format!(
                        "{} is dead ({}), but its server can't be looked up to power it off \
                         first; it isn't fenced until it can be",
                        name(node),
                        why.text()
                    ),
                });
                members.entry(group_name).or_default().push(unfenced);
                continue;
            }
        };
        for need in needs.iter().filter(|n| n.local()) {
            reports.push(Action::Report {
                group: group_name.into(),
                reason: "LocalVolumeLost",
                message: format!(
                    "{} is dead, and volume {} of {} was only on it ({})",
                    name(node),
                    need.volume,
                    need.pod,
                    need.place()
                ),
            });
        }
        dead_needs
            .entry(group_name)
            .or_default()
            .extend(needs.iter().filter(|n| !n.local()).cloned());
        fence_actions.push(Action::Fence {
            group: group_name.into(),
            node: name(node).into(),
            why,
            server,
            needs,
            moves: gone,
        });
    }
    if suspect > limit {
        reports.push(Action::Report {
            group: String::new(),
            reason: "TooManyDead",
            message: format!(
                "{suspect} of {} nodes look dead at once; that's the network or the \
                 controllers, not the nodes, so none is fenced",
                world.nodes.len()
            ),
        });
    }

    // Servers of ours with no Node: joining, or orphans.
    let mut orphans = Vec::new();
    for list in servers.values().flatten() {
        for s in list {
            let ours = s.labels.get(SERVER_CLUSTER_LABEL) == Some(&world.cluster_id)
                && !world.cluster_id.is_empty();
            let Some(group_name) = s.labels.get(SERVER_GROUP_LABEL).filter(|_| ours) else {
                continue;
            };
            if node_names.contains(s.name.as_str()) {
                continue;
            }
            let made = s
                .created
                .as_deref()
                .and_then(epoch)
                .or_else(|| {
                    world
                        .first_seen
                        .get(&format!("{}/{}", s.provider, s.id))
                        .copied()
                })
                .unwrap_or(world.now);
            let age = world.now - made;
            match world.groups.get_key_value(group_name) {
                // A bastion is never a node ([`bastion`]).
                Some((_, group)) if group.role == Role::Bastion => {}
                Some((g, group)) if age <= ORPHAN_AFTER && managed(group) => {
                    members.entry(g).or_default().push(Member {
                        name: String::new(),
                        provider: s.provider.clone(),
                        location: s.location.clone(),
                        takes_pods: Some(placement::labels_at(g, group, &s.provider, &s.location)),
                        coming_up: true,
                        used: Size::default(),
                        ready_since: None,
                    });
                }
                _ if age > ORPHAN_AFTER => orphans.push(Action::DeleteOrphan {
                    group: group_name.clone(),
                    server: ServerRef::of(s),
                    age,
                }),
                _ => {}
            }
        }
    }

    // What a new node of a group holds in a place: its server type's size,
    // less what the DaemonSets on the group's nodes ask for.
    let sizes = scaleup::node_sizes(&world.catalog, &world.nodes, &servers);
    let mut overheads: BTreeMap<&str, Size> = BTreeMap::new();
    for node in &world.nodes {
        if let Some(g) = label(node, GROUP_LABEL) {
            let daemons: Vec<&Value> = pods_on
                .get(name(node))
                .into_iter()
                .flatten()
                .copied()
                .filter(|p| node_bound(p))
                .collect();
            let o = overheads.entry(g).or_default();
            *o = o.max(asked(&daemons));
        }
    }
    let room_of = |group_name: &str, group: &Group, place: &Place| -> Option<Size> {
        let offer = group.providers.iter().find(|o| o.name == place.0)?;
        let size = sizes.get(&format!("{}/{}", place.0, offer.server_type))?;
        Some(size.minus(overheads.get(group_name).copied().unwrap_or_default()))
    };

    // Pods the scheduler found no node for, each to the group whose new
    // node would take it, one with room under its max first.
    let scene = scene(world);
    let mut assigned: BTreeMap<&str, Vec<scaleup::Waiting>> = BTreeMap::new();
    let mut misses = Vec::new();
    for pod in world
        .pods
        .iter()
        .filter(|p| scaleup::unschedulable(p) && !node_bound(p))
    {
        let pod_name = format!(
            "{}/{}",
            text(pod, &["metadata", "namespace"]).unwrap_or_default(),
            name(pod)
        );
        let needs = placement::needs_of(&[pod], &world.pvcs, &world.pvs, &world.classes);
        let asks = scaleup::requests(pod);
        let mut takers = Vec::new();
        let mut miss: Option<(&str, scaleup::Miss)> = None;
        for (g, group) in world
            .groups
            .iter()
            .filter(|(_, g)| managed(g) && scaleup::scalable(g))
        {
            let room = |p: &Place| room_of(g, group, p);
            match scaleup::places_for(pod, g, group, asks, &needs, &room, &scene) {
                Ok(places) => {
                    let full = members.get(g.as_str()).map_or(0, Vec::len)
                        >= group.max.unwrap_or_default() as usize;
                    takers.push((full, g.as_str(), places));
                }
                Err(m) => {
                    if miss.as_ref().is_none_or(|(_, b)| m.rank() > b.rank()) {
                        miss = Some((g, m));
                    }
                }
            }
        }
        // Stable: on a tie, the first group by name.
        takers.sort_by_key(|(full, _, _)| *full);
        if let Some((_, g, places)) = takers.into_iter().next() {
            assigned.entry(g).or_default().push(scaleup::Waiting {
                pod: pod_name,
                asks,
                places,
            });
            continue;
        }
        let fixed = world
            .groups
            .iter()
            .filter(|(_, g)| managed(g) && !scaleup::scalable(g))
            .find(|(g, group)| {
                placement::places(group).iter().any(|(p, l)| {
                    placement::fits(pod, group, &placement::labels_at(g, group, p, l))
                })
            });
        let why = match (fixed, miss) {
            (Some((g, _)), _) => format!("it goes on {g}, which has a fixed size"),
            // The least telling miss, so it's every group's.
            (None, Some((_, m @ scaleup::Miss::Selector))) => m.text("every group"),
            (None, Some((g, m))) => m.text(g),
            (None, None) => "no group follows the load".into(),
        };
        misses.push(format!("{pod_name} ({why})"));
    }

    // Each group at its size, where its volumes are.
    let mut creates = Vec::new();
    let mut scale_downs = Vec::new();
    let pending: Vec<&Value> = world
        .pods
        .iter()
        .filter(|p| p["status"]["phase"] == "Pending" && text(p, &["spec", "nodeName"]).is_none())
        .collect();
    for (group_name, group) in world.groups.iter().filter(|(_, g)| managed(g)) {
        let mine = members.remove(group_name.as_str()).unwrap_or_default();
        let mut needs = dead_needs.remove(group_name.as_str()).unwrap_or_default();
        // Pods waiting for a node of this group with a volume bound to a
        // place: the dead node's, once they're made again.
        let waiting: Vec<&Value> = pending
            .iter()
            .copied()
            .filter(|p| {
                placement::places(group).iter().any(|(provider, location)| {
                    placement::fits(
                        p,
                        group,
                        &placement::labels_at(group_name, group, provider, location),
                    )
                })
            })
            .collect();
        for need in placement::needs_of(&waiting, &world.pvcs, &world.pvs, &world.classes) {
            if !needs.iter().any(|n| n.volume == need.volume) {
                needs.push(need);
            }
        }
        let uncovered: Vec<Need> = needs
            .iter()
            .filter(|n| !n.local())
            .filter(|n| {
                !mine
                    .iter()
                    .any(|m| m.takes_pods.as_ref().is_some_and(|l| n.met_by(l)))
            })
            .cloned()
            .collect();
        let wanted = group.floor() as usize;
        let (turn, under_way) = rotate::plan(
            world,
            &servers,
            &pods_on,
            group_name,
            group,
            &mine,
            busy.contains(group_name.as_str()),
        );
        if under_way {
            busy.insert(group_name);
        }
        rotations.extend(turn);
        let count = |location: &str| mine.iter().filter(|m| m.location == location).count();
        if mine.len() >= wanted {
            if scaleup::scalable(group) {
                let stuck_here = assigned.remove(group_name.as_str()).unwrap_or_default();
                let quiet = stuck_here.is_empty()
                    && waiting.is_empty()
                    && !world.pressure.contains_key(group_name)
                    && !busy.contains(group_name.as_str())
                    && !mine.iter().any(|m| m.coming_up);
                let made = load(
                    world,
                    group_name,
                    group,
                    &mine,
                    &stuck_here,
                    &room_of,
                    &mut reports,
                );
                if made.is_empty() && quiet {
                    // The volumes of the pods on the group's nodes.
                    let on_group: Vec<&Value> = mine
                        .iter()
                        .filter_map(|m| pods_on.get(m.name.as_str()))
                        .flatten()
                        .copied()
                        .filter(|p| !finished(p))
                        .collect();
                    let bound =
                        placement::needs_of(&on_group, &world.pvcs, &world.pvs, &world.classes);
                    let (pick, kept) =
                        scaledown::choose(world, group_name, group, &mine, &bound, &pods_on);
                    scale_downs.extend(pick);
                    reports.extend(kept);
                }
                creates.extend(made);
            } else if let Some(n) = uncovered.first() {
                reports.push(Action::Report {
                    group: group_name.clone(),
                    reason: "VolumeWaits",
                    message: format!(
                        "volume {} of {} needs a node where {}, and {group_name} has none \
                         there; it has a fixed size ({wanted}), so it waits for one there",
                        n.volume,
                        n.pod,
                        n.place()
                    ),
                });
            }
            continue;
        }
        // Short of its size: one node a round, where its volumes are. The
        // load is looked at again next round, with that node coming up.
        match placement::choose(group_name, group, count, &needs, &uncovered) {
            Ok(places) => {
                let why = match uncovered.first().or(needs.iter().find(|n| !n.local())) {
                    Some(n) => format!(
                        "{} of {wanted} nodes; volume {} of {} is where {}",
                        mine.len(),
                        n.volume,
                        n.pod,
                        n.place()
                    ),
                    None => format!("{} of {wanted} nodes", mine.len()),
                };
                creates.push(Action::Create {
                    group: group_name.clone(),
                    places,
                    why,
                    cause: "size",
                });
            }
            Err(why) => reports.push(Action::Report {
                group: group_name.clone(),
                reason: "NoPlace",
                message: format!(
                    "{group_name} has {} of {wanted} nodes and no place for another: {why}",
                    mine.len()
                ),
            }),
        }
    }
    if !misses.is_empty() {
        let n = misses.len();
        misses.truncate(3);
        reports.push(Action::Report {
            group: String::new(),
            reason: "NoGroupFits",
            message: format!(
                "{n} pending pod(s) no new node of a group that follows the load would take: {}",
                misses.join("; ")
            ),
        });
    }

    // The controllers, one change at a time.
    let controllers = controller_changes(world, &servers, &pods_on);

    // The bastion, by its server and Floating IP.
    let bastions = bastion::changes(world);

    reports.extend(ip.reports);
    ip.assigns
        .into_iter()
        .chain(releases)
        .chain(removals)
        .chain(fence_actions)
        .chain(creates)
        .chain(rotations)
        .chain(moves::unplanned(world))
        .chain(controllers)
        .chain(bastions)
        .chain(scale_downs)
        .chain(orphans)
        .chain(finalizers)
        .chain(spread::step(world))
        .chain(reports)
        .collect()
}

/// What each controllers' group does next (#101): at most one change, and
/// only while etcd's quorum doesn't hang on it.
///
/// A controller marked for replacement ([`REPLACE_ANNOTATION`], the
/// oldest mark first) is replaced add first: a new controller joins etcd
/// in a location with none (the one the old one leaves, else another),
/// and once it's a Ready voter for [`scaleup::SETTLE`], and the old one
/// holds none of the group's Floating IPs ([`ip_moves`] moves them), the
/// old one is cordoned and drained ([`RETIRE_DRAIN_FOR`] at most). Then,
/// while the others alone are still the group's size in Ready voters, its
/// etcd member is removed and its server and Node deleted. A group short
/// of its size gets a new controller the same way. Nothing changes while
/// a controller is joining or not a Ready voter.
///
/// A dead controller (#124) can't be added around: its etcd member still
/// counts toward the quorum. So it goes first, before anything else
/// changes: it's fenced (powered off, tainted out-of-service), k3s removes
/// its etcd member, and its server and Node are deleted, while a new
/// controller is made in the location it left (or another with none).
/// Dead ones go one at a time, and the new ones come once none is left.
/// None is touched while the Ready voters left aren't a quorum of etcd's
/// members: powering a member off then could take the quorum. After a
/// reset of the quorum ([`ETCD_RESET_ANNOTATION`]), the controllers made
/// before it are no members any more, so they go without k3s.
pub(crate) fn controller_changes(
    world: &World,
    servers: &BTreeMap<String, Option<Vec<cloud::Server>>>,
    pods_on: &BTreeMap<&str, Vec<&Value>>,
) -> Vec<Action> {
    world
        .groups
        .iter()
        .filter(|(_, g)| g.role == Role::Controller)
        .flat_map(|(group_name, group)| {
            controller_group(world, servers, pods_on, group_name, group)
        })
        .collect()
}

fn controller_group(
    world: &World,
    servers: &BTreeMap<String, Option<Vec<cloud::Server>>>,
    pods_on: &BTreeMap<&str, Vec<&Value>>,
    group_name: &str,
    group: &Group,
) -> Vec<Action> {
    let report = |reason: &'static str, message: String| {
        vec![Action::Report {
            group: group_name.into(),
            reason,
            message,
        }]
    };
    let server_of = |n: &Value| match lookup(n, servers) {
        Lookup::Found(s) => Some(Some(s)),
        Lookup::Gone => Some(None),
        Lookup::Unknown => None,
    };
    let unreachable = |n: &Value, what: &str| {
        report(
            "ProviderUnreachable",
            format!(
                "{} {what}, but its server can't be looked up; trying again",
                name(n)
            ),
        )
    };
    let nodes: Vec<&Value> = world
        .nodes
        .iter()
        .filter(|n| label(n, GROUP_LABEL) == Some(group_name))
        .collect();
    // Only a group that has the cluster's controllers: one made before
    // they're adopted (`uz kube group adopt`) would make a second set.
    let strays: Vec<&str> = world
        .nodes
        .iter()
        .filter(|n| label(n, uz::kube::groups::CONTROL_PLANE_LABEL) == Some("true"))
        .filter(|n| label(n, GROUP_LABEL) != Some(group_name))
        .map(name)
        .collect();
    if nodes.is_empty() {
        return Vec::new();
    }
    if !strays.is_empty() {
        return report(
            "Unadopted",
            format!(
                "{} {} no node of {group_name}, so its controllers aren't changed; \
                 `uz kube group adopt` puts them in",
                strays.join(", "),
                if strays.len() == 1 { "is" } else { "are" }
            ),
        );
    }
    // What's left to evict on a node: not its own pods, nor finished ones.
    let movable = |n: &Value| -> Vec<String> {
        pods_on
            .get(name(n))
            .into_iter()
            .flatten()
            .filter(|p| !node_bound(p) && !finished(p))
            .filter(|p| !p["metadata"]["deletionTimestamp"].is_string())
            .map(|p| {
                format!(
                    "{}/{}",
                    text(p, &["metadata", "namespace"]).unwrap_or_default(),
                    name(p)
                )
            })
            .collect()
    };

    // A replaced controller whose member k3s removed: its server and Node go.
    if let Some(n) = nodes
        .iter()
        .find(|n| replacing(n).is_some() && member_removed(n))
    {
        return match server_of(n) {
            Some(server) => vec![Action::Replaced {
                group: group_name.into(),
                node: name(n).into(),
                server,
            }],
            None => unreachable(n, "is out of etcd"),
        };
    }

    // The one being replaced: marked first, by name on a tie.
    let current = nodes
        .iter()
        .filter(|n| replacing(n).is_some() && !deleting(n))
        .min_by_key(|n| (replacing(n), name(n)))
        .copied();
    let healthy = |n: &Value| readiness(n).0 && voter(n) && !deleting(n);
    let wanted = group.floor() as usize;
    let quorum = wanted.max(1);

    // The dead: fenced already, or dead as a worker would be.
    let dead_why = |n: &Value| -> Option<Death> {
        let pods = pods_on.get(name(n)).cloned().unwrap_or_default();
        match death(n, group, &lookup(n, servers), &pods, world.now) {
            Some(Death::Drained) | None => None,
            why => why,
        }
    };
    let dead: Vec<&Value> = nodes
        .iter()
        .copied()
        .filter(|n| fenced(n) || dead_why(n).is_some())
        .collect();
    let is_dead = |n: &Value| dead.iter().any(|d| name(d) == name(n));
    // Whether its etcd member is still there: k3s removed none, its etcd
    // started, and no reset of the quorum since it was made, but on the
    // controller that reset it.
    let reset = nodes
        .iter()
        .filter_map(|n| Some((stamp(n, ETCD_RESET_ANNOTATION)?, name(n))))
        .max();
    let member = |n: &Value| -> bool {
        if member_removed(n) || !n["metadata"]["annotations"][ETCD_NAME_ANNOTATION].is_string() {
            return false;
        }
        match reset {
            Some((at, by)) => {
                name(n) == by
                    || text(n, &["metadata", "creationTimestamp"])
                        .and_then(epoch)
                        .is_some_and(|t| t > at)
            }
            None => true,
        }
    };
    let others: Vec<&Value> = nodes
        .iter()
        .copied()
        .filter(|n| Some(name(n)) != current.map(name) && !is_dead(n))
        .collect();
    let voters = others.iter().filter(|n| healthy(n)).count();
    // What isn't a Ready voter yet: servers with no Node, and the live
    // controllers not Ready voters.
    let joining: Vec<String> = servers
        .values()
        .flatten()
        .flatten()
        .filter(|s| {
            s.labels.get(SERVER_GROUP_LABEL).map(String::as_str) == Some(group_name)
                && s.labels.get(SERVER_CLUSTER_LABEL) == Some(&world.cluster_id)
                && !world.cluster_id.is_empty()
                && !world.nodes.iter().any(|n| name(n) == s.name)
        })
        .map(|s| s.name.clone())
        .chain(
            others
                .iter()
                .filter(|n| !healthy(n))
                .map(|n| name(n).to_string()),
        )
        .collect();
    // A new controller in a location with none: `first` if it's free.
    let create = |first: Option<&str>, why: String, cause: &'static str| -> Vec<Action> {
        let taken: BTreeSet<&str> = others
            .iter()
            .filter_map(|n| label(n, REGION_LABEL))
            .collect();
        let mut places: Vec<Place> = placement::places(group)
            .into_iter()
            .filter(|(_, l)| !taken.contains(l.as_str()))
            .collect();
        // Stable otherwise.
        places.sort_by_key(|(_, l)| Some(l.as_str()) != first);
        if places.is_empty() {
            return report(
                "NoPlace",
                format!(
                    "{group_name} needs another controller, and every location of the group has \
                     one already (one per location, so one going down never takes etcd's \
                     quorum); give the group another location"
                ),
            );
        }
        vec![Action::Create {
            group: group_name.into(),
            places,
            why,
            cause,
        }]
    };

    // A dead one, one at a time: the one furthest along first.
    let next = dead
        .iter()
        .copied()
        .min_by_key(|n| (!fenced(n), member(n), name(n)));
    if let Some(d) = next {
        let why = dead_why(d).map_or("fenced".into(), |w| w.text());
        // Out of etcd: its server and Node go, and with none dead left,
        // a new controller comes where it was.
        if fenced(d) && !member(d) {
            let mut out = match server_of(d) {
                Some(server) => vec![Action::Dropped {
                    group: group_name.into(),
                    node: name(d).into(),
                    server,
                }],
                None => unreachable(d, "is dead and out of etcd"),
            };
            if dead.len() == 1 && joining.is_empty() && others.len() < wanted {
                out.extend(create(
                    label(d, REGION_LABEL),
                    format!(
                        "{} is dead ({why}) and out of etcd: a new controller joins in its \
                         place ({} of {wanted} left)",
                        name(d),
                        others.len()
                    ),
                    "dead",
                ));
            }
            return out;
        }
        let names: Vec<&str> = dead.iter().map(|n| name(n)).collect();
        let (them, are) = if names.len() == 1 {
            (names[0].to_string(), "is")
        } else {
            (names.join(", "), "are")
        };
        if !joining.is_empty() {
            return report(
                "ControllerJoining",
                format!(
                    "{them} {are} dead; waiting for {} to be a Ready etcd voter before {} \
                     goes",
                    joining.join(", "),
                    name(d)
                ),
            );
        }
        // Powering a member off, or removing it, only while the Ready
        // voters left are etcd's quorum, should it still be alive.
        // Learners don't count; a dead member's Node still says it votes.
        let members = nodes.iter().filter(|n| member(n) && voter(n)).count();
        let ready_voters = nodes.iter().filter(|n| healthy(n) && !is_dead(n)).count();
        if ready_voters < members / 2 + 1 {
            return report(
                "QuorumWaits",
                format!(
                    "{them} {are} dead, but etcd still counts {members} members and only \
                     {ready_voters} {} a Ready voter: taking one out could take etcd's quorum, \
                     so none is until uzcoded on the last controller resets the quorum (#104)",
                    if ready_voters == 1 { "is" } else { "are" }
                ),
            );
        }
        if !fenced(d) {
            let server = match lookup(d, servers) {
                Lookup::Found(s) => Some(s),
                Lookup::Gone => None,
                Lookup::Unknown => return unreachable(d, "is dead"),
            };
            let pods = pods_on.get(name(d)).cloned().unwrap_or_default();
            return vec![Action::Fence {
                group: group_name.into(),
                node: name(d).into(),
                why: dead_why(d).unwrap_or(Death::Deleted),
                server,
                needs: placement::needs_of(&pods, &world.pvcs, &world.pvs, &world.classes),
                moves: moves::of_dead(world, group_name, d, &pods),
            }];
        }
        return vec![Action::RemoveMember {
            group: group_name.into(),
            node: name(d).into(),
        }];
    }

    // Retiring: drained (or given long enough), its member goes, as long
    // as the others are the group's size in voters without it.
    if let Some(cur) = current
        && let Some(since) = retiring(cur)
    {
        let left = movable(cur);
        if !left.is_empty() && world.now - since < RETIRE_DRAIN_FOR {
            return vec![Action::Retire {
                group: group_name.into(),
                node: name(cur).into(),
                pods: left,
                remove_member: false,
                server: None,
            }];
        }
        if voters < quorum {
            return report(
                "QuorumWaits",
                format!(
                    "{} is drained, and its etcd member goes once {quorum} other controllers \
                     are Ready voters; {voters} are",
                    name(cur)
                ),
            );
        }
        let Some(server) = server_of(cur) else {
            return unreachable(cur, "is drained");
        };
        return vec![Action::Retire {
            group: group_name.into(),
            node: name(cur).into(),
            pods: left,
            remove_member: true,
            server,
        }];
    }

    if !joining.is_empty() {
        return report(
            "ControllerJoining",
            format!(
                "waiting for {} to be a Ready etcd voter before anything else changes",
                joining.join(", ")
            ),
        );
    }

    // Short of its size without the one being replaced: a new controller,
    // in a location with none, the one the old one leaves first.
    if others.len() < wanted {
        return match current {
            Some(c) => create(
                label(c, REGION_LABEL),
                format!(
                    "{} is to be replaced: a new controller joins etcd first ({} of {wanted} stay)",
                    name(c),
                    others.len()
                ),
                "replace",
            ),
            None => create(
                None,
                format!("{} of {wanted} controllers", others.len()),
                "size",
            ),
        };
    }

    // The new one is in: once it's settled and the old one serves none of
    // the group's IPs, the old one is retired. With none being replaced,
    // the next one out of date is marked (#102).
    let Some(cur) = current else {
        return rotate::controllers(world, group_name, group, &nodes);
    };
    let newest = others
        .iter()
        .flat_map(|n| [readiness(n).1, voter_since(n)])
        .flatten()
        .max()
        .unwrap_or(0);
    if world.now - newest < scaleup::SETTLE {
        return Vec::new();
    }
    if let Lookup::Found(s) = lookup(cur, servers) {
        let ips = held_by(world, group, &s);
        if !ips.is_empty() {
            return report(
                "Handover",
                format!(
                    "{} is to be replaced and holds {}: they move to another controller first",
                    name(cur),
                    ips.join(", ")
                ),
            );
        }
    }
    vec![Action::Retire {
        group: group_name.into(),
        node: name(cur).into(),
        pods: movable(cur),
        remove_member: false,
        server: None,
    }]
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

    fn groups() -> Groups {
        serde_json::from_value(json!({
            "workers": {
                "role": "worker", "zone": "worker", "size": 2,
                "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["nbg1", "fsn1"]}],
            },
            "controllers": {
                "role": "controller", "size": 3,
                "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["nbg1", "fsn1", "hel1"]}],
            },
            "ci": {
                "role": "worker", "zone": "ci", "min": 0, "max": 3,
                "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["nbg1", "fsn1"]}],
            },
        }))
        .unwrap()
    }

    fn node(name: &str, group: &str, location: &str, ready: bool, since: i64) -> Value {
        json!({
            "metadata": {
                "name": name,
                "labels": {
                    GROUP_LABEL: group,
                    PROVIDER_LABEL: "hetzner",
                    REGION_LABEL: location,
                    "csi.hetzner.cloud/location": location,
                    "node-restriction.kubernetes.io/zone": "worker",
                },
                "finalizers": [FINALIZER],
                "creationTimestamp": at(86400),
            },
            "spec": {},
            "status": {"conditions": [
                {"type": "Ready", "status": if ready { "True" } else { "Unknown" }, "lastTransitionTime": at(since)}
            ]},
        })
    }

    fn server(name: &str, location: &str, status: &str) -> cloud::Server {
        cloud::Server {
            provider: "hetzner".into(),
            id: format!("id-{name}"),
            name: name.into(),
            status: status.into(),
            location: location.into(),
            ..Default::default()
        }
    }

    fn forgejo(node: &str) -> (Value, Value, Value) {
        let pod = json!({
            "metadata": {"namespace": "forgejo", "name": "forgejo-0"},
            "spec": {"nodeName": node, "volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": "data"}}]},
            "status": {"phase": "Running"},
        });
        let pvc = json!({"metadata": {"namespace": "forgejo", "name": "data"}, "spec": {"volumeName": "pvc-1"}});
        let pv = json!({
            "metadata": {"name": "pvc-1"},
            "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                {"key": "csi.hetzner.cloud/location", "operator": "In", "values": ["nbg1"]}
            ]}]}}},
        });
        (pod, pvc, pv)
    }

    fn world(nodes: Vec<Value>, servers: Vec<cloud::Server>) -> World {
        World {
            now: NOW,
            cluster_id: "uid-1".into(),
            groups: groups(),
            nodes,
            servers: [("hetzner".to_string(), Some(servers))].into(),
            ..World::default()
        }
    }

    fn kinds(actions: &[Action]) -> Vec<String> {
        actions
            .iter()
            .map(|a| match a {
                Action::Finalize { node } => format!("finalize {node}"),
                Action::Unfinalize { node } => format!("unfinalize {node}"),
                Action::Fence { node, why, .. } => format!("fence {node} {}", why.tag()),
                Action::Release { node, .. } => format!("release {node}"),
                Action::Create { group, places, .. } => format!(
                    "create {group} {}",
                    places
                        .iter()
                        .map(|(p, l)| format!("{p}:{l}"))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                Action::DeleteOrphan { server, .. } => format!("orphan {}", server.name),
                Action::DeleteBastion { server, .. } => format!("delete-bastion {}", server.name),
                Action::ScaleDown { node, .. } => format!("scale-down {node}"),
                Action::Drain { node, pods, .. } => format!("drain {node} {}", pods.join(",")),
                Action::Remove { node, server, .. } => {
                    format!(
                        "remove {node}{}",
                        if server.is_some() { " +server" } else { "" }
                    )
                }
                Action::Undo { node, .. } => format!("undo {node}"),
                Action::Assign { ip, node, from, .. } => format!(
                    "assign {ip} {node}{}",
                    from.as_ref()
                        .map(|f| format!(" from {f}"))
                        .unwrap_or_default()
                ),
                Action::Retire {
                    node,
                    pods,
                    remove_member,
                    server,
                    ..
                } => format!(
                    "retire {node} {}{}{}",
                    pods.join(","),
                    if *remove_member { " -member" } else { "" },
                    if server.is_some() { " +server" } else { "" }
                ),
                Action::Replaced { node, server, .. } => format!(
                    "replaced {node}{}",
                    if server.is_some() { " +server" } else { "" }
                ),
                Action::RemoveMember { node, .. } => format!("remove-member {node}"),
                Action::Dropped { node, server, .. } => format!(
                    "dropped {node}{}",
                    if server.is_some() { " +server" } else { "" }
                ),
                Action::MarkReplace { node, .. } => format!("mark {node}"),
                Action::Rotate { node, pods, .. } => format!("rotate {node} {}", pods.join(",")),
                Action::Rotated { node, server, .. } => format!(
                    "rotated {node}{}",
                    if server.is_some() { " +server" } else { "" }
                ),
                Action::Move { moving } => format!("move {} off {}", moving.pod, moving.node),
                Action::Moved { moving, to, .. } => format!(
                    "moved {} to {}",
                    moving.workload,
                    to.as_deref().unwrap_or("-")
                ),
                Action::Spread { pod, node, .. } => format!("spread {pod} off {node}"),
                Action::Report { reason, .. } => format!("report {reason}"),
            })
            .collect()
    }

    /// A Ready controller whose etcd member votes, Ready since `since`
    /// seconds ago.
    fn cp(name: &str, location: &str, since: i64) -> Value {
        let mut n = node(name, "controllers", location, true, since);
        n["metadata"]["labels"][uz::kube::groups::CONTROL_PLANE_LABEL] = json!("true");
        n["metadata"]["finalizers"] = json!([]);
        n["metadata"]["annotations"][ETCD_NAME_ANNOTATION] = json!(format!("{name}-5c43cd37"));
        n["status"]["conditions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": ETCD_VOTER, "status": "True", "lastTransitionTime": at(since)}));
        n
    }

    fn mark(n: &mut Value, key: &str, value: &str) {
        n["metadata"]["annotations"][key] = json!(value);
    }

    /// core: two controllers in nbg1, one in hel1, and the workers.
    fn core(cps: Vec<Value>) -> World {
        let mut servers = vec![
            server("w-1", "nbg1", "running"),
            server("w-2", "fsn1", "running"),
        ];
        for c in &cps {
            servers.push(server(name(c), label(c, REGION_LABEL).unwrap(), "running"));
        }
        let mut nodes = cps;
        nodes.push(node("w-1", "workers", "nbg1", true, 999));
        nodes.push(node("w-2", "workers", "fsn1", true, 999));
        world(nodes, servers)
    }

    fn system_pod(node: &str) -> Value {
        json!({
            "metadata": {"namespace": "kube-system", "name": "coredns-1",
                "ownerReferences": [{"kind": "ReplicaSet", "controller": true}]},
            "spec": {"nodeName": node},
            "status": {"phase": "Running"},
        })
    }

    #[test]
    fn healthy_controllers_are_left_alone() {
        let w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp("cp-2", "nbg1", 9999),
            cp("cp-3", "hel1", 9999),
        ]);
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
    }

    #[test]
    fn a_controller_to_replace_gets_its_successor_where_none_is() {
        let mut cp2 = cp("cp-2", "nbg1", 9999);
        mark(&mut cp2, REPLACE_ANNOTATION, "100");
        let w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp2,
            cp("cp-3", "hel1", 9999),
        ]);
        // nbg1 keeps cp-1, so the new one goes to fsn1.
        assert_eq!(kinds(&decide(&w)), ["create controllers hetzner:fsn1"]);

        // Leaving hel1, the new one goes there first.
        let mut cp3 = cp("cp-3", "hel1", 9999);
        mark(&mut cp3, REPLACE_ANNOTATION, "100");
        let w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp("cp-2", "fsn1", 9999),
            cp3,
        ]);
        assert_eq!(kinds(&decide(&w)), ["create controllers hetzner:hel1"]);
    }

    #[test]
    fn one_controller_change_at_a_time() {
        let mut cp2 = cp("cp-2", "nbg1", 9999);
        mark(&mut cp2, REPLACE_ANNOTATION, "100");
        let mut cp1 = cp("cp-1", "nbg1", 9999);
        mark(&mut cp1, REPLACE_ANNOTATION, "200");
        let mut w = core(vec![cp1, cp2, cp("cp-3", "hel1", 9999)]);
        // cp-2 was marked first; cp-1 still holds nbg1 meanwhile.
        assert_eq!(kinds(&decide(&w)), ["create controllers hetzner:fsn1"]);

        // A server joining: nothing else until it's a Ready voter.
        let mut joining = server("controllers-abc", "fsn1", "running");
        joining.labels = [
            (SERVER_CLUSTER_LABEL.to_string(), "uid-1".to_string()),
            (SERVER_GROUP_LABEL.to_string(), "controllers".to_string()),
        ]
        .into();
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .push(joining);
        assert_eq!(kinds(&decide(&w)), ["report ControllerJoining"]);

        // Its Node is there but its member is a learner still.
        let mut learner = cp("controllers-abc", "fsn1", 30);
        learner["status"]["conditions"][1]["status"] = json!("False");
        w.nodes.push(learner);
        assert_eq!(kinds(&decide(&w)), ["report ControllerJoining"]);
    }

    #[test]
    fn a_dead_controller_goes_before_planned_changes() {
        let mut cp2 = cp("cp-2", "nbg1", 9999);
        mark(&mut cp2, REPLACE_ANNOTATION, "100");
        let mut cp3 = cp("cp-3", "hel1", 9999);
        cp3["status"]["conditions"][0]["status"] = json!("Unknown");
        let w = core(vec![cp("cp-1", "nbg1", 9999), cp2, cp3]);
        assert_eq!(kinds(&decide(&w)), ["fence cp-3 not-ready"]);
    }

    /// Fenced as the autoscaler leaves it.
    fn fence_it(n: &mut Value) {
        n["spec"]["taints"] = json!([{"key": OUT_OF_SERVICE, "effect": "NoExecute"}]);
        n["spec"]["unschedulable"] = json!(true);
        mark(n, DEAD_ANNOTATION, &format!("{} server-gone", NOW - 30));
    }

    fn server_gone(w: &mut World, name: &str) {
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .retain(|s| s.name != name);
    }

    #[test]
    fn a_dead_controller_is_fenced_its_member_removed_then_replaced_where_it_was() {
        let mut w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp("cp-2", "nbg1", 9999),
            cp("cp-3", "hel1", 9999),
        ]);
        server_gone(&mut w, "cp-3");
        assert_eq!(kinds(&decide(&w)), ["fence cp-3 server-gone"]);

        // Fenced: k3s removes its member, nothing is added meanwhile.
        fence_it(&mut w.nodes[2]);
        assert_eq!(kinds(&decide(&w)), ["remove-member cp-3"]);

        // Out of etcd: it goes, and a new one comes where it was first.
        mark(&mut w.nodes[2], ETCD_REMOVED_ANNOTATION, "cp-3-5c43cd37");
        assert_eq!(
            kinds(&decide(&w)),
            [
                "dropped cp-3",
                "create controllers hetzner:hel1,hetzner:fsn1"
            ]
        );

        // Its server still there (off): it's deleted with it.
        let mut w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp("cp-2", "nbg1", 9999),
            cp("cp-3", "hel1", 9999),
        ]);
        fence_it(&mut w.nodes[1]);
        mark(&mut w.nodes[1], ETCD_REMOVED_ANNOTATION, "cp-2-5c43cd37");
        assert_eq!(
            kinds(&decide(&w)),
            ["dropped cp-2 +server", "create controllers hetzner:fsn1"]
        );
    }

    #[test]
    fn a_controller_not_ready_a_while_is_waited_for() {
        let mut cp3 = cp("cp-3", "hel1", 9999);
        cp3["status"]["conditions"][0] =
            json!({"type": "Ready", "status": "Unknown", "lastTransitionTime": at(120)});
        let w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp("cp-2", "fsn1", 9999),
            cp3,
        ]);
        assert_eq!(kinds(&decide(&w)), ["report ControllerJoining"]);
    }

    #[test]
    fn a_dead_controller_waits_for_one_joining() {
        let mut w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp("cp-2", "fsn1", 9999),
            cp("cp-3", "hel1", 9999),
        ]);
        server_gone(&mut w, "cp-3");
        let mut learner = cp("controllers-abc", "nbg1", 30);
        learner["status"]["conditions"][1]["status"] = json!("False");
        w.nodes.push(learner);
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .push(server("controllers-abc", "nbg1", "running"));
        assert_eq!(kinds(&decide(&w)), ["report ControllerJoining"]);
    }

    #[test]
    fn two_dead_controllers_still_members_are_left_to_the_quorum_recovery() {
        let mut w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp("cp-2", "fsn1", 9999),
            cp("cp-3", "hel1", 9999),
        ]);
        server_gone(&mut w, "cp-2");
        server_gone(&mut w, "cp-3");
        assert_eq!(kinds(&decide(&w)), ["report QuorumWaits"]);
        // The provider can't say: nothing is fenced.
        let mut w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp("cp-2", "fsn1", 9999),
            cp("cp-3", "hel1", 9999),
        ]);
        server_gone(&mut w, "cp-3");
        w.servers.insert("hetzner".into(), None);
        w.nodes[2]["status"]["conditions"][0]["status"] = json!("Unknown");
        assert_eq!(kinds(&decide(&w)), ["report ProviderUnreachable"]);
    }

    #[test]
    fn after_a_quorum_reset_the_dead_go_and_the_group_comes_back_one_at_a_time() {
        let mut cp1 = cp("cp-1", "nbg1", 9999);
        mark(&mut cp1, ETCD_RESET_ANNOTATION, &(NOW - 600).to_string());
        let mut w = core(vec![
            cp1,
            cp("cp-2", "fsn1", 9999),
            cp("cp-3", "hel1", 9999),
        ]);
        server_gone(&mut w, "cp-2");
        server_gone(&mut w, "cp-3");
        // No members any more, so no quorum to wait for: one at a time.
        assert_eq!(kinds(&decide(&w)), ["fence cp-2 server-gone"]);
        fence_it(&mut w.nodes[1]);
        // Out of etcd already: it goes, with no new one while another is dead.
        assert_eq!(kinds(&decide(&w)), ["dropped cp-2"]);
        w.nodes.remove(1);
        assert_eq!(kinds(&decide(&w)), ["fence cp-3 server-gone"]);
        fence_it(&mut w.nodes[1]);
        assert_eq!(
            kinds(&decide(&w)),
            [
                "dropped cp-3",
                "create controllers hetzner:hel1,hetzner:fsn1"
            ]
        );
        w.nodes.remove(1);

        // The new one joins after the reset: a member, and then the next.
        let mut joined = cp("controllers-abc", "hel1", 120);
        joined["metadata"]["creationTimestamp"] = json!(at(300));
        w.nodes.push(joined);
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .push(server("controllers-abc", "hel1", "running"));
        assert_eq!(kinds(&decide(&w)), ["create controllers hetzner:fsn1"]);
    }

    #[test]
    fn the_old_controller_goes_once_the_new_one_votes() {
        let mut cp2 = cp("cp-2", "nbg1", 9999);
        mark(&mut cp2, REPLACE_ANNOTATION, "100");
        let mut w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp2,
            cp("cp-3", "hel1", 9999),
            cp("controllers-abc", "fsn1", 30),
        ]);
        w.pods = vec![system_pod("cp-2")];
        // Settling first.
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        w.nodes[3] = cp("controllers-abc", "fsn1", 120);
        assert_eq!(kinds(&decide(&w)), ["retire cp-2 kube-system/coredns-1"]);

        // Draining: evicted again until it's empty or the time's up.
        mark(
            &mut w.nodes[1],
            RETIRING_ANNOTATION,
            &(NOW - 60).to_string(),
        );
        assert_eq!(kinds(&decide(&w)), ["retire cp-2 kube-system/coredns-1"]);
        mark(
            &mut w.nodes[1],
            RETIRING_ANNOTATION,
            &(NOW - RETIRE_DRAIN_FOR - 1).to_string(),
        );
        assert_eq!(
            kinds(&decide(&w)),
            ["retire cp-2 kube-system/coredns-1 -member +server"]
        );

        // Not while the others alone aren't three voters.
        w.nodes[3]["status"]["conditions"][1]["status"] = json!("False");
        assert_eq!(kinds(&decide(&w)), ["report QuorumWaits"]);
        w.nodes[3] = cp("controllers-abc", "fsn1", 120);

        // k3s removed its member: its server and Node go.
        mark(&mut w.nodes[1], ETCD_REMOVED_ANNOTATION, "cp-2-5c43cd37");
        assert_eq!(kinds(&decide(&w)), ["replaced cp-2 +server"]);
    }

    #[test]
    fn controllers_not_in_the_group_are_never_changed() {
        let mut stray = cp("cp-3", "hel1", 9999);
        stray["metadata"]["labels"]
            .as_object_mut()
            .unwrap()
            .remove(GROUP_LABEL);
        let w = core(vec![cp("cp-1", "nbg1", 9999), stray]);
        assert_eq!(kinds(&decide(&w)), ["report Unadopted"]);
        // Short of its size with all of them in: one more, where none is.
        let w = core(vec![cp("cp-1", "nbg1", 9999), cp("cp-3", "hel1", 9999)]);
        assert_eq!(kinds(&decide(&w)), ["create controllers hetzner:fsn1"]);
    }

    #[test]
    fn a_healthy_group_is_left_alone() {
        let w = world(
            vec![
                node("w-1", "workers", "nbg1", true, 999),
                node("w-2", "workers", "fsn1", true, 999),
            ],
            vec![
                server("w-1", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
            ],
        );
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
    }

    #[test]
    fn not_ready_past_dead_after_is_fenced_and_replaced_where_its_volume_is() {
        let (pod, pvc, pv) = forgejo("w-1");
        let mut w = world(
            vec![
                node("w-1", "workers", "nbg1", false, 301),
                node("w-2", "workers", "fsn1", true, 999),
            ],
            vec![
                server("w-1", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
            ],
        );
        w.pods = vec![pod];
        w.pvcs = vec![pvc];
        w.pvs = vec![pv];
        let actions = decide(&w);
        assert_eq!(
            kinds(&actions),
            ["fence w-1 not-ready", "create workers hetzner:nbg1"]
        );
        let Action::Fence { server, needs, .. } = &actions[0] else {
            panic!()
        };
        assert_eq!(server.as_ref().unwrap().id, "id-w-1");
        assert_eq!(needs[0].volume, "pvc-1");
        // Before dead_after, nothing.
        w.nodes[0] = node("w-1", "workers", "nbg1", false, 200);
        assert!(decide(&w).is_empty());
    }

    #[test]
    fn the_replacement_goes_to_the_dead_nodes_volume_even_if_another_node_is_there() {
        let (pod, pvc, pv) = forgejo("w-1");
        let mut w = world(
            vec![
                node("w-1", "workers", "nbg1", true, 999),
                node("w-3", "workers", "nbg1", true, 999),
                node("w-2", "workers", "fsn1", true, 999),
            ],
            vec![
                server("w-3", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
            ],
        );
        w.groups.get_mut("workers").unwrap().size = Some(3);
        w.pods = vec![pod];
        w.pvcs = vec![pvc];
        w.pvs = vec![pv];
        assert_eq!(
            kinds(&decide(&w)),
            [
                "fence w-1 server-gone",
                "create workers hetzner:nbg1,hetzner:fsn1"
            ]
        );
    }

    #[test]
    fn a_node_still_joining_already_meets_its_place() {
        let (mut pod, pvc, pv) = forgejo("");
        pod["spec"].as_object_mut().unwrap().remove("nodeName");
        pod["status"]["phase"] = json!("Pending");
        let mut new = node("w-3", "workers", "nbg1", false, 20);
        new["metadata"]["creationTimestamp"] = json!(at(30));
        new["metadata"]["labels"]
            .as_object_mut()
            .unwrap()
            .remove("csi.hetzner.cloud/location");
        let mut w = world(
            vec![new, node("w-2", "workers", "fsn1", true, 999)],
            vec![
                server("w-3", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
            ],
        );
        w.pods = vec![pod];
        w.pvcs = vec![pvc];
        w.pvs = vec![pv];
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
    }

    #[test]
    fn a_deleted_server_or_node_is_dead_at_once() {
        let w = world(
            vec![
                node("w-1", "workers", "nbg1", true, 999),
                node("w-2", "workers", "fsn1", true, 999),
            ],
            vec![server("w-2", "fsn1", "running")],
        );
        assert_eq!(
            kinds(&decide(&w)),
            [
                "fence w-1 server-gone",
                "create workers hetzner:nbg1,hetzner:fsn1"
            ]
        );
        let mut deleted = node("w-2", "workers", "fsn1", true, 999);
        deleted["metadata"]["deletionTimestamp"] = json!(at(1));
        let w = world(
            vec![node("w-1", "workers", "nbg1", true, 999), deleted],
            vec![
                server("w-1", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
            ],
        );
        let actions = decide(&w);
        assert_eq!(
            kinds(&actions),
            [
                "fence w-2 deleted",
                "create workers hetzner:fsn1,hetzner:nbg1"
            ]
        );
    }

    #[test]
    fn a_server_powered_off_is_dead_once_its_node_is_not_ready() {
        let w = world(
            vec![
                node("w-1", "workers", "nbg1", false, 30),
                node("w-2", "workers", "fsn1", true, 999),
            ],
            vec![
                server("w-1", "nbg1", "off"),
                server("w-2", "fsn1", "running"),
            ],
        );
        assert_eq!(kinds(&decide(&w))[0], "fence w-1 powered-off");
    }

    #[test]
    fn cordoned_and_drained_is_gone_on_purpose() {
        let mut n = node("w-1", "workers", "nbg1", true, 999);
        n["spec"] = json!({"unschedulable": true, "taints": [
            {"key": UNSCHEDULABLE_TAINT, "effect": "NoSchedule", "timeAdded": at(DRAINED_AFTER + 5)}
        ]});
        let mut w = world(
            vec![n, node("w-2", "workers", "fsn1", true, 999)],
            vec![
                server("w-1", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
            ],
        );
        w.pods = vec![json!({
            "metadata": {"namespace": "obs", "name": "node-exporter-x", "ownerReferences": [{"kind": "DaemonSet"}]},
            "spec": {"nodeName": "w-1"}, "status": {"phase": "Running"},
        })];
        assert_eq!(kinds(&decide(&w))[0], "fence w-1 drained");
        // Still holding a pod: a drain in progress.
        let (pod, _, _) = forgejo("w-1");
        w.pods.push(pod);
        assert!(decide(&w).is_empty());
    }

    #[test]
    fn a_fenced_node_goes_once_its_volumes_are_detached() {
        let mut n = node("w-1", "workers", "nbg1", false, 999);
        n["spec"]["taints"] =
            json!([{"key": OUT_OF_SERVICE, "value": OUT_OF_SERVICE_VALUE, "effect": "NoExecute"}]);
        n["metadata"]["annotations"] = json!({
            DEAD_ANNOTATION: format!("{} not-ready", NOW - 20),
            NEEDS_ANNOTATION: json!([forgejo_need()]).to_string(),
        });
        let mut w = world(
            vec![n, node("w-2", "workers", "fsn1", true, 999)],
            vec![
                server("w-1", "nbg1", "off"),
                server("w-2", "fsn1", "running"),
            ],
        );
        w.attachments = vec![json!({"spec": {"nodeName": "w-1"}})];
        // Its replacement still goes where the volume is.
        assert_eq!(kinds(&decide(&w)), ["create workers hetzner:nbg1"]);
        w.attachments.clear();
        let actions = decide(&w);
        assert_eq!(
            kinds(&actions),
            ["release w-1", "create workers hetzner:nbg1"]
        );
        let Action::Release { server, .. } = &actions[0] else {
            panic!()
        };
        assert_eq!(server.as_ref().unwrap().id, "id-w-1");
    }

    fn forgejo_need() -> Value {
        json!({"volume": "pvc-1", "pod": "forgejo/forgejo-0", "terms": [{"matchExpressions": [
            {"key": "csi.hetzner.cloud/location", "operator": "In", "values": ["nbg1"]}
        ]}]})
    }

    #[test]
    fn a_joining_server_counts_and_an_old_one_is_an_orphan() {
        let mut joining = server("workers-abc123", "nbg1", "running");
        joining.labels = [
            (SERVER_CLUSTER_LABEL.to_string(), "uid-1".to_string()),
            (SERVER_GROUP_LABEL.to_string(), "workers".to_string()),
        ]
        .into();
        joining.created = Some(at(60));
        let w = world(
            vec![node("w-2", "workers", "fsn1", true, 999)],
            vec![joining.clone(), server("w-2", "fsn1", "running")],
        );
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        joining.created = Some(at(ORPHAN_AFTER + 1));
        let w = world(
            vec![node("w-2", "workers", "fsn1", true, 999)],
            vec![joining.clone(), server("w-2", "fsn1", "running")],
        );
        assert_eq!(
            kinds(&decide(&w)),
            [
                "create workers hetzner:nbg1,hetzner:fsn1",
                "orphan workers-abc123"
            ]
        );
        // Another cluster's server is none of our business.
        joining
            .labels
            .insert(SERVER_CLUSTER_LABEL.into(), "uid-2".into());
        let w = world(
            vec![node("w-2", "workers", "fsn1", true, 999)],
            vec![joining, server("w-2", "fsn1", "running")],
        );
        assert_eq!(
            kinds(&decide(&w)),
            ["create workers hetzner:nbg1,hetzner:fsn1"]
        );
    }

    #[test]
    fn half_the_cluster_dead_at_once_is_not_the_nodes() {
        let w = world(
            vec![
                node("w-1", "workers", "nbg1", false, 999),
                node("w-2", "workers", "fsn1", false, 999),
                node("w-3", "workers", "fsn1", true, 999),
            ],
            vec![
                server("w-1", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
                server("w-3", "fsn1", "running"),
            ],
        );
        assert_eq!(kinds(&decide(&w)), ["report TooManyDead"]);
    }

    #[test]
    fn a_provider_that_lists_none_of_its_nodes_is_not_trusted() {
        let w = world(
            vec![
                node("w-1", "workers", "nbg1", true, 999),
                node("w-2", "workers", "fsn1", true, 999),
            ],
            vec![],
        );
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        // Unreachable: a NotReady node isn't fenced blind.
        let mut w = world(
            vec![
                node("w-1", "workers", "nbg1", false, 999),
                node("w-2", "workers", "fsn1", true, 999),
            ],
            vec![],
        );
        w.servers.insert("hetzner".into(), None);
        assert_eq!(kinds(&decide(&w)), ["report ProviderUnreachable"]);
    }

    #[test]
    fn hand_made_nodes_get_the_finalizer_and_leavers_lose_it() {
        let mut adopted = node("worker-1", "workers", "nbg1", true, 999);
        adopted["metadata"]["finalizers"] = json!([]);
        let mut gone = node("ci-1", "ci", "nbg1", true, 999);
        gone["metadata"]["labels"] = json!({"provider": "hetzner"});
        let w = world(
            vec![adopted, node("w-2", "workers", "fsn1", true, 999), gone],
            vec![
                server("worker-1", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
                server("ci-1", "nbg1", "running"),
            ],
        );
        assert_eq!(kinds(&decide(&w)), ["finalize worker-1", "unfinalize ci-1"]);
    }

    #[test]
    fn a_short_group_fills_where_it_has_fewest() {
        let w = world(
            vec![node("w-1", "workers", "nbg1", true, 999)],
            vec![server("w-1", "nbg1", "running")],
        );
        assert_eq!(
            kinds(&decide(&w)),
            ["create workers hetzner:fsn1,hetzner:nbg1"]
        );
        let empty = world(vec![], vec![]);
        assert_eq!(
            kinds(&decide(&empty)),
            ["create workers hetzner:nbg1,hetzner:fsn1"]
        );
    }

    #[test]
    fn a_pending_pod_steers_the_next_node_to_its_volume() {
        let (mut pod, pvc, pv) = forgejo("");
        pod["spec"].as_object_mut().unwrap().remove("nodeName");
        pod["spec"]["nodeSelector"] = json!({"node-restriction.kubernetes.io/zone": "worker"});
        pod["status"]["phase"] = json!("Pending");
        let mut w = world(
            vec![node("w-2", "workers", "fsn1", true, 999)],
            vec![server("w-2", "fsn1", "running")],
        );
        w.pods = vec![pod];
        w.pvcs = vec![pvc];
        w.pvs = vec![pv];
        assert_eq!(kinds(&decide(&w)), ["create workers hetzner:nbg1"]);
    }

    fn ci_job(name: &str) -> Value {
        json!({
            "metadata": {"namespace": "ci", "name": name},
            "spec": {
                "nodeSelector": {"node-restriction.kubernetes.io/zone": "ci"},
                "tolerations": [{"key": "uzcode.ai/zone", "operator": "Equal", "value": "ci", "effect": "NoExecute"}],
                "containers": [{"resources": {"requests": {"cpu": "2", "memory": "3Gi"}}}],
            },
            "status": {"phase": "Pending", "conditions": [
                {"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}
            ]},
        })
    }

    /// Two healthy workers, the ci group empty, and Hetzner's cx23.
    fn busy(jobs: usize) -> World {
        let mut w = world(
            vec![
                node("w-1", "workers", "nbg1", true, 999),
                node("w-2", "workers", "fsn1", true, 999),
            ],
            vec![
                server("w-1", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
            ],
        );
        w.catalog = [(
            "hetzner".to_string(),
            vec![json!({"provider_server_type": "cx23", "cpu": 2, "memory_gb": 4.0})],
        )]
        .into();
        w.pods = (0..jobs).map(|i| ci_job(&format!("job-{i}"))).collect();
        w
    }

    #[test]
    fn queued_jobs_get_ci_nodes_up_to_max() {
        let w = busy(20);
        let actions = decide(&w);
        assert_eq!(
            kinds(&actions),
            [
                "create ci hetzner:nbg1,hetzner:fsn1",
                "create ci hetzner:fsn1,hetzner:nbg1",
                "create ci hetzner:nbg1,hetzner:fsn1",
                "report AtMax",
            ]
        );
        let Action::Create { cause, why, .. } = &actions[0] else {
            panic!()
        };
        assert_eq!(*cause, "pending");
        assert!(why.contains("ci/job-"), "{why}");
        // Two jobs: two nodes, no more.
        assert_eq!(decide(&busy(2)).len(), 2);
    }

    #[test]
    fn a_job_a_node_is_coming_up_for_gets_no_other() {
        let mut w = busy(1);
        let mut joining = server("ci-abc123", "nbg1", "running");
        joining.labels = [
            (SERVER_CLUSTER_LABEL.to_string(), "uid-1".to_string()),
            (SERVER_GROUP_LABEL.to_string(), "ci".to_string()),
        ]
        .into();
        joining.created = Some(at(30));
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .push(joining);
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        // Its node joined, not Ready yet: still coming up.
        let mut new = node("ci-abc123", "ci", "nbg1", false, 10);
        new["metadata"]["creationTimestamp"] = json!(at(60));
        w.nodes.push(new);
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        // A second job doesn't fit on it: one more node, in fsn1.
        w.pods.push(ci_job("job-1"));
        assert_eq!(kinds(&decide(&w)), ["create ci hetzner:fsn1,hetzner:nbg1"]);
    }

    #[test]
    fn a_pod_on_a_volume_gets_a_node_where_the_volume_is() {
        let mut w = busy(0);
        let mut pod = ci_job("db-0");
        pod["spec"]["volumes"] =
            json!([{"name": "d", "persistentVolumeClaim": {"claimName": "data"}}]);
        w.pods = vec![pod];
        w.pvcs = vec![
            json!({"metadata": {"namespace": "ci", "name": "data"}, "spec": {"volumeName": "pvc-9"}}),
        ];
        w.pvs = vec![json!({
            "metadata": {"name": "pvc-9"},
            "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                {"key": "csi.hetzner.cloud/location", "operator": "In", "values": ["fsn1"]}
            ]}]}}},
        })];
        assert_eq!(kinds(&decide(&w)), ["create ci hetzner:fsn1"]);
    }

    /// A workspace's node died while another of the group ran in the other
    /// location: the group has its `min`, and still needs one where the
    /// workspace's volume is.
    #[test]
    fn a_workspace_on_gvisor_gets_a_node_where_its_volume_is() {
        let mut w = busy(0);
        let mut ws = w.groups["ci"].clone();
        ws.zone = Some("workspace".into());
        (ws.min, ws.max) = (Some(1), Some(3));
        w.groups.insert("workspace".into(), ws);
        w.nodes
            .push(node("workspace-1", "workspace", "fsn1", true, 999));
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .push(server("workspace-1", "fsn1", "running"));
        let mut pod = ci_job("ws-drive-1");
        pod["spec"] = json!({
            "nodeSelector": {
                "node-restriction.kubernetes.io/zone": "workspace",
                "uzcode.ai/gvisor-workspace": "true",
            },
            "tolerations": [{"key": "uzcode.ai/zone", "value": "workspace", "effect": "NoExecute"}],
            "containers": [{"resources": {}}],
            "volumes": [{"name": "home", "persistentVolumeClaim": {"claimName": "data"}}],
        });
        w.pods = vec![pod];
        w.pvcs = vec![
            json!({"metadata": {"namespace": "ci", "name": "data"}, "spec": {"volumeName": "pvc-9"}}),
        ];
        w.pvs = vec![json!({
            "metadata": {"name": "pvc-9"},
            "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                {"key": "csi.hetzner.cloud/location", "operator": "In", "values": ["nbg1"]}
            ]}]}}},
        })];
        assert_eq!(kinds(&decide(&w)), ["create workspace hetzner:nbg1"]);
        // A label no node gets is every group's miss, not the first one's.
        w.pods[0]["spec"]["nodeSelector"]["example.com/gpu"] = json!("true");
        let actions = decide(&w);
        let Action::Report { message, .. } = &actions[0] else {
            panic!("{:?}", kinds(&actions))
        };
        assert!(message.contains("rule every group out"), "{message}");
    }

    #[test]
    fn a_new_claim_gets_a_node_where_its_storage_class_makes_volumes() {
        let mut w = busy(0);
        let mut pod = ci_job("ws-0");
        pod["spec"]["volumes"] =
            json!([{"name": "d", "persistentVolumeClaim": {"claimName": "data"}}]);
        w.pods = vec![pod];
        w.pvcs = vec![json!({"metadata": {"namespace": "ci", "name": "data"}, "spec": {}})];
        w.classes = vec![json!({
            "metadata": {"name": "hcloud-volumes", "annotations": {"storageclass.kubernetes.io/is-default-class": "true"}},
            "allowedTopologies": [{"matchLabelExpressions": [
                {"key": "csi.hetzner.cloud/location", "values": ["fsn1"]}
            ]}],
        })];
        assert_eq!(kinds(&decide(&w)), ["create ci hetzner:fsn1"]);
        // A class that makes volumes anywhere: anywhere, the fewest first.
        w.classes[0]["allowedTopologies"] = json!(null);
        assert_eq!(kinds(&decide(&w)), ["create ci hetzner:nbg1,hetzner:fsn1"]);
    }

    #[test]
    fn a_pod_no_group_would_take_is_said() {
        let mut w = busy(0);
        let mut big = ci_job("huge");
        big["spec"]["containers"][0]["resources"]["requests"]["cpu"] = json!("8");
        w.pods = vec![big];
        let actions = decide(&w);
        assert_eq!(kinds(&actions), ["report NoGroupFits"]);
        let Action::Report { message, .. } = &actions[0] else {
            panic!()
        };
        assert!(
            message.contains("ci/huge (it asks for 8 CPU, 3.0Gi, more than a ci node holds (2 CPU"),
            "{message}"
        );
        // A web pod short of room on the workers, which have a fixed size.
        let mut web = ci_job("web");
        web["spec"] = json!({"containers": [{"resources": {"requests": {"cpu": "1"}}}]});
        w.pods = vec![web];
        let Action::Report { message, .. } = &decide(&w)[0] else {
            panic!()
        };
        assert!(
            message.contains("it goes on workers, which has a fixed size"),
            "{message}"
        );
    }

    #[test]
    fn lasting_pressure_adds_one_node_where_there_are_fewest() {
        let mut w = busy(0);
        let mut ci_1 = node("ci-1", "ci", "nbg1", true, 999);
        ci_1["status"]["allocatable"] = json!({"cpu": "2", "memory": "4Gi"});
        w.nodes.push(ci_1);
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .push(server("ci-1", "nbg1", "running"));
        let mut running = ci_job("job-0");
        running["spec"]["nodeName"] = json!("ci-1");
        running["status"] = json!({"phase": "Running"});
        w.pods = vec![running];
        let how = pressures(&w).remove("ci").expect("ci is under pressure");
        assert!(how.contains("CPU requests at 100%"), "{how}");
        // Not for long enough yet.
        w.pressure.insert("ci".into(), (NOW - 60, how.clone()));
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        w.pressure
            .insert("ci".into(), (NOW - scaleup::PRESSURE_FOR, how));
        let actions = decide(&w);
        assert_eq!(kinds(&actions), ["create ci hetzner:fsn1,hetzner:nbg1"]);
        let Action::Create { cause, .. } = &actions[0] else {
            panic!()
        };
        assert_eq!(*cause, "pressure");
        // At its max, it's said instead.
        w.groups.get_mut("ci").unwrap().max = Some(1);
        assert_eq!(kinds(&decide(&w)), ["report AtMax"]);
    }

    #[test]
    fn a_group_with_a_fixed_size_doesnt_follow_the_load() {
        let mut w = busy(0);
        let mut web = ci_job("web");
        web["spec"] = json!({"nodeSelector": {"node-restriction.kubernetes.io/zone": "worker"}});
        w.pods = vec![web];
        assert_eq!(kinds(&decide(&w)), ["report NoGroupFits"]);
        w.pressure
            .insert("workers".into(), (0, "CPU requests at 99%".into()));
        assert_eq!(kinds(&decide(&w)), ["report NoGroupFits"]);
    }

    fn daemon(node: &str) -> Value {
        json!({
            "metadata": {"namespace": "kube-system", "name": format!("svclb-{node}"),
                "ownerReferences": [{"kind": "DaemonSet", "controller": true}]},
            "spec": {"nodeName": node, "containers": [{"resources": {"requests": {"cpu": "100m"}}}]},
            "status": {"phase": "Running"},
        })
    }

    /// The workers, and ci nodes (`name`, location, idle for seconds) with
    /// only DaemonSets on them; ci's min is 1.
    fn after_burst(ci: &[(&str, &str, i64)]) -> World {
        let mut w = busy(0);
        w.groups.get_mut("ci").unwrap().min = Some(1);
        for (n, location, idle) in ci {
            w.nodes.push(node(n, "ci", location, true, 3600));
            w.servers
                .get_mut("hetzner")
                .unwrap()
                .as_mut()
                .unwrap()
                .push(server(n, location, "running"));
            w.pods.push(daemon(n));
            w.idle_since.insert(n.to_string(), NOW - idle);
        }
        w
    }

    const IDLE: i64 = 30 * 60;

    #[test]
    fn idle_nodes_go_one_at_a_time_from_where_there_are_most() {
        let mut w = after_burst(&[
            ("ci-1", "nbg1", IDLE + 60),
            ("ci-2", "fsn1", IDLE + 600),
            ("ci-3", "nbg1", IDLE + 120),
        ]);
        // ci-2 has been idle longest, but fsn1 would be left empty while
        // nbg1 has two: ci-3 goes first.
        let actions = decide(&w);
        assert_eq!(kinds(&actions), ["scale-down ci-3"]);
        let Action::ScaleDown { why, .. } = &actions[0] else {
            panic!()
        };
        assert!(why.contains("idle for 32m"), "{why}");
        assert!(why.contains("2 node(s) stay (min 1)"), "{why}");
        // Not idle long enough yet: nothing.
        for since in w.idle_since.values_mut() {
            *since = NOW - IDLE + 60;
        }
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        // A job queued for ci: nothing goes.
        for since in w.idle_since.values_mut() {
            *since = NOW - IDLE - 60;
        }
        w.pods.push(ci_job("job-9"));
        assert!(
            !kinds(&decide(&w))
                .iter()
                .any(|k| k.starts_with("scale-down")),
            "{:?}",
            kinds(&decide(&w))
        );
    }

    #[test]
    fn never_below_min() {
        let mut w = after_burst(&[("ci-1", "nbg1", IDLE * 3), ("ci-2", "fsn1", IDLE * 3)]);
        w.groups.get_mut("ci").unwrap().min = Some(2);
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        w.groups.get_mut("ci").unwrap().min = Some(1);
        assert_eq!(kinds(&decide(&w)), ["scale-down ci-1"]);
        // A fixed size never scales down.
        let ci = w.groups.get_mut("ci").unwrap();
        ci.size = Some(2);
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
    }

    #[test]
    fn local_volumes_and_a_pods_wish_keep_a_node() {
        let mut w = after_burst(&[("ci-1", "nbg1", IDLE * 3), ("ci-2", "nbg1", IDLE * 2)]);
        w.nodes[2]["metadata"]["labels"][placement::HOST_LABEL] = json!("ci-1");
        w.pvs = vec![
            json!({"metadata": {"name": "local-1"}, "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [
            {"matchExpressions": [{"key": placement::HOST_LABEL, "operator": "In", "values": ["ci-1"]}]}]}}}}),
        ];
        assert_eq!(kinds(&decide(&w)), ["scale-down ci-2", "report IdleKept"]);
        let mut wish = daemon("ci-2");
        wish["metadata"]["name"] = json!("cache-ci-2");
        wish["metadata"]["annotations"] = json!({scaledown::KEEP_ANNOTATION: "true"});
        w.pods.push(wish);
        let actions = decide(&w);
        assert_eq!(kinds(&actions), ["report IdleKept"]);
        let Action::Report { message, .. } = &actions[0] else {
            panic!()
        };
        assert!(
            message.contains("ci-1 holds local volume local-1"),
            "{message}"
        );
        assert!(
            message.contains("kube-system/cache-ci-2 asks to keep it"),
            "{message}"
        );
    }

    #[test]
    fn the_last_node_where_a_volume_is_stays() {
        let mut w = after_burst(&[("ci-1", "nbg1", IDLE * 3), ("ci-2", "fsn1", IDLE * 2)]);
        // A small pod that moves, on ci-2, on a volume in fsn1: ci-2 is
        // still idle, but the only ci node in fsn1.
        let mut cache = ci_job("cache-0");
        cache["metadata"]["ownerReferences"] = json!([{"kind": "StatefulSet", "controller": true}]);
        cache["spec"]["nodeName"] = json!("ci-2");
        cache["spec"]["containers"][0]["resources"] = json!({"requests": {"cpu": "10m"}});
        cache["spec"]["volumes"] =
            json!([{"name": "d", "persistentVolumeClaim": {"claimName": "data"}}]);
        cache["status"] = json!({"phase": "Running"});
        w.pods.push(cache);
        w.pvcs = vec![
            json!({"metadata": {"namespace": "ci", "name": "data"}, "spec": {"volumeName": "pvc-9"}}),
        ];
        w.pvs = vec![json!({
            "metadata": {"name": "pvc-9"},
            "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                {"key": "csi.hetzner.cloud/location", "operator": "In", "values": ["fsn1"]}
            ]}]}}},
        })];
        // ci-2 was idle longer, yet ci-1 goes.
        assert_eq!(kinds(&decide(&w)), ["scale-down ci-1", "report IdleKept"]);
    }

    fn being_removed(w: &mut World, i: usize, secs_ago: i64) {
        let n = &mut w.nodes[i];
        n["spec"] = json!({"unschedulable": true, "taints": [
            {"key": UNSCHEDULABLE_TAINT, "effect": "NoSchedule", "timeAdded": at(secs_ago)}
        ]});
        n["metadata"]["annotations"] =
            json!({scaledown::REMOVING_ANNOTATION: (NOW - secs_ago).to_string()});
    }

    #[test]
    fn a_node_being_removed_is_drained_then_deleted_and_never_replaced() {
        let mut w = after_burst(&[("ci-1", "nbg1", IDLE * 3), ("ci-2", "fsn1", IDLE * 3)]);
        // Cordoned and drained long ago: no fence, no replacement, though
        // ci is now at its min with the other node alone.
        being_removed(&mut w, 2, DRAINED_AFTER + 60);
        assert_eq!(kinds(&decide(&w)), ["remove ci-1 +server"]);
        // A pod that moves is still on it: evicted.
        let mut web = ci_job("web-1");
        web["metadata"]["ownerReferences"] = json!([{"kind": "ReplicaSet", "controller": true}]);
        web["spec"]["nodeName"] = json!("ci-1");
        web["status"] = json!({"phase": "Running"});
        w.pods.push(web.clone());
        assert_eq!(kinds(&decide(&w)), ["drain ci-1 ci/web-1"]);
        // It doesn't leave in time: undone.
        being_removed(&mut w, 2, scaledown::DRAIN_FOR + 1);
        assert_eq!(kinds(&decide(&w)), ["undo ci-1"]);
        // A job landed on it: undone at once.
        being_removed(&mut w, 2, 30);
        web["metadata"]["ownerReferences"] = json!([{"kind": "Job", "controller": true}]);
        *w.pods.last_mut().unwrap() = web;
        assert_eq!(kinds(&decide(&w)), ["undo ci-1"]);
        // Its server already gone: only the Node is left to delete.
        w.pods.pop();
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .retain(|s| s.name != "ci-1");
        assert_eq!(kinds(&decide(&w)), ["remove ci-1"]);
    }

    #[test]
    fn a_drain_that_failed_waits_another_idle() {
        let mut w = after_burst(&[("ci-1", "nbg1", IDLE * 3), ("ci-2", "fsn1", IDLE * 3)]);
        for i in [2, 3] {
            w.nodes[i]["metadata"]["annotations"] = json!({
                scaledown::DRAIN_FAILED_ANNOTATION: (NOW - 600).to_string()
            });
        }
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        w.nodes[3]["metadata"]["annotations"] = json!({
            scaledown::DRAIN_FAILED_ANNOTATION: (NOW - IDLE - 1).to_string()
        });
        assert_eq!(kinds(&decide(&w)), ["scale-down ci-2"]);
    }

    const FIP: &str = "203.0.113.7";

    fn ingress() -> Group {
        serde_json::from_value(serde_json::json!({
            "role": "ingress", "zone": "ingress", "size": 1,
            "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["fsn1"]}],
            "floating_ips": [{"ip": FIP, "for": "ingress", "provider": "hetzner", "location": "fsn1"}],
        }))
        .unwrap()
    }

    fn fip(on: Option<&str>) -> cloud::FloatingIp {
        cloud::FloatingIp {
            provider: "hetzner".into(),
            id: "fip-1".into(),
            ip: FIP.into(),
            server: on.map(|n| format!("id-{n}")),
            location: "fsn1".into(),
            network_zone: "eu-central".into(),
            ..Default::default()
        }
    }

    /// An ingress group of one holding [`FIP`], on node `on` if any.
    fn edge(nodes: Vec<Value>, servers: Vec<cloud::Server>, on: Option<&str>) -> World {
        let mut w = world(nodes, servers);
        w.groups = Groups::from([("ingress-a".to_string(), ingress())]);
        w.floating_ips = [("hetzner".to_string(), Some(vec![fip(on)]))].into();
        w
    }

    #[test]
    fn a_new_node_takes_the_free_ip_once_its_ready() {
        // Its server was deleted: the IP is on no server, and the new node
        // takes it the round it's Ready, settled or not.
        let mut w = edge(
            vec![node("i-2", "ingress-a", "fsn1", false, 30)],
            vec![server("i-2", "fsn1", "running")],
            None,
        );
        w.nodes[0]["metadata"]["creationTimestamp"] = serde_json::json!(at(60));
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        assert!(ip_moves(&w).waiting, "it's coming up: look again soon");
        w.nodes[0] = node("i-2", "ingress-a", "fsn1", true, 3);
        assert_eq!(kinds(&decide(&w)), [format!("assign {FIP} i-2")]);
        let Action::Assign { ip_id, server, .. } = &decide(&w)[0] else {
            panic!()
        };
        assert_eq!((ip_id.as_str(), server.id.as_str()), ("fip-1", "id-i-2"));
        // Held: nothing to do.
        w.floating_ips = [("hetzner".to_string(), Some(vec![fip(Some("i-2"))]))].into();
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        assert_eq!(ip_moves(&w).held["ingress-a"], 1);
    }

    #[test]
    fn a_server_deleted_is_replaced_and_its_ip_waits_for_the_new_node() {
        let w = edge(
            vec![node("i-1", "ingress-a", "fsn1", true, 999)],
            vec![],
            None,
        );
        assert_eq!(
            kinds(&decide(&w)),
            [
                "fence i-1 server-gone",
                "create ingress-a hetzner:fsn1,hetzner:hel1,hetzner:nbg1"
            ]
        );
        assert!(!ip_moves(&w).waiting, "nothing is coming up yet");
        // The new server joining: the IP waits for it, the next round soon.
        let mut joining = server("ingress-a-x1", "fsn1", "running");
        joining.labels = [
            (SERVER_CLUSTER_LABEL.to_string(), "uid-1".to_string()),
            (SERVER_GROUP_LABEL.to_string(), "ingress-a".to_string()),
        ]
        .into();
        let w = edge(vec![], vec![joining], None);
        assert!(ip_moves(&w).waiting);
    }

    #[test]
    fn a_node_going_on_purpose_keeps_its_ip_until_its_replacement_holds_it() {
        let mut going = node("i-1", "ingress-a", "fsn1", true, 999);
        going["metadata"]["deletionTimestamp"] = serde_json::json!(at(5));
        let mut w = edge(
            vec![going.clone()],
            vec![server("i-1", "fsn1", "running")],
            Some("i-1"),
        );
        // Not fenced: it serves while the new node is made.
        assert_eq!(
            kinds(&decide(&w)),
            [
                "create ingress-a hetzner:fsn1,hetzner:hel1,hetzner:nbg1",
                "report Handover"
            ]
        );
        // The new node Ready, but not long enough for its pods.
        w.nodes.push(node("i-2", "ingress-a", "fsn1", true, 10));
        w.servers = [(
            "hetzner".to_string(),
            Some(vec![
                server("i-1", "fsn1", "running"),
                server("i-2", "fsn1", "running"),
            ]),
        )]
        .into();
        assert_eq!(kinds(&decide(&w)), ["report Handover"]);
        assert!(ip_moves(&w).waiting);
        // Settled: the IP moves to it.
        w.nodes[1] = node("i-2", "ingress-a", "fsn1", true, 999);
        assert_eq!(
            kinds(&decide(&w)),
            [
                format!("assign {FIP} i-2 from i-1"),
                "report Handover".into()
            ]
        );
        // Moved: now the old one goes.
        w.floating_ips = [("hetzner".to_string(), Some(vec![fip(Some("i-2"))]))].into();
        assert_eq!(kinds(&decide(&w)), ["fence i-1 deleted"]);
    }

    #[test]
    fn an_ip_on_a_node_that_cant_serve_moves_to_a_peer_at_once() {
        let mut w = world(
            vec![
                node("w-1", "workers", "nbg1", false, 60),
                node("w-2", "workers", "fsn1", true, 999),
            ],
            vec![
                server("w-1", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
            ],
        );
        w.groups.get_mut("workers").unwrap().floating_ips = ingress()
            .floating_ips
            .into_iter()
            .map(|mut ip| {
                ip.purpose = uz::kube::groups::Purpose::Egress;
                ip
            })
            .collect();
        w.floating_ips = [("hetzner".to_string(), Some(vec![fip(Some("w-1"))]))].into();
        assert_eq!(kinds(&decide(&w)), [format!("assign {FIP} w-2 from w-1")]);
        // Not at the provider: said, nothing moved.
        w.floating_ips = [("hetzner".to_string(), Some(vec![]))].into();
        assert_eq!(kinds(&decide(&w)), ["report FloatingIpMissing"]);
        // The provider couldn't be asked: nothing either way.
        w.floating_ips = [("hetzner".to_string(), None)].into();
        assert!(decide(&w).is_empty());
    }

    /// A node of `group` made from its template (`fresh`) or another one,
    /// `age` seconds ago, Ready since then.
    fn made(name: &str, group: &str, location: &str, fresh: bool, age: i64) -> Value {
        let mut n = node(name, group, location, true, age);
        let template = if fresh {
            groups()[group].template()
        } else {
            "0000000000".to_string()
        };
        n["metadata"]["labels"][uz::kube::groups::TEMPLATE_LABEL] = json!(template);
        n["metadata"]["creationTimestamp"] = json!(at(age));
        n
    }

    fn workers_made(w1: Value, w2: Value) -> World {
        world(
            vec![w1, w2],
            vec![
                server("w-1", "nbg1", "running"),
                server("w-2", "fsn1", "running"),
            ],
        )
    }

    fn job_pod(node: &str) -> Value {
        json!({
            "metadata": {"namespace": "ci", "name": "build-1",
                "ownerReferences": [{"kind": "Job", "controller": true}]},
            "spec": {"nodeName": node},
            "status": {"phase": "Running"},
        })
    }

    #[test]
    fn a_template_change_marks_one_node_at_a_time_oldest_first() {
        let w = workers_made(
            made("w-1", "workers", "nbg1", false, 5 * 86400),
            made("w-2", "workers", "fsn1", false, 9 * 86400),
        );
        assert_eq!(kinds(&decide(&w)), ["mark w-2"]);
        let Action::MarkReplace { why, .. } = &decide(&w)[0] else {
            panic!()
        };
        assert!(why.starts_with("made from template 0000000000"), "{why}");
        // Up to date and young: nothing.
        let w = workers_made(
            made("w-1", "workers", "nbg1", true, 5 * 86400),
            made("w-2", "workers", "fsn1", true, 9 * 86400),
        );
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        // Past max_age.
        let w = workers_made(
            made("w-1", "workers", "nbg1", true, 31 * 86400),
            made("w-2", "workers", "fsn1", true, 9 * 86400),
        );
        assert_eq!(kinds(&decide(&w)), ["mark w-1"]);
    }

    #[test]
    fn nodes_made_by_hand_rotate_only_when_marked() {
        // node() carries no template, and is a day old: made by hand.
        let mut w = workers_made(
            node("w-1", "workers", "nbg1", true, 999),
            node("w-2", "workers", "fsn1", true, 999),
        );
        w.groups.get_mut("workers").unwrap().max_age = "1h".into();
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        mark(
            &mut w.nodes[0],
            REPLACE_ANNOTATION,
            &(NOW - 100).to_string(),
        );
        assert_eq!(
            kinds(&decide(&w)),
            ["create workers hetzner:nbg1,hetzner:fsn1"]
        );
    }

    #[test]
    fn a_marked_node_is_replaced_new_before_old_where_its_volume_is() {
        let (pod, pvc, pv) = forgejo("w-1");
        let mut w = workers_made(
            made("w-1", "workers", "nbg1", false, 86400),
            made("w-2", "workers", "nbg1", true, 86400),
        );
        w.pods = vec![pod, system_pod("w-1")];
        w.pvcs = vec![pvc];
        w.pvs = vec![pv];
        mark(
            &mut w.nodes[0],
            REPLACE_ANNOTATION,
            &(NOW - 100).to_string(),
        );
        // w-2 reaches the volume too: nbg1 is preferred, fsn1 allowed.
        assert_eq!(
            kinds(&decide(&w)),
            ["create workers hetzner:nbg1,hetzner:fsn1"]
        );
        // Alone in nbg1, only nbg1 will do.
        w.nodes[1] = made("w-2", "workers", "fsn1", true, 86400);
        assert_eq!(kinds(&decide(&w)), ["create workers hetzner:nbg1"]);
        let Action::Create { cause, why, .. } = &decide(&w)[0] else {
            panic!()
        };
        assert_eq!(*cause, "rotate");
        assert!(why.starts_with("w-1 is out of date"), "{why}");

        // Its successor's server is joining: nothing more is made.
        let mut joining = server("workers-abc", "nbg1", "running");
        joining.labels = [
            (SERVER_CLUSTER_LABEL.to_string(), "uid-1".to_string()),
            (SERVER_GROUP_LABEL.to_string(), "workers".to_string()),
        ]
        .into();
        joining.created = Some(at(30));
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .push(joining);
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));

        // Its Node is Ready, but not settled yet.
        w.nodes
            .push(made("workers-abc", "workers", "nbg1", true, 30));
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));

        // Settled: the old one is cordoned and what moves is evicted.
        w.nodes[2] = made("workers-abc", "workers", "nbg1", true, 30);
        w.nodes[2]["status"]["conditions"][0]["lastTransitionTime"] = json!(at(61));
        assert_eq!(kinds(&decide(&w)), ["rotate w-1 kube-system/coredns-1"]);
        // forgejo-0 has no owner: it's waited for, not evicted.
        mark(
            &mut w.nodes[0],
            rotate::ROTATING_ANNOTATION,
            &(NOW - 10).to_string(),
        );
        w.nodes[0]["spec"]["unschedulable"] = json!(true);
        assert_eq!(
            kinds(&decide(&w)),
            ["drain w-1 kube-system/coredns-1", "report RotationWaits"]
        );

        // Empty, its volume detached: its server and Node go.
        w.pods.clear();
        let w1_gone = decide(&w);
        assert_eq!(kinds(&w1_gone), ["rotated w-1 +server"]);
        let Action::Rotated { took, .. } = &w1_gone[0] else {
            panic!()
        };
        assert_eq!(*took, Some(100));
        // A volume still attached is waited for, for a while.
        w.attachments = vec![json!({"spec": {"nodeName": "w-1"}})];
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        mark(
            &mut w.nodes[0],
            rotate::ROTATING_ANNOTATION,
            &(NOW - rotate::DETACH_FOR - 1).to_string(),
        );
        assert_eq!(kinds(&decide(&w)), ["rotated w-1 +server"]);
    }

    /// Forgejo as it runs: a Deployment's pod on a ReadWriteOnce volume in
    /// nbg1, Ready since `ready` seconds ago.
    fn forgejo_deployed(name: &str, node: &str, ready: Option<i64>) -> Value {
        let (mut pod, _, _) = forgejo(node);
        pod["metadata"]["name"] = json!(name);
        pod["metadata"]["labels"] = json!({"pod-template-hash": "7c9"});
        pod["metadata"]["ownerReferences"] =
            json!([{"kind": "ReplicaSet", "name": "forgejo-7c9", "controller": true}]);
        pod["status"]["conditions"] = json!([{
            "type": "Ready",
            "status": if ready.is_some() { "True" } else { "False" },
            "lastTransitionTime": at(ready.unwrap_or(0)),
        }]);
        pod
    }

    #[test]
    fn a_single_pod_service_moves_alone_before_the_drain() {
        let (_, mut pvc, pv) = forgejo("w-1");
        pvc["spec"]["accessModes"] = json!(["ReadWriteOnce"]);
        let mut w = workers_made(
            made("w-1", "workers", "nbg1", false, 86400),
            made("w-2", "workers", "fsn1", true, 86400),
        );
        w.pods = vec![
            forgejo_deployed("forgejo-a", "w-1", Some(9999)),
            system_pod("w-1"),
        ];
        w.pvcs = vec![pvc];
        w.pvs = vec![pv];
        mark(
            &mut w.nodes[0],
            REPLACE_ANNOTATION,
            &(NOW - 200).to_string(),
        );
        let mut successor = made("workers-abc", "workers", "nbg1", true, 90);
        successor["metadata"]["creationTimestamp"] = json!(at(150));
        w.nodes.push(successor);
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .push(server("workers-abc", "nbg1", "running"));
        // Its successor is Ready in nbg1: cordoned, and nothing evicted yet.
        assert_eq!(kinds(&decide(&w)), ["rotate w-1 "]);

        mark(
            &mut w.nodes[0],
            rotate::ROTATING_ANNOTATION,
            &(NOW - 5).to_string(),
        );
        w.nodes[0]["spec"]["unschedulable"] = json!(true);
        let actions = decide(&w);
        assert_eq!(kinds(&actions), ["move forgejo/forgejo-a off w-1"]);
        let Action::Move { moving } = &actions[0] else {
            panic!()
        };
        assert_eq!(moving.workload, "forgejo/forgejo");

        // Deleted; the rest waits until it's back.
        let mut m = moving.clone();
        m.since = NOW - 50;
        mark(&mut w.nodes[0], moves::MOVING_ANNOTATION, &m.to_text());
        w.pods = vec![
            forgejo_deployed("forgejo-b", "workers-abc", None),
            system_pod("w-1"),
        ];
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        // Ready on the successor 2 s ago: down 48 s.
        w.pods[0] = forgejo_deployed("forgejo-b", "workers-abc", Some(2));
        let actions = decide(&w);
        assert_eq!(kinds(&actions), ["moved forgejo/forgejo to workers-abc"]);
        let Action::Moved { gap, .. } = &actions[0] else {
            panic!()
        };
        assert_eq!(*gap, Some(48));
        // Then the rest is drained.
        w.nodes[0]["metadata"]["annotations"]
            .as_object_mut()
            .unwrap()
            .remove(moves::MOVING_ANNOTATION);
        assert_eq!(kinds(&decide(&w)), ["drain w-1 kube-system/coredns-1"]);
    }

    #[test]
    fn a_dead_nodes_single_pod_service_is_measured_until_its_back() {
        let (_, pvc, pv) = forgejo("w-1");
        let mut w = workers_made(
            made("w-1", "workers", "nbg1", true, 86400),
            made("w-2", "workers", "nbg1", true, 86400),
        );
        w.pods = vec![forgejo_deployed("forgejo-a", "w-1", Some(9999))];
        w.pvcs = vec![pvc];
        w.pvs = vec![pv];
        w.servers = [(
            "hetzner".to_string(),
            Some(vec![server("w-2", "nbg1", "running")]),
        )]
        .into();
        let actions = decide(&w);
        let Some(Action::Fence { moves, .. }) =
            actions.iter().find(|a| matches!(a, Action::Fence { .. }))
        else {
            panic!("{:?}", kinds(&actions))
        };
        assert_eq!(moves.len(), 1);
        assert!(!moves[0].planned);
        assert_eq!(moves[0].workload, "forgejo/forgejo");
    }

    #[test]
    fn a_jobs_pod_gets_its_time_then_goes_too() {
        let mut w = workers_made(
            made("w-1", "workers", "nbg1", false, 86400),
            made("w-2", "workers", "fsn1", true, 86400),
        );
        mark(
            &mut w.nodes[0],
            REPLACE_ANNOTATION,
            &(NOW - 100).to_string(),
        );
        mark(
            &mut w.nodes[0],
            rotate::ROTATING_ANNOTATION,
            &(NOW - 60).to_string(),
        );
        w.nodes[0]["spec"]["unschedulable"] = json!(true);
        w.nodes
            .push(made("workers-abc", "workers", "nbg1", true, 90));
        w.servers
            .get_mut("hetzner")
            .unwrap()
            .as_mut()
            .unwrap()
            .push(server("workers-abc", "nbg1", "running"));
        w.pods = vec![job_pod("w-1")];
        assert_eq!(kinds(&decide(&w)), ["report RotationWaits"]);
        mark(
            &mut w.nodes[0],
            rotate::ROTATING_ANNOTATION,
            &(NOW - rotate::ROTATE_WAIT - 1).to_string(),
        );
        assert_eq!(kinds(&decide(&w)), ["drain w-1 ci/build-1"]);
    }

    #[test]
    fn a_rotating_node_that_dies_is_fenced() {
        let mut w = workers_made(
            made("w-1", "workers", "nbg1", false, 86400),
            made("w-2", "workers", "fsn1", true, 86400),
        );
        mark(
            &mut w.nodes[0],
            REPLACE_ANNOTATION,
            &(NOW - 100).to_string(),
        );
        mark(
            &mut w.nodes[0],
            rotate::ROTATING_ANNOTATION,
            &(NOW - 60).to_string(),
        );
        w.servers = [(
            "hetzner".to_string(),
            Some(vec![server("w-2", "fsn1", "running")]),
        )]
        .into();
        let k = kinds(&decide(&w));
        assert_eq!(k[0], "fence w-1 server-gone", "{k:?}");
    }

    #[test]
    fn a_volume_outside_the_template_keeps_its_node_where_it_is() {
        let (pod, pvc, pv) = forgejo("w-1");
        let mut w = workers_made(
            made("w-1", "workers", "nbg1", false, 86400),
            made("w-2", "workers", "fsn1", false, 86400),
        );
        w.pods = vec![pod];
        w.pvcs = vec![pvc];
        w.pvs = vec![pv];
        // The template leaves nbg1 for hel1; forgejo's volume stays in nbg1.
        w.groups.get_mut("workers").unwrap().providers[0].locations =
            vec!["fsn1".into(), "hel1".into()];
        mark(
            &mut w.nodes[0],
            REPLACE_ANNOTATION,
            &(NOW - 100).to_string(),
        );
        assert_eq!(kinds(&decide(&w)), ["create workers hetzner:nbg1"]);

        // Off to another provider: its volume can't follow, so it's said,
        // and the next node out of date goes instead.
        w.groups.get_mut("workers").unwrap().providers = serde_json::from_value(json!([
            {"name": "upcloud", "server_type": "2xCPU-4GB", "locations": ["de-fra1"]}
        ]))
        .unwrap();
        let actions = decide(&w);
        assert_eq!(kinds(&actions), ["mark w-2", "report RotationBlocked"]);
        let Action::Report { message, .. } = &actions[1] else {
            panic!()
        };
        // It names the move that would let it go.
        assert!(
            message.contains("`uz kube volume move forgejo/data --to de-fra1`"),
            "{message}"
        );
        // w-2 is on its way: w-1 waits, said each round.
        mark(&mut w.nodes[1], REPLACE_ANNOTATION, &(NOW - 50).to_string());
        assert_eq!(
            kinds(&decide(&w)),
            ["create workers upcloud:de-fra1", "report RotationBlocked"]
        );
    }

    #[test]
    fn a_local_volume_keeps_its_node() {
        let mut w = workers_made(
            made("w-1", "workers", "nbg1", false, 86400),
            made("w-2", "workers", "fsn1", true, 86400),
        );
        w.pvs = vec![json!({
            "metadata": {"name": "pvc-local"},
            "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                {"key": "kubernetes.io/hostname", "operator": "In", "values": ["w-1"]}
            ]}]}}},
        })];
        assert_eq!(kinds(&decide(&w)), ["report RotationBlocked"]);
        let Action::Report { message, .. } = &decide(&w)[0] else {
            panic!()
        };
        assert!(message.contains("local volume pvc-local"), "{message}");
    }

    #[test]
    fn single_pod_services_wait_for_the_rotate_window() {
        let (pod, pvc, pv) = forgejo("w-1");
        let mut w = workers_made(
            made("w-1", "workers", "nbg1", false, 86400),
            made("w-2", "workers", "fsn1", true, 86400),
        );
        w.pods = vec![pod];
        w.pvcs = vec![pvc];
        w.pvs = vec![pv];
        // NOW is 08:00 UTC.
        assert_eq!((NOW % 86400) / 3600, 8);
        w.groups.get_mut("workers").unwrap().rotate_window = Some("02:00-05:00".into());
        assert_eq!(kinds(&decide(&w)), ["report RotationWaits"]);
        w.groups.get_mut("workers").unwrap().rotate_window = Some("07:30-09:00".into());
        assert_eq!(kinds(&decide(&w)), ["mark w-1"]);
    }

    #[test]
    fn no_rotation_while_the_group_is_short_or_busy() {
        let mut w = workers_made(
            made("w-1", "workers", "nbg1", false, 86400),
            node("w-2", "workers", "fsn1", false, 400),
        );
        // w-2 is dead: it's dealt with first.
        let k = kinds(&decide(&w));
        assert!(!k.iter().any(|a| a.starts_with("mark")), "{k:?}");
        // A provider that doesn't answer: nothing new.
        w.nodes[1] = made("w-2", "workers", "fsn1", true, 86400);
        w.servers = [("hetzner".to_string(), None)].into();
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
    }

    #[test]
    fn no_idle_node_goes_while_one_is_rotated() {
        let mut w = after_burst(&[("ci-1", "nbg1", IDLE * 3), ("ci-2", "fsn1", IDLE * 3)]);
        assert_eq!(kinds(&decide(&w)), ["scale-down ci-1"]);
        mark(
            &mut w.nodes[3],
            REPLACE_ANNOTATION,
            &(NOW - 100).to_string(),
        );
        // ci-2 leaves fsn1 with none: its successor goes there first.
        assert_eq!(kinds(&decide(&w)), ["create ci hetzner:fsn1,hetzner:nbg1"]);
    }

    #[test]
    fn a_rotated_ingress_hands_its_ip_over_first() {
        let mut fresh = made("i-1", "workers", "fsn1", false, 86400);
        fresh["metadata"]["labels"][GROUP_LABEL] = json!("ingress-a");
        let mut w = edge(
            vec![fresh],
            vec![
                server("i-1", "fsn1", "running"),
                server("i-2", "fsn1", "running"),
            ],
            Some("i-1"),
        );
        assert_eq!(kinds(&decide(&w)), ["mark i-1"]);
        mark(
            &mut w.nodes[0],
            REPLACE_ANNOTATION,
            &(NOW - 200).to_string(),
        );
        // Its own location first, then the rest of its IP's network zone.
        assert_eq!(
            kinds(&decide(&w)),
            ["create ingress-a hetzner:fsn1,hetzner:hel1,hetzner:nbg1"]
        );
        let mut new = made("i-2", "workers", "fsn1", true, 100);
        new["metadata"]["labels"][GROUP_LABEL] = json!("ingress-a");
        new["metadata"]["labels"][uz::kube::groups::TEMPLATE_LABEL] = json!(ingress().template());
        w.nodes.push(new);
        // Settled: the IP moves first, and the old one waits for it.
        assert_eq!(
            kinds(&decide(&w)),
            [
                format!("assign {FIP} i-2 from i-1"),
                "report Handover".into()
            ]
        );
        w.floating_ips = [("hetzner".to_string(), Some(vec![fip(Some("i-2"))]))].into();
        assert_eq!(kinds(&decide(&w)), ["rotate i-1 "]);
    }

    /// core with the controllers' API on [`FIP`], held by `on`, every
    /// controller answering on it.
    fn api(on: Option<&str>) -> World {
        let mut w = core(
            [
                cp("cp-1", "nbg1", 9999),
                cp("cp-2", "fsn1", 9999),
                cp("cp-3", "hel1", 9999),
            ]
            .into_iter()
            .map(|mut n| {
                mark(&mut n, FLOATING_IPS_ANNOTATION, FIP);
                n
            })
            .collect(),
        );
        w.groups.get_mut("controllers").unwrap().floating_ips = serde_json::from_value(
            json!([{"ip": FIP, "for": "api", "provider": "hetzner", "location": "fsn1"}]),
        )
        .unwrap();
        w.floating_ips = [("hetzner".to_string(), Some(vec![fip(on)]))].into();
        w
    }

    #[test]
    fn the_apis_ip_leaves_a_controller_failing_readyz_at_once() {
        let mut w = api(Some("cp-1"));
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        // Its Node still says Ready: /readyz is what counts.
        w.api_ready = [("cp-1".to_string(), false), ("cp-2".to_string(), true)].into();
        assert_eq!(kinds(&decide(&w)), [format!("assign {FIP} cp-2 from cp-1")]);
        // NotReady, just now: no waiting for dead_after either.
        let mut w = api(Some("cp-1"));
        w.nodes[0]["status"]["conditions"][0] =
            json!({"type": "Ready", "status": "Unknown", "lastTransitionTime": at(5)});
        assert_eq!(
            kinds(&decide(&w))[0],
            format!("assign {FIP} cp-2 from cp-1")
        );
        // Its server deleted: the IP is on none, and a live one takes it.
        let mut w = api(None);
        w.api_ready = [("cp-2".to_string(), false)].into();
        assert_eq!(kinds(&decide(&w))[0], format!("assign {FIP} cp-1"));
    }

    #[test]
    fn the_apis_ip_stays_off_the_autoscalers_own_controller() {
        // Free: it goes to a controller the autoscaler doesn't run on.
        let mut w = api(None);
        w.leader_node = Some("cp-1".into());
        assert_eq!(kinds(&decide(&w)), [format!("assign {FIP} cp-2")]);
        // Held there: it moves off once another is settled.
        let mut w = api(Some("cp-1"));
        w.leader_node = Some("cp-1".into());
        assert_eq!(kinds(&decide(&w)), [format!("assign {FIP} cp-2 from cp-1")]);
        for n in [1, 2] {
            w.nodes[n] = cp(name(&w.nodes[n].clone()), "fsn1", 10);
            mark(&mut w.nodes[n], FLOATING_IPS_ANNOTATION, FIP);
        }
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
        // Elsewhere: it stays.
        let mut w = api(Some("cp-3"));
        w.leader_node = Some("cp-1".into());
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
    }

    #[test]
    fn the_apis_ip_only_goes_to_a_controller_that_answers_on_it() {
        // cp-1 says nothing (an older uzcoded), cp-2 answers on others.
        let mut w = api(None);
        w.nodes[0]["metadata"]["annotations"] = json!({});
        mark(&mut w.nodes[1], FLOATING_IPS_ANNOTATION, "198.51.100.1");
        assert_eq!(kinds(&decide(&w)), [format!("assign {FIP} cp-3")]);
        // Held by one that doesn't: it moves.
        let mut w = api(Some("cp-1"));
        w.nodes[0]["metadata"]["annotations"] = json!({});
        assert_eq!(kinds(&decide(&w)), [format!("assign {FIP} cp-2 from cp-1")]);
        // None does: it stays where it is.
        for n in 0..3 {
            w.nodes[n]["metadata"]["annotations"] = json!({});
        }
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
    }

    #[test]
    fn a_controller_being_replaced_hands_the_apis_ip_over_first() {
        let mut w = api(Some("cp-1"));
        mark(&mut w.nodes[0], REPLACE_ANNOTATION, &(NOW - 60).to_string());
        assert!(
            kinds(&decide(&w)).contains(&format!("assign {FIP} cp-2 from cp-1")),
            "{:?}",
            kinds(&decide(&w))
        );
    }

    #[test]
    fn an_out_of_date_controller_is_marked_when_the_others_are_calm() {
        let mut cp1 = cp("controllers-a", "nbg1", 9999);
        cp1["metadata"]["labels"][uz::kube::groups::TEMPLATE_LABEL] = json!("0000000000");
        let mut cp2 = cp("controllers-b", "fsn1", 9999);
        cp2["metadata"]["labels"][uz::kube::groups::TEMPLATE_LABEL] =
            json!(groups()["controllers"].template());
        let w = core(vec![cp1, cp2, cp("cp-3", "hel1", 9999)]);
        assert_eq!(kinds(&decide(&w)), ["mark controllers-a"]);
        // cp-3 was made by hand: never by itself.
        let w = core(vec![
            cp("cp-1", "nbg1", 9999),
            cp("cp-2", "fsn1", 9999),
            cp("cp-3", "hel1", 9999),
        ]);
        assert!(decide(&w).is_empty(), "{:?}", kinds(&decide(&w)));
    }
}
