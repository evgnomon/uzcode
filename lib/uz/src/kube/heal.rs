// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The end-to-end heal test (#98, ADR-0002): `uz kube group verify`.
//!
//! It kills nodes of a live cluster the ways they die (a server deleted, a
//! Node deleted, a whole location powered off) and checks that the groups
//! put everything back by themselves: the node replaced and Ready, in the
//! place its volumes need, every workload that was ready ready again, the
//! API and the edge answering meanwhile, the Floating IPs on the new nodes.
//!
//! Each [`Drill`] first [`plan`]s from a [`Snapshot`] of the cluster and
//! its providers, touching nothing: a drill whose preconditions don't hold
//! (a hand-made node that nothing would replace, a Floating IP not there
//! yet, a role with only one copy) is *blocked* and never run, and says
//! which issue it waits on. Killing a hand-made controller would lose an
//! etcd member for good; the plan is what keeps the test from doing that.

use super::groups::{
    CONFIG, GROUP_LABEL, Group, Groups, LEASE, NAMESPACE, Offer, PROVIDER_LABEL, Purpose,
    REGION_LABEL, REPLACE_ANNOTATION, Role, TEMPLATE_LABEL, groups_from_config, in_window,
    providers_used,
};

mod change;
use super::remote::kubectl;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// On the groups' ConfigMap: places the autoscaler must treat as down
/// (out of capacity), comma-separated `provider:location`. The location
/// drill sets it while the location's servers are off, so a powered-off
/// location also can't take new servers, as in a real outage.
pub const DOWN_ANNOTATION: &str = "uzcode.ai/down";

/// On a controller's Node: uzcoded's kube module watches etcd's quorum
/// there and resets the cluster by itself when it's lost (#104). The
/// quorum drill only runs when every controller says so.
pub const QUORUM_RECOVERY_ANNOTATION: &str = "uzcode.ai/quorum-recovery";

/// On a Node: the address flannel's peers send its pod traffic to.
const FLANNEL_PUBLIC_IP: &str = "flannel.alpha.coreos.com/public-ip";

/// The autoscaler counts as acting when its Lease was renewed this
/// recently.
const LEASE_FRESH: i64 = 60;
/// An outage of the API or the edge shorter than this is one missed probe,
/// not "down".
const BLIP: Duration = Duration::from_secs(10);
/// How soon `kubectl` works again after the API's Floating IP holder dies
/// (#112).
const API_BACK_WITHIN: Duration = Duration::from_secs(30);
/// The newest etcd snapshot outside the cluster may be this old (#103).
const SNAPSHOT_FRESH: i64 = 2 * 3600;
/// How long a single-pod service may be down when its node is rotated, and
/// when its node dies (#108).
const PLANNED_GAP: Duration = Duration::from_secs(2 * 60);
const UNPLANNED_GAP: Duration = Duration::from_secs(5 * 60);
/// On a node the autoscaler is draining to rotate it out: since when
/// (the autoscaler's `rotate::ROTATING_ANNOTATION`).
const ROTATING_ANNOTATION: &str = "uzcode.ai/rotating";

/// A single-pod service (#108): one pod its controller makes again, on a
/// volume only one node at a time can use, bound to a location. Forgejo,
/// Stalwart, RustFS.
#[derive(Debug, Clone, PartialEq)]
pub struct Single {
    pub namespace: String,
    /// Its Deployment or StatefulSet, `namespace/name`.
    pub workload: String,
    /// Its claims of that kind: the pod that has them next is the same
    /// service.
    pub claims: Vec<String>,
}

fn terminating(pod: &Value) -> bool {
    pod["metadata"]["deletionTimestamp"].is_string()
}

/// Whether `single` is served in `pods`: a pod on its claims Ready, and
/// not going, on a node other than `not_on` (one that died still says
/// its pods are Ready for a while).
pub fn served(pods: &[Value], single: &Single, not_on: Option<&str>) -> bool {
    pods.iter()
        .filter(|p| namespace(p) == single.namespace && !terminating(p))
        .filter(|p| {
            str_of(p, &["spec", "nodeName"]).is_some_and(|n| !n.is_empty() && Some(n) != not_on)
        })
        .filter(|p| {
            list(&p["status"]["conditions"])
                .iter()
                .any(|c| c["type"] == "Ready" && c["status"] == "True")
        })
        .any(|p| {
            list(&p["spec"]["volumes"])
                .iter()
                .filter_map(|v| v["persistentVolumeClaim"]["claimName"].as_str())
                .any(|c| single.claims.iter().any(|m| m == c))
        })
}

/// One way of killing nodes, and what must happen after.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Drill {
    WorkerRotate,
    Image,
    Provider,
    Scale,
    WorkerForced,
    WorkerGraceful,
    Ingress,
    Bastion,
    ApiHolder,
    Controller,
    TwoControllers,
    Location,
}

impl Drill {
    /// In the order they run: the cheapest first, losing a location last.
    pub const ALL: [Drill; 12] = [
        Drill::WorkerRotate,
        Drill::Image,
        Drill::Provider,
        Drill::Scale,
        Drill::WorkerForced,
        Drill::WorkerGraceful,
        Drill::Ingress,
        Drill::Bastion,
        Drill::ApiHolder,
        Drill::Controller,
        Drill::TwoControllers,
        Drill::Location,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Drill::WorkerRotate => "worker-rotate",
            Drill::Image => "image",
            Drill::Provider => "provider",
            Drill::Scale => "scale",
            Drill::WorkerForced => "worker-forced",
            Drill::WorkerGraceful => "worker-graceful",
            Drill::Ingress => "ingress",
            Drill::Bastion => "bastion",
            Drill::ApiHolder => "api-holder",
            Drill::Controller => "controller",
            Drill::TwoControllers => "two-controllers",
            Drill::Location => "location",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Drill::WorkerRotate => {
                "the worker running single-pod services rotated (uz kube group rotate)"
            }
            Drill::Image => "the workers' image changed: every worker rotated, then back",
            Drill::Provider => "the ci group moved to the other provider, node by node, then back",
            Drill::Scale => {
                "20 CI jobs and a workspace: the groups grow for them, then back to min"
            }
            Drill::WorkerForced => "a worker's server deleted",
            Drill::WorkerGraceful => "a worker's Node deleted (kubectl delete node)",
            Drill::Ingress => "an ingress node's server deleted, the edge answering on the other",
            Drill::Bastion => "the bastion's server deleted",
            Drill::ApiHolder => "the controller holding the API's Floating IP deleted",
            Drill::Controller => "a controller's server deleted, the API answering throughout",
            Drill::TwoControllers => "two controllers' servers deleted: quorum lost",
            Drill::Location => "every node in one location powered off",
        }
    }

    pub fn parse(text: &str) -> Result<Drill> {
        Drill::ALL
            .into_iter()
            .find(|d| d.name() == text)
            .ok_or_else(|| {
                anyhow!(
                    "no check {text:?}; the checks are: {}",
                    Drill::ALL.map(Drill::name).join(", ")
                )
            })
    }
}

/// What the test sees of the cluster and its providers at one moment.
#[derive(Debug, Default, Clone)]
pub struct Snapshot {
    /// Seconds since the epoch.
    pub now: i64,
    pub groups: Groups,
    pub nodes: Vec<Value>,
    pub pods: Vec<Value>,
    pub pvcs: Vec<Value>,
    pub pvs: Vec<Value>,
    /// Deployments, StatefulSets and DaemonSets.
    pub workloads: Vec<Value>,
    /// k3s's ETCDSnapshotFiles.
    pub snapshots: Vec<Value>,
    /// The hostnames the edge serves (HTTPRoutes).
    pub hosts: Vec<String>,
    pub servers: Vec<cloud::Server>,
    pub floating_ips: Vec<cloud::FloatingIp>,
    /// The groups' ConfigMap's annotations.
    pub annotations: BTreeMap<String, String>,
    /// When the autoscaler's Lease was last renewed.
    pub lease_renewed: Option<i64>,
    /// Whether `/readyz/etcd` says ok.
    pub etcd_ok: bool,
    /// The autoscaler's Warning events: (when, message).
    pub warnings: Vec<(i64, String)>,
    /// Where new nodes download uzcoded from: the cluster's own build and
    /// its mirrors, else the releases.
    pub uzcoded: Vec<String>,
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn str_of<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_str()
}

fn epoch(time: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(time)
        .ok()
        .map(|t| t.timestamp())
}

pub fn name(object: &Value) -> &str {
    str_of(object, &["metadata", "name"]).unwrap_or_default()
}

fn namespace(object: &Value) -> &str {
    str_of(object, &["metadata", "namespace"]).unwrap_or_default()
}

fn label<'a>(node: &'a Value, key: &str) -> Option<&'a str> {
    node["metadata"]["labels"][key].as_str()
}

fn ready(node: &Value) -> bool {
    list(&node["status"]["conditions"])
        .iter()
        .any(|c| c["type"] == "Ready" && c["status"] == "True")
}

/// Made by its group (`uz kube group add` or the autoscaler), not by hand
/// and adopted: only those carry the template they were made from.
fn made_by_group(node: &Value) -> bool {
    label(node, TEMPLATE_LABEL).is_some()
}

fn location(node: &Value) -> Option<&str> {
    label(node, REGION_LABEL)
}

fn provider_of(node: &Value) -> Option<&str> {
    label(node, PROVIDER_LABEL).or(label(node, "provider"))
}

/// The locations a PV may be used from, by its node affinity.
fn pv_locations(pv: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for term in list(&pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"]) {
        for e in list(&term["matchExpressions"]) {
            let key = e["key"].as_str().unwrap_or_default();
            if (key == REGION_LABEL || key == "csi.hetzner.cloud/location") && e["operator"] == "In"
            {
                out.extend(
                    list(&e["values"])
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string),
                );
            }
        }
    }
    out
}

/// A workload's key: `Deployment ns/name`.
fn workload_key(w: &Value) -> String {
    format!(
        "{} {}/{}",
        w["kind"].as_str().unwrap_or_default(),
        namespace(w),
        name(w)
    )
}

/// How many replicas a workload wants and has ready.
fn replicas(w: &Value) -> (i64, i64) {
    let n = |v: &Value| v.as_i64().unwrap_or(0);
    match w["kind"].as_str() {
        Some("DaemonSet") => (
            n(&w["status"]["desiredNumberScheduled"]),
            n(&w["status"]["numberReady"]),
        ),
        _ => (n(&w["spec"]["replicas"]), n(&w["status"]["readyReplicas"])),
    }
}

impl Snapshot {
    pub fn node(&self, name: &str) -> Option<&Value> {
        self.nodes.iter().find(|n| self::name(n) == name)
    }

    /// The nodes of `group`.
    pub fn members(&self, group: &str) -> Vec<&Value> {
        self.nodes
            .iter()
            .filter(|n| label(n, GROUP_LABEL) == Some(group))
            .collect()
    }

    /// The groups with `role`, by name.
    pub fn groups_of(&self, role: Role) -> Vec<(&String, &Group)> {
        self.groups.iter().filter(|(_, g)| g.role == role).collect()
    }

    /// The server a node runs on.
    pub fn server_of(&self, node: &str) -> Option<&cloud::Server> {
        let provider = self.node(node).and_then(provider_of);
        self.servers
            .iter()
            .find(|s| s.name == node && provider.is_none_or(|p| s.provider == p))
    }

    /// The node holding the Floating IP `ip`, by its provider.
    pub fn holder(&self, ip: &str) -> Option<&str> {
        let fip = self.floating_ips.iter().find(|f| f.ip == ip)?;
        let id = fip.server.as_deref()?;
        self.servers
            .iter()
            .find(|s| s.id == id && s.provider == fip.provider)
            .map(|s| s.name.as_str())
    }

    /// Whether `server` is a server `group` made: a bastion's (#111),
    /// which is no node.
    fn group_server(&self, group: &str, server: &str) -> bool {
        self.servers.iter().any(|s| {
            s.name == server
                && s.labels
                    .get(super::groups::SERVER_GROUP_LABEL)
                    .map(String::as_str)
                    == Some(group)
        })
    }

    /// The group's Floating IPs for `purpose`.
    fn ips(&self, group: &str, purpose: Purpose) -> Vec<String> {
        self.groups
            .get(group)
            .map(|g| {
                g.floating_ips
                    .iter()
                    .filter(|f| f.purpose == purpose && !f.ip.is_empty())
                    .map(|f| f.ip.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The locations the volumes of the pods on `node` are bound to.
    pub fn volume_locations(&self, node: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for pod in self
            .pods
            .iter()
            .filter(|p| p["spec"]["nodeName"].as_str() == Some(node))
        {
            for claim in list(&pod["spec"]["volumes"])
                .iter()
                .filter_map(|v| v["persistentVolumeClaim"]["claimName"].as_str())
            {
                let pv = self
                    .pvcs
                    .iter()
                    .find(|c| namespace(c) == namespace(pod) && name(c) == claim)
                    .and_then(|c| c["spec"]["volumeName"].as_str())
                    .and_then(|v| self.pvs.iter().find(|pv| name(pv) == v));
                if let Some(pv) = pv {
                    out.extend(pv_locations(pv));
                }
            }
        }
        out
    }

    /// The PV a pod's claim is bound to.
    fn pv_of(&self, pod: &Value, claim: &str) -> Option<(&Value, &Value)> {
        let pvc = self
            .pvcs
            .iter()
            .find(|c| namespace(c) == namespace(pod) && name(c) == claim)?;
        let volume = pvc["spec"]["volumeName"].as_str()?;
        Some((pvc, self.pvs.iter().find(|pv| name(pv) == volume)?))
    }

    fn claims_of(pod: &Value) -> impl Iterator<Item = &str> {
        list(&pod["spec"]["volumes"])
            .iter()
            .filter_map(|v| v["persistentVolumeClaim"]["claimName"].as_str())
    }

    fn pods_on(&self, node: &str) -> impl Iterator<Item = &Value> {
        self.pods.iter().filter(move |p| {
            p["spec"]["nodeName"].as_str() == Some(node)
                && !terminating(p)
                && !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed"))
        })
    }

    /// The single-pod services running on `node`, by workload.
    pub fn singles_on(&self, node: &str) -> Vec<Single> {
        let mut out: Vec<Single> = Vec::new();
        for pod in self.pods_on(node) {
            let owner = list(&pod["metadata"]["ownerReferences"])
                .iter()
                .find(|o| o["controller"] == true);
            let Some(owner) = owner else { continue };
            let owner_name = owner["name"].as_str().unwrap_or_default();
            let workload = match owner["kind"].as_str() {
                Some("StatefulSet") => owner_name,
                Some("ReplicaSet") => label(pod, "pod-template-hash")
                    .and_then(|h| owner_name.strip_suffix(&format!("-{h}")))
                    .unwrap_or(owner_name),
                _ => continue,
            };
            let claims: Vec<String> = Self::claims_of(pod)
                .filter(|c| {
                    self.pv_of(pod, c).is_some_and(|(pvc, pv)| {
                        let shared = list(&pvc["spec"]["accessModes"])
                            .iter()
                            .all(|m| matches!(m.as_str(), Some("ReadWriteMany" | "ReadOnlyMany")))
                            && !list(&pvc["spec"]["accessModes"]).is_empty();
                        !shared && !pv_locations(pv).is_empty()
                    })
                })
                .map(str::to_string)
                .collect();
            if claims.is_empty() {
                continue;
            }
            let workload = format!("{}/{workload}", namespace(pod));
            if !out.iter().any(|s| s.workload == workload) {
                out.push(Single {
                    namespace: namespace(pod).to_string(),
                    workload,
                    claims,
                });
            }
        }
        out.sort_by(|a, b| a.workload.cmp(&b.workload));
        out
    }

    /// The local volumes (pinned to a host) of the pods on `node`: such a
    /// node isn't rotated until that data moves (#96).
    pub fn local_on(&self, node: &str) -> Vec<String> {
        let mut out = Vec::new();
        for pod in self.pods_on(node) {
            for claim in Self::claims_of(pod) {
                let Some((_, pv)) = self.pv_of(pod, claim) else {
                    continue;
                };
                let pinned = list(&pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"])
                    .iter()
                    .flat_map(|t| list(&t["matchExpressions"]))
                    .any(|e| e["key"] == "kubernetes.io/hostname");
                if pinned {
                    out.push(format!("{}/{claim}", namespace(pod)));
                }
            }
        }
        out
    }

    /// The pods on `node` that may run there only, by its hostname (a
    /// `nodeSelector` or a required node affinity, like Stalwart's
    /// `mail_node`): rotated out, nothing could take them.
    pub fn pinned_on(&self, node: &str) -> Vec<String> {
        let mut out = Vec::new();
        for pod in self.pods_on(node) {
            let spec = &pod["spec"];
            let by_selector = spec["nodeSelector"]["kubernetes.io/hostname"].is_string();
            let terms = list(
                &spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
                    ["nodeSelectorTerms"],
            );
            // Pinned when every term names a host: one that doesn't lets
            // the pod go elsewhere.
            let by_affinity = !terms.is_empty()
                && terms.iter().all(|t| {
                    list(&t["matchExpressions"]).iter().any(|e| {
                        e["key"] == "kubernetes.io/hostname"
                            && matches!(e["operator"].as_str(), Some("In"))
                    })
                });
            if by_selector || by_affinity {
                let pod = format!("{}/{}", namespace(pod), name(pod));
                if !out.contains(&pod) {
                    out.push(pod);
                }
            }
        }
        out
    }

    /// The PVs bound to `location`, with their claims.
    pub fn bound_to(&self, location: &str) -> Vec<String> {
        self.pvs
            .iter()
            .filter(|pv| pv_locations(pv).contains(location))
            .map(|pv| {
                format!(
                    "{} ({}/{})",
                    name(pv),
                    str_of(pv, &["spec", "claimRef", "namespace"]).unwrap_or("-"),
                    str_of(pv, &["spec", "claimRef", "name"]).unwrap_or("-")
                )
            })
            .collect()
    }

    /// The workloads with every replica ready.
    pub fn ready_workloads(&self) -> BTreeSet<String> {
        self.workloads
            .iter()
            .filter(|w| {
                let (want, have) = replicas(w);
                want > 0 && have >= want
            })
            .map(workload_key)
            .collect()
    }

    /// Those of `keys` not fully ready now.
    pub fn unready(&self, keys: &BTreeSet<String>) -> Vec<String> {
        let now = self.ready_workloads();
        keys.iter().filter(|k| !now.contains(*k)).cloned().collect()
    }

    /// Deployments and StatefulSets of two replicas or more.
    fn doubled(&self) -> Vec<&Value> {
        self.workloads
            .iter()
            .filter(|w| w["kind"] != "DaemonSet" && replicas(w).0 >= 2)
            .collect()
    }

    /// The locations of a workload's ready pods, by its selector's
    /// `matchLabels`.
    fn pod_locations(&self, w: &Value) -> BTreeSet<String> {
        let Some(selector) = w["spec"]["selector"]["matchLabels"].as_object() else {
            return BTreeSet::new();
        };
        self.pods
            .iter()
            .filter(|p| namespace(p) == namespace(w))
            .filter(|p| {
                selector
                    .iter()
                    .all(|(k, v)| p["metadata"]["labels"].get(k) == Some(v))
            })
            .filter(|p| {
                list(&p["status"]["conditions"])
                    .iter()
                    .any(|c| c["type"] == "Ready" && c["status"] == "True")
            })
            .filter_map(|p| p["spec"]["nodeName"].as_str())
            .filter_map(|n| self.node(n).and_then(location))
            .map(str::to_string)
            .collect()
    }

    /// Workloads of two replicas or more whose ready pods all sit in one
    /// location, so losing it loses them.
    pub fn one_location_workloads(&self) -> Vec<String> {
        self.doubled()
            .into_iter()
            .filter(|w| self.pod_locations(w).len() < 2)
            .map(workload_key)
            .collect()
    }

    /// Workloads of two replicas or more whose ready pods are already in
    /// two locations or more: losing one location must leave them a copy.
    pub fn spread_workloads(&self) -> BTreeSet<String> {
        self.doubled()
            .into_iter()
            .filter(|w| self.pod_locations(w).len() >= 2)
            .map(workload_key)
            .collect()
    }

    /// Workloads of two replicas or more with none ready.
    pub fn down_workloads(&self) -> Vec<String> {
        self.doubled()
            .into_iter()
            .filter(|w| replicas(w).1 == 0)
            .map(workload_key)
            .collect()
    }

    /// Why the autoscaler isn't acting, if it isn't.
    fn autoscaler_down(&self) -> Option<String> {
        match self.lease_renewed {
            Some(t) if self.now - t <= LEASE_FRESH => None,
            Some(t) => Some(format!(
                "the autoscaler's Lease wasn't renewed for {}s: it isn't acting (#93)",
                self.now - t
            )),
            None => Some("the autoscaler isn't running: no uz-autoscaler Lease (#93)".into()),
        }
    }

    /// Why no new node may boot when the drill kills the wrong one: every
    /// place new nodes download uzcoded from is a host this cluster's own
    /// edge serves (git.clusterlean.com is Forgejo, a single pod of core),
    /// so the node running it could never be replaced (#98).
    fn uzcoded_on_itself(&self) -> Option<String> {
        let host = |url: &str| -> Option<String> {
            Some(url.split("://").nth(1)?.split('/').next()?.to_string())
        };
        let hosts: BTreeSet<String> = self.uzcoded.iter().filter_map(|u| host(u)).collect();
        if hosts.is_empty() || !hosts.iter().all(|h| self.hosts.contains(h)) {
            return None;
        }
        Some(format!(
            "new nodes download uzcoded only from {}, which this cluster serves itself: \
             the node running it couldn't be replaced (uz daemon publish mirrors it off the \
             cluster, #98)",
            hosts.into_iter().collect::<Vec<_>>().join(", ")
        ))
    }

    /// Why `group` isn't whole and self-healing: hand-made nodes, which
    /// nothing replaces like for like, or fewer Ready nodes than its size.
    fn whole(&self, group: &str, issue: &str) -> Vec<String> {
        let mut out = Vec::new();
        let Some(g) = self.groups.get(group) else {
            return vec![format!("no group {group} {issue}")];
        };
        let members = self.members(group);
        let by_hand: Vec<&str> = members
            .iter()
            .filter(|n| !made_by_group(n))
            .map(|n| name(n))
            .collect();
        if !by_hand.is_empty() {
            out.push(format!(
                "{group} has hand-made nodes: {} {issue}",
                by_hand.join(", ")
            ));
        }
        let up = members.iter().filter(|n| ready(n)).count() as u32;
        if up < g.floor().max(1) {
            out.push(format!(
                "{group} has {up} Ready node(s) of {} {issue}",
                g.floor().max(1)
            ));
        }
        let on_fip = self.flannel_on_floating_ip(&members);
        if !on_fip.is_empty() {
            out.push(format!(
                "{} of {group} give flannel a Floating IP for their own address (#130)",
                on_fip.join(", ")
            ));
        }
        out
    }

    /// The nodes whose flannel endpoint is a Floating IP: only its holder
    /// gets what's sent there, so a peer that starts again, or a new node,
    /// may not reach the others' pods (#130).
    fn flannel_on_floating_ip<'a>(&self, nodes: &[&'a Value]) -> Vec<&'a str> {
        let fips: BTreeSet<&str> = self
            .floating_ips
            .iter()
            .map(|f| f.ip.as_str())
            .chain(
                self.groups
                    .values()
                    .flat_map(|g| g.floating_ips.iter().map(|f| f.ip.as_str())),
            )
            .filter(|ip| !ip.is_empty())
            .collect();
        nodes
            .iter()
            .filter(|n| {
                n["metadata"]["annotations"][FLANNEL_PUBLIC_IP]
                    .as_str()
                    .is_some_and(|ip| fips.contains(ip))
            })
            .map(|n| name(n))
            .collect()
    }

    /// Why the controllers aren't three group-made nodes in three
    /// locations, healthy.
    fn controllers_whole(&self) -> (Option<&str>, Vec<String>) {
        let groups = self.groups_of(Role::Controller);
        let Some((name, g)) = groups.first() else {
            return (None, vec!["no controllers group (#90)".into()]);
        };
        let mut out = self.whole(name, "(#123)");
        let members = self.members(name);
        let places: BTreeSet<&str> = members.iter().filter_map(|n| location(n)).collect();
        if (places.len() as u32) < g.floor() || places.len() < members.len() {
            out.push(format!(
                "{name} aren't one per location: {} (#123)",
                members
                    .iter()
                    .map(|n| format!("{} in {}", self::name(n), location(n).unwrap_or("?")))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !self.etcd_ok {
            out.push("etcd isn't healthy (/readyz/etcd)".into());
        }
        (Some(name.as_str()), out)
    }

    /// The groups' places marked down ([`DOWN_ANNOTATION`]).
    pub fn down(&self) -> BTreeSet<(String, String)> {
        parse_down(
            self.annotations
                .get(DOWN_ANNOTATION)
                .map(String::as_str)
                .unwrap_or_default(),
        )
    }
}

/// `hetzner:nbg1,upcloud:de-fra1` as places.
pub fn parse_down(text: &str) -> BTreeSet<(String, String)> {
    text.split(',')
        .filter_map(|p| p.trim().split_once(':'))
        .map(|(p, l)| (p.trim().to_string(), l.trim().to_string()))
        .filter(|(p, l)| !p.is_empty() && !l.is_empty())
        .collect()
}

/// What a drill kills, decided before anything is touched.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub drill: Drill,
    /// The group whose nodes die.
    pub group: String,
    /// The nodes it kills.
    pub nodes: Vec<String>,
    /// Where the replacement must come up, for a node with volumes.
    pub needs: Option<String>,
    /// The location drill's place.
    pub place: Option<(String, String)>,
    /// What else is checked: the other ingress IPs, the API's IP.
    pub ips: Vec<String>,
    /// An edge hostname to ask for.
    pub host: Option<String>,
    /// For the location drill, the workloads already in two locations or
    /// more, which must keep a copy up while the place is off.
    pub spread: BTreeSet<String>,
    /// For the location drill, the workloads of two copies in one location,
    /// which aren't checked: spreading app pods is #114's.
    pub unchecked: Vec<String>,
    /// The single-pod services on the node, each timed until it's served
    /// again (#108).
    pub singles: Vec<Single>,
    /// For the provider drill, where the group goes: the other provider
    /// and its locations; the server type is picked when it runs.
    pub to: Option<Offer>,
    /// For the scale drill, the groups that grow: `ci`, then `workspace`.
    pub groups: Vec<String>,
    /// For the scale drill, how the workspaces are made: their image,
    /// whether it pulls with the registry's secret, and their volumes'
    /// storage class.
    pub workspace: Option<(String, bool, Option<String>)>,
}

impl Plan {
    fn new(drill: Drill, group: &str, nodes: Vec<String>) -> Plan {
        Plan {
            drill,
            group: group.to_string(),
            nodes,
            needs: None,
            place: None,
            ips: Vec::new(),
            host: None,
            spread: BTreeSet::new(),
            unchecked: Vec::new(),
            singles: Vec::new(),
            to: None,
            groups: Vec::new(),
            workspace: None,
        }
    }

    /// What it'll do, for people.
    pub fn describe(&self) -> String {
        let mut text = match (&self.place, self.drill) {
            (Some((p, l)), _) => {
                format!("power off every node in {p} {l}: {}", self.nodes.join(", "))
            }
            (None, Drill::Image | Drill::Provider | Drill::Scale) => change::describe(self),
            (None, _) => format!("{} of {}", self.nodes.join(" and "), self.group),
        };
        if let Some(l) = &self.needs {
            text.push_str(&format!(", its volumes in {l}"));
        }
        if !self.singles.is_empty() {
            let limit = match self.drill {
                Drill::WorkerRotate | Drill::Image | Drill::Provider => PLANNED_GAP,
                _ => UNPLANNED_GAP,
            };
            text.push_str(&format!(
                "; single-pod services, each back within {}m: {}",
                limit.as_secs() / 60,
                self.singles
                    .iter()
                    .map(|s| s.workload.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if self.place.is_some() {
            text.push_str(&format!(
                "; {} spread workload(s) must keep a copy",
                self.spread.len()
            ));
            if !self.unchecked.is_empty() {
                text.push_str(&format!(
                    "; not checked, two copies in one location (#114): {}",
                    self.unchecked.join(", ")
                ));
            }
        }
        text
    }
}

/// What `drill` kills on the cluster as `snap` has it, or why it can't run
/// yet. `place` names the location drill's location (`nbg1`), else it
/// takes the one with the most nodes that holds a controller not holding
/// the API's IP.
pub fn plan(snap: &Snapshot, drill: Drill, place: Option<&str>) -> Result<Plan, Vec<String>> {
    let mut blocked: Vec<String> = snap.autoscaler_down().into_iter().collect();
    blocked.extend(snap.uzcoded_on_itself());
    let plan = match drill {
        Drill::WorkerRotate => rotate_plan(snap, &mut blocked),
        Drill::Image => change::image_plan(snap, &mut blocked),
        Drill::Provider => change::provider_plan(snap, &mut blocked),
        Drill::Scale => change::scale_plan(snap, &mut blocked),
        Drill::WorkerForced | Drill::WorkerGraceful => worker_plan(snap, drill, &mut blocked),
        Drill::Ingress => ingress_plan(snap, &mut blocked),
        Drill::Bastion => bastion_plan(snap, &mut blocked),
        Drill::ApiHolder => api_plan(snap, &mut blocked),
        Drill::Controller | Drill::TwoControllers => controller_plan(snap, drill, &mut blocked),
        Drill::Location => location_plan(snap, place, &mut blocked),
    };
    match plan {
        Some(plan) if blocked.is_empty() => Ok(plan),
        _ => {
            if blocked.is_empty() {
                blocked.push("nothing to kill".into());
            }
            Err(blocked)
        }
    }
}

/// The group of zone `worker`, the one the single-pod services run in.
fn worker_group<'a>(snap: &'a Snapshot, blocked: &mut Vec<String>) -> Option<&'a String> {
    let group = snap
        .groups_of(Role::Worker)
        .into_iter()
        .find(|(_, g)| g.zone.as_deref() == Some("worker"))
        .map(|(n, _)| n);
    if group.is_none() {
        blocked.push("no group of zone worker (#90)".into());
    }
    group
}

/// The worker running the most single-pod services, rotated by hand as
/// `uz kube group rotate` does. A hand-made node is rotated the same way
/// (#120), so it doesn't block this one.
fn rotate_plan(snap: &Snapshot, blocked: &mut Vec<String>) -> Option<Plan> {
    let group = worker_group(snap, blocked)?;
    let g = snap.groups.get(group)?;
    let members = snap.members(group);
    let up = members.iter().filter(|n| ready(n)).count() as u32;
    if up < g.floor().max(1) {
        blocked.push(format!(
            "{group} has {up} Ready node(s) of {}",
            g.floor().max(1)
        ));
    }
    let busy: Vec<&str> = members
        .iter()
        .filter(|n| {
            n["metadata"]["annotations"][REPLACE_ANNOTATION].is_string()
                || n["metadata"]["annotations"][ROTATING_ANNOTATION].is_string()
        })
        .map(|n| name(n))
        .collect();
    if !busy.is_empty() {
        blocked.push(format!("{group} is rotating {} already", busy.join(", ")));
    }
    let window = g.rotate_window.as_deref();
    if !in_window(window, snap.now) {
        blocked.push(format!(
            "outside {group}'s rotate_window ({} UTC): single-pod services move only then",
            window.unwrap_or_default()
        ));
    }
    let Some(target) = members
        .iter()
        .filter(|n| ready(n))
        .max_by_key(|n| snap.singles_on(name(n)).len())
        .filter(|n| !snap.singles_on(name(n)).is_empty())
    else {
        blocked.push(format!("no single-pod service runs on {group}"));
        return None;
    };
    let local = snap.local_on(name(target));
    if !local.is_empty() {
        blocked.push(format!(
            "{} holds local volumes ({}): it isn't rotated until that data moves (#96)",
            name(target),
            local.join(", ")
        ));
    }
    let pinned = snap.pinned_on(name(target));
    if !pinned.is_empty() {
        blocked.push(format!(
            "{} only may run {} (pinned by hostname, e.g. mail_node): nothing could take them",
            name(target),
            pinned.join(", ")
        ));
    }
    let mut plan = Plan::new(Drill::WorkerRotate, group, vec![name(target).to_string()]);
    let needs = snap.volume_locations(name(target));
    if needs.len() == 1 {
        plan.needs = needs.into_iter().next();
    }
    plan.singles = snap.singles_on(name(target));
    Some(plan)
}

fn worker_plan(snap: &Snapshot, drill: Drill, blocked: &mut Vec<String>) -> Option<Plan> {
    let group = worker_group(snap, blocked)?;
    blocked.extend(snap.whole(group, "(#120)"));
    // A node holding a volume says the most: its replacement must come up
    // where the volume is.
    let members = snap.members(group);
    let target = members
        .iter()
        .filter(|n| ready(n))
        .max_by_key(|n| snap.volume_locations(name(n)).len())?;
    let mut plan = Plan::new(drill, group, vec![name(target).to_string()]);
    let needs = snap.volume_locations(name(target));
    if needs.len() == 1 {
        plan.needs = needs.into_iter().next();
    }
    plan.singles = snap.singles_on(name(target));
    Some(plan)
}

fn edge_host(snap: &Snapshot, blocked: &mut Vec<String>) -> Option<String> {
    let host = snap.hosts.first().cloned();
    if host.is_none() {
        blocked.push("the edge serves no hostname (no HTTPRoute)".into());
    }
    host
}

/// Why `group`'s node doesn't hold its Floating IP for `purpose`.
fn holds_ip(snap: &Snapshot, group: &str, purpose: Purpose, issue: &str) -> Vec<String> {
    let ips = snap.ips(group, purpose);
    let Some(ip) = ips.first() else {
        return vec![format!(
            "{group} has no {} Floating IP ({issue})",
            purpose.name()
        )];
    };
    match snap.holder(ip) {
        Some(h) if snap.members(group).iter().any(|n| name(n) == h) => Vec::new(),
        Some(h) => vec![format!("{ip} is on {h}, not a node of {group} ({issue})")],
        None => vec![format!("{ip} is on no node of {group} ({issue})")],
    }
}

fn ingress_plan(snap: &Snapshot, blocked: &mut Vec<String>) -> Option<Plan> {
    let groups = snap.groups_of(Role::Ingress);
    if groups.len() < 2 {
        blocked.push(format!(
            "{} ingress group(s); the edge needs two to stay up (#121)",
            groups.len()
        ));
        return None;
    }
    for (g, _) in &groups {
        blocked.extend(snap.whole(g, "(#121)"));
        blocked.extend(holds_ip(snap, g, Purpose::Ingress, "#121"));
    }
    let host = edge_host(snap, blocked);
    let (group, _) = groups[0];
    let target = snap.members(group).first().map(|n| name(n).to_string())?;
    let mut plan = Plan::new(Drill::Ingress, group, vec![target]);
    // The IP to check comes back on the new node first, then the others,
    // which must answer throughout.
    plan.ips = snap.ips(group, Purpose::Ingress);
    for (g, _) in &groups[1..] {
        plan.ips.extend(snap.ips(g, Purpose::Ingress));
    }
    plan.host = host;
    Some(plan)
}

fn bastion_plan(snap: &Snapshot, blocked: &mut Vec<String>) -> Option<Plan> {
    let groups = snap.groups_of(Role::Bastion);
    let Some((group, _)) = groups.first() else {
        blocked.push("no bastion group (#90)".into());
        return None;
    };
    // The bastion is no node: it's the server of the group holding the
    // group's IP (#111).
    let ips = snap.ips(group, Purpose::Bastion);
    let Some(ip) = ips.first() else {
        blocked.push(format!("{group} has no bastion Floating IP (#122)"));
        return None;
    };
    let target = match snap.holder(ip) {
        Some(h) if snap.group_server(group, h) => h.to_string(),
        Some(h) => {
            blocked.push(format!("{ip} is on {h}, not a server {group} made (#122)"));
            return None;
        }
        None => {
            blocked.push(format!("{ip} is on no server (#122)"));
            return None;
        }
    };
    let mut plan = Plan::new(Drill::Bastion, group, vec![target]);
    plan.ips = ips;
    Some(plan)
}

fn api_plan(snap: &Snapshot, blocked: &mut Vec<String>) -> Option<Plan> {
    let (group, why) = snap.controllers_whole();
    blocked.extend(why);
    let group = group?;
    let ips = snap.ips(group, Purpose::Api);
    let Some(ip) = ips.first() else {
        blocked.push(format!("{group} has no api Floating IP (#112)"));
        return None;
    };
    let holder = snap.holder(ip);
    if holder.is_none_or(|h| !snap.members(group).iter().any(|n| name(n) == h)) {
        blocked.push(format!("{ip} is on no controller (#112)"));
    }
    let mut plan = Plan::new(Drill::ApiHolder, group, vec![holder?.to_string()]);
    plan.ips = vec![ip.clone()];
    Some(plan)
}

/// The API's Floating IP's holder, when the controllers have one.
fn api_holder<'a>(snap: &'a Snapshot, group: &str) -> Option<&'a str> {
    snap.ips(group, Purpose::Api)
        .first()
        .and_then(|ip| snap.holder(ip))
}

fn controller_plan(snap: &Snapshot, drill: Drill, blocked: &mut Vec<String>) -> Option<Plan> {
    let (group, why) = snap.controllers_whole();
    blocked.extend(why);
    let group = group?;
    let holder = api_holder(snap, group);
    let mut others: Vec<String> = snap
        .members(group)
        .iter()
        .map(|n| name(n).to_string())
        .filter(|n| Some(n.as_str()) != holder)
        .collect();
    let count = if drill == Drill::TwoControllers { 2 } else { 1 };
    if drill == Drill::TwoControllers {
        let fresh = snap
            .snapshots
            .iter()
            .filter(|s| !s["spec"]["s3"].is_null())
            .filter_map(|s| str_of(s, &["status", "creationTime"]).and_then(epoch))
            .max();
        match fresh {
            Some(t) if snap.now - t <= SNAPSHOT_FRESH => {}
            Some(t) => blocked.push(format!(
                "the newest etcd snapshot outside the cluster is {}h old (#103)",
                (snap.now - t) / 3600
            )),
            None => blocked.push("no etcd snapshot outside the cluster (#103)".into()),
        }
        let unwatched: Vec<String> = snap
            .members(group)
            .iter()
            .filter(|n| n["metadata"]["annotations"][QUORUM_RECOVERY_ANNOTATION].is_null())
            .map(|n| name(n).to_string())
            .collect();
        if !unwatched.is_empty() {
            blocked.push(format!(
                "no quorum recovery on {} ({QUORUM_RECOVERY_ANNOTATION}: its uzcoded is older than it)",
                unwatched.join(", ")
            ));
        }
    }
    if others.len() < count {
        blocked.push(format!(
            "{group} has {} controller(s) besides the API's holder",
            others.len()
        ));
        return None;
    }
    others.truncate(count);
    let mut plan = Plan::new(drill, group, others);
    plan.ips = snap.ips(group, Purpose::Api);
    Some(plan)
}

fn location_plan(snap: &Snapshot, place: Option<&str>, blocked: &mut Vec<String>) -> Option<Plan> {
    let (controllers, why) = snap.controllers_whole();
    blocked.extend(why);
    let place = match place {
        Some(l) => l.to_string(),
        None => {
            let group = controllers?;
            let holder = api_holder(snap, group);
            let count = |l: &str| snap.nodes.iter().filter(|n| location(n) == Some(l)).count();
            let candidate = snap
                .members(group)
                .iter()
                .filter(|n| Some(name(n)) != holder)
                .filter_map(|n| location(n))
                .max_by_key(|l| count(l));
            match candidate {
                Some(l) => l.to_string(),
                None => {
                    blocked.push("no location to lose: name one with --location".into());
                    return None;
                }
            }
        }
    };
    let dying: Vec<&Value> = snap
        .nodes
        .iter()
        .filter(|n| location(n) == Some(place.as_str()))
        .collect();
    if dying.is_empty() {
        blocked.push(format!("no node in {place}"));
        return None;
    }
    let providers: BTreeSet<&str> = dying.iter().filter_map(|n| provider_of(n)).collect();
    let [provider] = providers.into_iter().collect::<Vec<_>>()[..] else {
        blocked.push(format!("{place}'s nodes don't say one provider"));
        return None;
    };
    let by_hand: Vec<&str> = dying
        .iter()
        .filter(|n| !made_by_group(n))
        .map(|n| name(n))
        .collect();
    if !by_hand.is_empty() {
        blocked.push(format!(
            "hand-made nodes in {place}, which nothing replaces: {} (#120..#123)",
            by_hand.join(", ")
        ));
    }
    let ingress_left = snap
        .groups_of(Role::Ingress)
        .iter()
        .flat_map(|(g, _)| snap.members(g))
        .any(|n| location(n) != Some(place.as_str()) && ready(n));
    if !ingress_left {
        blocked.push(format!(
            "every ingress node is in {place}: the edge would be gone (#121)"
        ));
    }
    // A new copy of the autoscaler pulls its image from the registry, a
    // single pod that may be in `place` too: one already running elsewhere
    // is what heals (#98).
    let autoscaler = json!({
        "metadata": {"namespace": NAMESPACE},
        "spec": {"selector": {"matchLabels": {"app.kubernetes.io/name": super::roles::autoscaler::NAME}}},
    });
    if snap.pod_locations(&autoscaler).iter().all(|l| *l == place) {
        blocked.push(format!(
            "no copy of the autoscaler is Ready outside {place}: nothing would heal \
             (uz kube sync -t autoscaler runs one on every controller)"
        ));
    }
    let mut plan = Plan::new(
        Drill::Location,
        "",
        dying.iter().map(|n| name(n).to_string()).collect(),
    );
    plan.place = Some((provider.to_string(), place.clone()));
    // Only what's already spread must stay up; spreading the rest is
    // #114's, and the drill doesn't wait for it.
    plan.spread = snap.spread_workloads();
    plan.unchecked = snap.one_location_workloads();
    plan.host = edge_host(snap, blocked);
    plan.ips = snap
        .groups_of(Role::Ingress)
        .iter()
        .filter(|(g, _)| {
            snap.members(g)
                .iter()
                .all(|n| location(n) != Some(place.as_str()))
        })
        .flat_map(|(g, _)| snap.ips(g, Purpose::Ingress))
        .collect();
    Some(plan)
}

/// Why `group` isn't back after `killed` died, or `None` when it is: its
/// size in Ready group-made nodes, the dead ones gone, and a new one in
/// `needs` when that's set.
pub fn group_back(
    snap: &Snapshot,
    group: &str,
    killed: &[String],
    before: &BTreeSet<String>,
    needs: Option<&str>,
) -> Option<String> {
    let g = snap.groups.get(group)?;
    let members = snap.members(group);
    let up: Vec<&&Value> = members
        .iter()
        .filter(|n| ready(n) && made_by_group(n) && !killed.iter().any(|k| k == name(n)))
        .collect();
    if (up.len() as u32) < g.floor().max(1) {
        return Some(format!(
            "{group}: {} of {} Ready",
            up.len(),
            g.floor().max(1)
        ));
    }
    if let Some(l) = needs
        && !up
            .iter()
            .any(|n| !before.contains(name(n)) && location(n) == Some(l))
    {
        return Some(format!("{group}: no new node in {l} yet"));
    }
    let left: Vec<&String> = killed.iter().filter(|k| snap.node(k).is_some()).collect();
    if !left.is_empty() {
        return Some(format!(
            "{group}: {} still a node",
            left.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if g.role == Role::Controller {
        let places: BTreeSet<&str> = up.iter().filter_map(|n| location(n)).collect();
        if places.len() < up.len() {
            return Some(format!("{group}: two controllers share a location"));
        }
        let etcd = snap
            .nodes
            .iter()
            .filter(|n| label(n, "node-role.kubernetes.io/etcd") == Some("true") && ready(n))
            .count();
        if (etcd as u32) < g.floor() {
            return Some(format!("etcd: {etcd} of {} members Ready", g.floor()));
        }
        if !snap.etcd_ok {
            return Some("etcd isn't healthy yet".into());
        }
        // A new controller is whole once its uzcoded watches quorum, or
        // the two-controllers drill after it would be blocked on it.
        let unwatched: Vec<&str> = up
            .iter()
            .filter(|n| !before.contains(name(n)))
            .filter(|n| n["metadata"]["annotations"][QUORUM_RECOVERY_ANNOTATION].is_null())
            .map(|n| name(n))
            .collect();
        if !unwatched.is_empty() {
            return Some(format!(
                "{}: uzcoded doesn't watch quorum yet ({QUORUM_RECOVERY_ANNOTATION})",
                unwatched.join(", ")
            ));
        }
    }
    None
}

/// Why the cluster isn't settled: a group short of its size, or a
/// workload of `before` not ready. The bastion is no node (#111), so its
/// group is left to its own drill.
pub fn settled(snap: &Snapshot, before: &BTreeSet<String>) -> Option<String> {
    for name in snap.groups.keys() {
        if snap.groups[name].role == Role::Bastion
            || (snap.members(name).is_empty() && snap.groups[name].floor() == 0)
        {
            continue;
        }
        let up = snap.members(name).iter().filter(|n| ready(n)).count() as u32;
        if up < snap.groups[name].floor() {
            return Some(format!(
                "{name}: {up} of {} Ready",
                snap.groups[name].floor()
            ));
        }
    }
    let unready = snap.unready(before);
    (!unready.is_empty()).then(|| format!("not ready: {}", unready.join(", ")))
}

// ---- the live part ----------------------------------------------------

/// The cluster and the providers the test talks to.
pub struct Target {
    pub context: String,
    pub credentials: BTreeMap<String, Value>,
}

impl Target {
    /// `context`'s cluster, with the credentials of every provider its
    /// groups use (as `uz vm` finds them).
    pub async fn new(context: &str) -> Result<Target> {
        let config: Value = serde_json::from_str(
            &kubectl(
                context,
                &["-n", NAMESPACE, "get", "configmap", CONFIG, "-o", "json"],
            )
            .await
            .context("reading the groups (uz kube group apply first)")?,
        )?;
        let groups = groups_from_config(&config)?;
        let mut credentials = BTreeMap::new();
        for p in providers_used(&groups) {
            credentials.insert(p.clone(), crate::vm::cloud_credentials(&p)?);
        }
        Ok(Target {
            context: context.to_string(),
            credentials,
        })
    }

    fn provider(&self, name: &str) -> Result<(cloud::Provider, &Value)> {
        let p = cloud::Provider::parse(name).map_err(|e| anyhow!("{e}"))?;
        let c = self
            .credentials
            .get(name)
            .with_context(|| format!("no credentials for {name}"))?;
        Ok((p, c))
    }

    async fn kubectl(&self, args: &[&str]) -> Result<String> {
        kubectl(&self.context, args).await
    }

    async fn json(&self, args: &[&str]) -> Result<Value> {
        let mut args = args.to_vec();
        args.extend(["-o", "json"]);
        Ok(serde_json::from_str(&self.kubectl(&args).await?)?)
    }

    /// What the cluster and its providers look like now.
    pub async fn snapshot(&self) -> Result<Snapshot> {
        let mut snap = Snapshot {
            now: chrono::Utc::now().timestamp(),
            ..Snapshot::default()
        };
        let config = self
            .json(&["-n", NAMESPACE, "get", "configmap", CONFIG])
            .await?;
        snap.groups = groups_from_config(&config)?;
        if let Some(a) = config["metadata"]["annotations"].as_object() {
            snap.annotations = a
                .iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                .collect();
        }
        let all = self
            .json(&[
                "get",
                "nodes,pods,pvc,pv,deployments,statefulsets,daemonsets",
                "-A",
            ])
            .await?;
        for item in list(&all["items"]) {
            let bucket = match item["kind"].as_str() {
                Some("Node") => &mut snap.nodes,
                Some("Pod") => &mut snap.pods,
                Some("PersistentVolumeClaim") => &mut snap.pvcs,
                Some("PersistentVolume") => &mut snap.pvs,
                Some("Deployment" | "StatefulSet" | "DaemonSet") => &mut snap.workloads,
                _ => continue,
            };
            bucket.push(item.clone());
        }
        if let Ok(v) = self.json(&["get", "etcdsnapshotfiles"]).await {
            snap.snapshots = list(&v["items"]).to_vec();
        }
        if let Ok(v) = self.json(&["get", "httproutes", "-A"]).await {
            snap.hosts = list(&v["items"])
                .iter()
                .flat_map(|r| list(&r["spec"]["hostnames"]))
                .filter_map(Value::as_str)
                .filter(|h| !h.starts_with('*'))
                .map(str::to_string)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
        }
        snap.uzcoded = match self
            .json(&["-n", NAMESPACE, "get", "configmap", super::join::PUBLISHED])
            .await
            .ok()
            .and_then(|cm| super::join::Release::published(&cm).ok().flatten())
        {
            Some(build) => std::iter::once(build.base).chain(build.mirrors).collect(),
            None => vec![crate::endpoints::get()?.repo.releases()],
        };
        if let Ok(v) = self.json(&["-n", NAMESPACE, "get", "lease", LEASE]).await {
            snap.lease_renewed = str_of(&v, &["spec", "renewTime"]).and_then(epoch);
        }
        snap.etcd_ok = self
            .kubectl(&["get", "--raw", "/readyz/etcd"])
            .await
            .is_ok_and(|s| s.trim() == "ok");
        if let Ok(v) = self
            .json(&[
                "-n",
                NAMESPACE,
                "get",
                "events",
                "--field-selector",
                "type=Warning",
            ])
            .await
        {
            snap.warnings = list(&v["items"])
                .iter()
                .filter_map(|e| {
                    let at = str_of(e, &["lastTimestamp"])
                        .or(str_of(e, &["eventTime"]))
                        .and_then(epoch)?;
                    Some((at, e["message"].as_str().unwrap_or_default().to_string()))
                })
                .collect();
        }
        for (name, creds) in &self.credentials {
            let (p, _) = self.provider(name)?;
            snap.servers.extend(
                p.list_servers(creds)
                    .await
                    .map_err(|e| anyhow!("listing {name}'s servers: {e}"))?,
            );
            snap.floating_ips.extend(
                p.list_floating_ips(creds)
                    .await
                    .map_err(|e| anyhow!("listing {name}'s Floating IPs: {e}"))?,
            );
        }
        Ok(snap)
    }

    /// Deletes the server `node` runs on.
    async fn delete_server(&self, snap: &Snapshot, node: &str) -> Result<()> {
        let server = snap
            .server_of(node)
            .with_context(|| format!("no server for {node}"))?;
        let (p, creds) = self.provider(&server.provider)?;
        // UpCloud deletes a server only once it's stopped: it asks for the
        // stop and says so (409); the delete is tried again.
        for _ in 0..60 {
            match p.delete_server(creds, &server.id).await {
                Ok(()) => return Ok(()),
                Err(cloud::ProviderError::Api { status: 409, .. }) => {
                    tokio::time::sleep(Duration::from_secs(5)).await
                }
                Err(e) => bail!("deleting {node}'s server at {}: {e}", server.provider),
            }
        }
        bail!("{} wouldn't delete {node}'s server", server.provider)
    }

    async fn power_off(&self, snap: &Snapshot, node: &str) -> Result<()> {
        let server = snap
            .server_of(node)
            .with_context(|| format!("no server for {node}"))?;
        let (p, creds) = self.provider(&server.provider)?;
        p.power_off(creds, &server.id)
            .await
            .map_err(|e| anyhow!("powering {node} off at {}: {e}", server.provider))
    }

    /// Marks `places` down on the groups' ConfigMap, or none with `None`.
    async fn mark_down(&self, place: Option<&(String, String)>) -> Result<()> {
        let value = match place {
            Some((p, l)) => json!(format!("{p}:{l}")),
            None => Value::Null,
        };
        let patch = json!({"metadata": {"annotations": {DOWN_ANNOTATION: value}}});
        self.kubectl(&[
            "-n",
            NAMESPACE,
            "patch",
            "configmap",
            CONFIG,
            "--type=merge",
            "-p",
            &patch.to_string(),
        ])
        .await
        .map(|_| ())
    }

    /// Waits until `check` on a fresh snapshot says nothing is missing
    /// (`None`), saying what it waits for when that changes. A snapshot
    /// that can't be taken (the API is down) is waited out too.
    async fn until(
        &self,
        timeout: Duration,
        out: &mut dyn FnMut(&str),
        check: &dyn Fn(&Snapshot) -> Option<String>,
    ) -> Result<(Duration, Snapshot)> {
        let started = Instant::now();
        let mut said = String::new();
        loop {
            let why = match self.snapshot().await {
                Ok(snap) => match check(&snap) {
                    None => return Ok((started.elapsed(), snap)),
                    Some(why) => why,
                },
                Err(e) => format!("can't see the cluster: {}", short(&format!("{e:#}"))),
            };
            if why != said {
                out(&format!("  {:>4}s  {why}", started.elapsed().as_secs()));
                said = why.clone();
            }
            if started.elapsed() > timeout {
                bail!("not back after {}m: {why}", timeout.as_secs() / 60);
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    }
}

fn short(text: &str) -> String {
    let line = text.lines().last().unwrap_or_default();
    line.chars().take(160).collect()
}

/// How a probe went: how long the longest outage was, and when the last
/// failure was.
#[derive(Debug, Default, Clone)]
pub struct Probed {
    pub tries: u32,
    pub fails: u32,
    pub longest: Duration,
    /// Each outage: when it started and how long it lasted.
    pub outages: Vec<(Instant, Duration)>,
}

impl Probed {
    /// How long after `from` the first outage since then ended, and the
    /// longest outage after it: kubectl coming back once its Floating IP
    /// moved, then a blip like etcd's when the dead member is taken out.
    pub fn back_after(&self, from: Instant) -> Option<(Duration, Duration)> {
        let mut after = self.outages.iter().filter(|(at, _)| *at >= from);
        let (at, lasted) = after.next()?;
        let later = after.map(|(_, d)| *d).max().unwrap_or_default();
        Some(((*at + *lasted).saturating_duration_since(from), later))
    }
}

type Ask = Box<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// A check asked every `every` in the background until stopped.
struct Probe {
    stop: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<Probed>,
}

impl Probe {
    fn start(every: Duration, ask: Ask) -> Probe {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let handle = tokio::spawn(async move {
            let mut p = Probed::default();
            let mut down_since: Option<Instant> = None;
            while !flag.load(Ordering::Relaxed) {
                let at = Instant::now();
                p.tries += 1;
                if ask().await {
                    if let Some(since) = down_since.take() {
                        p.longest = p.longest.max(at - since);
                        p.outages.push((since, at - since));
                    }
                } else {
                    p.fails += 1;
                    down_since.get_or_insert(at);
                }
                tokio::time::sleep(every.saturating_sub(at.elapsed())).await;
            }
            if let Some(since) = down_since {
                p.longest = p.longest.max(since.elapsed());
                p.outages.push((since, since.elapsed()));
            }
            p
        });
        Probe { stop, handle }
    }

    async fn finish(self) -> Probed {
        self.stop.store(true, Ordering::Relaxed);
        self.handle.await.unwrap_or_default()
    }
}

/// `kubectl get --raw /readyz`, as you'd run it.
fn api_probe(context: &str) -> Ask {
    let context = context.to_string();
    Box::new(move || {
        let context = context.clone();
        Box::pin(async move {
            tokio::process::Command::new("kubectl")
                .args(["--context", &context, "--request-timeout=3s"])
                .args(["get", "--raw", "/readyz"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success())
        })
    })
}

/// An HTTPS request for `host` sent to `ip`: any answer counts.
async fn edge_answers(host: &str, ip: &str) -> bool {
    let Ok(addr) = format!("{ip}:443").parse::<std::net::SocketAddr>() else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .resolve(host, addr)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(4))
        .build()
    else {
        return false;
    };
    client.get(format!("https://{host}/")).send().await.is_ok()
}

fn edge_probe(host: &str, ip: &str) -> Ask {
    let (host, ip) = (host.to_string(), ip.to_string());
    Box::new(move || {
        let (host, ip) = (host.clone(), ip.clone());
        Box::pin(async move { edge_answers(&host, &ip).await })
    })
}

/// Whether `single` is served, asked with `kubectl get pods` in its
/// namespace. A question the API doesn't answer keeps the last answer: the
/// API being slow isn't the service being down.
fn single_probe(context: &str, single: &Single, not_on: Option<&str>) -> Ask {
    let context = context.to_string();
    let single = single.clone();
    let not_on = not_on.map(str::to_string);
    let last = Arc::new(AtomicBool::new(true));
    Box::new(move || {
        let (context, single, not_on, last) = (
            context.clone(),
            single.clone(),
            not_on.clone(),
            last.clone(),
        );
        Box::pin(async move {
            let out = tokio::process::Command::new("kubectl")
                .args(["--context", &context, "--request-timeout=3s"])
                .args(["-n", &single.namespace, "get", "pods", "-o", "json"])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .await;
            let pods: Option<Value> = out
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| serde_json::from_slice(&o.stdout).ok());
            match pods {
                Some(pods) => {
                    let now = served(list(&pods["items"]), &single, not_on.as_deref());
                    last.store(now, Ordering::Relaxed);
                    now
                }
                None => last.load(Ordering::Relaxed),
            }
        })
    })
}

/// Each of a plan's single-pod services, timed from now until it's served
/// again (on a node other than `not_on`).
struct Singles(Vec<(Single, Probe)>);

impl Singles {
    fn start(context: &str, singles: &[Single], not_on: Option<&str>) -> Singles {
        Singles(
            singles
                .iter()
                .map(|s| {
                    (
                        s.clone(),
                        Probe::start(Duration::from_secs(2), single_probe(context, s, not_on)),
                    )
                })
                .collect(),
        )
    }

    /// Stops timing; says each one's longest gap in `seen`, and the ones
    /// over `limit` in what it returns.
    async fn finish(self, limit: Duration, seen: &mut Vec<String>) -> Vec<String> {
        let mut over = Vec::new();
        for (s, probe) in self.0 {
            let p = probe.finish().await;
            seen.push(format!(
                "{}: down {} (within {}m: {})",
                s.workload,
                secs(p.longest),
                limit.as_secs() / 60,
                if p.longest < limit { "yes" } else { "no" }
            ));
            if p.longest >= limit {
                over.push(format!(
                    "{} was down {} (#108: under {}m)",
                    s.workload,
                    secs(p.longest),
                    limit.as_secs() / 60
                ));
            }
        }
        over
    }
}

/// Why `group` isn't rotated yet: `old` still a node, fewer Ready nodes
/// than its size, or no new one in `needs` when that's set. Hand-made
/// nodes count, unlike in [`group_back`]: only the rotated one goes.
pub fn rotated(
    snap: &Snapshot,
    group: &str,
    old: &str,
    before: &BTreeSet<String>,
    needs: Option<&str>,
) -> Option<String> {
    let g = snap.groups.get(group)?;
    let up: Vec<&Value> = snap
        .members(group)
        .into_iter()
        .filter(|n| ready(n) && name(n) != old)
        .collect();
    if let Some(l) = needs
        && !up
            .iter()
            .any(|n| !before.contains(name(n)) && location(n) == Some(l))
    {
        return Some(format!("{group}: no new node in {l} Ready yet"));
    }
    if let Some(n) = snap.node(old) {
        let moving = n["metadata"]["annotations"]["uzcode.ai/moving"]
            .as_str()
            .and_then(|m| serde_json::from_str::<Value>(m).ok())
            .and_then(|m| m["workload"].as_str().map(str::to_string));
        return Some(match moving {
            Some(w) => format!("{group}: {old} is moving {w}"),
            None if n["spec"]["unschedulable"] == true => format!("{group}: {old} is draining"),
            None => format!("{group}: {old} waits for its successor"),
        });
    }
    if (up.len() as u32) < g.floor().max(1) {
        return Some(format!(
            "{group}: {} of {} Ready",
            up.len(),
            g.floor().max(1)
        ));
    }
    None
}

/// How long the replacement may take.
const NODE_BACK: Duration = Duration::from_secs(20 * 60);
const CONTROLLER_BACK: Duration = Duration::from_secs(30 * 60);
const QUORUM_BACK: Duration = Duration::from_secs(45 * 60);
const WORKLOADS_BACK: Duration = Duration::from_secs(10 * 60);
/// A rotation: a new node, then each single-pod service moved one at a
/// time, then the drain.
const ROTATE_BACK: Duration = Duration::from_secs(60 * 60);

fn secs(d: Duration) -> String {
    format!("{}m{:02}s", d.as_secs() / 60, d.as_secs() % 60)
}

/// Runs `plan` on the cluster, saying how it goes through `out`. `Ok` with
/// what it saw when every check passed.
pub async fn run(t: &Target, plan: &Plan, out: &mut dyn FnMut(&str)) -> Result<Vec<String>> {
    let mut seen = Vec::new();
    match drill(t, plan, out, &mut seen).await {
        Ok(()) => Ok(seen),
        Err(e) => {
            // What it saw up to there (a gap, a node that came up) says
            // as much as the failure.
            for s in &seen {
                out(&format!("  - {s}"));
            }
            Err(e)
        }
    }
}

async fn drill(
    t: &Target,
    plan: &Plan,
    out: &mut dyn FnMut(&str),
    seen: &mut Vec<String>,
) -> Result<()> {
    let snap = t.snapshot().await?;
    let before = snap.ready_workloads();
    let members: BTreeSet<String> = snap
        .members(&plan.group)
        .iter()
        .map(|n| name(n).to_string())
        .collect();
    match plan.drill {
        Drill::WorkerRotate => {
            let node = &plan.nodes[0];
            let singles = Singles::start(&t.context, &plan.singles, None);
            let result: Result<()> = async {
                let note = format!("{REPLACE_ANNOTATION}={}", chrono::Utc::now().timestamp());
                t.kubectl(&["annotate", "node", node, &note]).await?;
                out(&format!(
                    "  marked {node} out of date (uz kube group rotate {} {node})",
                    plan.group
                ));
                let (took, snap) = t
                    .until(ROTATE_BACK, out, &|s| {
                        rotated(s, &plan.group, node, &members, plan.needs.as_deref())
                    })
                    .await?;
                seen.push(format!("{node} rotated out after {}", secs(took)));
                seen.push(new_nodes(&snap, &plan.group, &members));
                let (took, _) = t
                    .until(WORKLOADS_BACK, out, &|s| settled(s, &before))
                    .await?;
                seen.push(format!("every workload ready {} later", secs(took)));
                Ok(())
            }
            .await;
            let over = singles.finish(PLANNED_GAP, seen).await;
            result?;
            if !over.is_empty() {
                bail!("{}", over.join("; "));
            }
        }
        Drill::Image | Drill::Provider => change::rotate_group(t, plan, out, seen).await?,
        Drill::Scale => change::load(t, plan, out, seen).await?,
        Drill::WorkerForced | Drill::WorkerGraceful => {
            let node = &plan.nodes[0];
            // Timed from the kill: a dead node's pods still look Ready.
            let singles = Singles::start(&t.context, &plan.singles, Some(node));
            let result: Result<()> = async {
                if plan.drill == Drill::WorkerForced {
                    t.delete_server(&snap, node).await?;
                    out(&format!("  deleted {node}'s server"));
                } else {
                    t.kubectl(&["delete", "node", node, "--wait=false"]).await?;
                    out(&format!("  deleted node {node}"));
                }
                let (took, snap) = t
                    .until(NODE_BACK, out, &|s| {
                        group_back(s, &plan.group, &plan.nodes, &members, plan.needs.as_deref())
                    })
                    .await?;
                seen.push(format!("{} back after {}", plan.group, secs(took)));
                seen.push(new_nodes(&snap, &plan.group, &members));
                let (took, _) = t
                    .until(WORKLOADS_BACK, out, &|s| settled(s, &before))
                    .await?;
                seen.push(format!("every workload ready {} later", secs(took)));
                Ok(())
            }
            .await;
            let over = singles.finish(UNPLANNED_GAP, seen).await;
            result?;
            if !over.is_empty() {
                bail!("{}", over.join("; "));
            }
        }
        Drill::Ingress => {
            let host = plan.host.as_deref().context("no edge hostname")?;
            let (mine, others) = plan.ips.split_at(1.min(plan.ips.len()));
            let probes: Vec<(String, Probe)> = others
                .iter()
                .map(|ip| {
                    (
                        ip.clone(),
                        Probe::start(Duration::from_secs(2), edge_probe(host, ip)),
                    )
                })
                .collect();
            t.delete_server(&snap, &plan.nodes[0]).await?;
            out(&format!("  deleted {}'s server", plan.nodes[0]));
            let back = t
                .until(NODE_BACK, out, &|s| {
                    group_back(s, &plan.group, &plan.nodes, &members, None).or_else(|| {
                        let ip = mine.first()?;
                        match s.holder(ip) {
                            Some(h) if !members.contains(h) => None,
                            _ => Some(format!("{ip} not on a new node yet")),
                        }
                    })
                })
                .await;
            let mut failed = Vec::new();
            for (ip, probe) in probes {
                let p = probe.finish().await;
                seen.push(format!(
                    "the edge on {ip}: {} of {} probes failed, longest outage {}s",
                    p.fails,
                    p.tries,
                    p.longest.as_secs()
                ));
                if p.longest >= BLIP {
                    failed.push(format!(
                        "the edge on {ip} was down {}s",
                        p.longest.as_secs()
                    ));
                }
            }
            let (took, snap) = back?;
            seen.push(format!("{} back after {}", plan.group, secs(took)));
            seen.push(new_nodes(&snap, &plan.group, &members));
            if let Some(ip) = mine.first() {
                let started = Instant::now();
                while !edge_answers(host, ip).await {
                    if started.elapsed() > Duration::from_secs(120) {
                        failed.push(format!("the edge doesn't answer on {ip} again"));
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
            if !failed.is_empty() {
                bail!("{}", failed.join("; "));
            }
            let (took, _) = t
                .until(WORKLOADS_BACK, out, &|s| settled(s, &before))
                .await?;
            seen.push(format!("every workload ready {} later", secs(took)));
        }
        Drill::Bastion => {
            t.delete_server(&snap, &plan.nodes[0]).await?;
            out(&format!(
                "  deleted {}'s server; kubectl is gone until a new one holds its IP",
                plan.nodes[0]
            ));
            // A new server of the group, up with the bastion's keys,
            // holds its IP (#111).
            let ip = plan.ips.first().cloned().unwrap_or_default();
            let killed = &plan.nodes[0];
            let (took, snap) = t
                .until(NODE_BACK, out, &|s| match s.holder(&ip) {
                    Some(h) if h != killed && s.group_server(&plan.group, h) => None,
                    _ => Some(format!("{ip} not on a new bastion yet")),
                })
                .await?;
            seen.push(format!(
                "{} back on {ip} after {}, on {}, kubectl through it",
                plan.group,
                secs(took),
                snap.holder(&ip).unwrap_or("?")
            ));
        }
        Drill::ApiHolder => {
            let kubeconfig = t.kubectl(&["config", "view", "--raw"]).await?;
            let probe = Probe::start(Duration::from_secs(1), api_probe(&t.context));
            let killed = Instant::now();
            t.delete_server(&snap, &plan.nodes[0]).await?;
            out(&format!(
                "  deleted {}'s server, which held {}",
                plan.nodes[0],
                plan.ips.join(", ")
            ));
            // kubectl has 30 s; then the API stays up, but for a blip, as
            // the controller drill allows: etcd stalls reads for a few
            // seconds when the dead member is taken out (#98).
            tokio::time::sleep(API_BACK_WITHIN + Duration::from_secs(30)).await;
            let p = probe.finish().await;
            let back = p.back_after(killed);
            seen.push(format!(
                "kubectl: {} of {} probes failed; {}",
                p.fails,
                p.tries,
                match back {
                    Some((d, later)) if later.is_zero() =>
                        format!("back {}s after the kill", d.as_secs()),
                    Some((d, later)) => format!(
                        "back {}s after the kill, then down {}s at most",
                        d.as_secs(),
                        later.as_secs()
                    ),
                    None => "never down".into(),
                }
            ));
            if let Some((d, later)) = back {
                if d >= API_BACK_WITHIN {
                    bail!(
                        "kubectl still failed {}s after the kill (#112: within {}s)",
                        d.as_secs(),
                        API_BACK_WITHIN.as_secs()
                    );
                }
                if later >= BLIP {
                    bail!("once back, the API was down {}s again", later.as_secs());
                }
            }
            if t.kubectl(&["config", "view", "--raw"]).await? != kubeconfig {
                bail!("the kubeconfig changed");
            }
            let ip = plan.ips.first().cloned().unwrap_or_default();
            let (took, _) = t
                .until(CONTROLLER_BACK, out, &|s| {
                    group_back(s, &plan.group, &plan.nodes, &members, None).or_else(|| {
                        match s.holder(&ip) {
                            Some(h) if s.node(h).is_some_and(ready) => None,
                            _ => Some(format!("{ip} not on a Ready controller")),
                        }
                    })
                })
                .await?;
            seen.push(format!("{} back after {}", plan.group, secs(took)));
        }
        Drill::Controller => {
            let probe = Probe::start(Duration::from_secs(2), api_probe(&t.context));
            let deleted = t.delete_server(&snap, &plan.nodes[0]).await;
            out(&format!("  deleted {}'s server", plan.nodes[0]));
            let back = match deleted {
                Ok(()) => {
                    t.until(CONTROLLER_BACK, out, &|s| {
                        group_back(s, &plan.group, &plan.nodes, &members, None)
                    })
                    .await
                }
                Err(e) => Err(e),
            };
            let p = probe.finish().await;
            seen.push(format!(
                "the API: {} of {} probes failed, longest outage {}s",
                p.fails,
                p.tries,
                p.longest.as_secs()
            ));
            let (took, snap) = back?;
            seen.push(format!(
                "{} back at 3 in 3 locations after {}",
                plan.group,
                secs(took)
            ));
            seen.push(new_nodes(&snap, &plan.group, &members));
            if p.longest >= BLIP {
                bail!("the API was down {}s (#101, #124)", p.longest.as_secs());
            }
        }
        Drill::TwoControllers => {
            let probe = Probe::start(Duration::from_secs(5), api_probe(&t.context));
            for node in &plan.nodes {
                t.delete_server(&snap, node).await?;
                out(&format!("  deleted {node}'s server"));
            }
            let back = t
                .until(QUORUM_BACK, out, &|s| {
                    group_back(s, &plan.group, &plan.nodes, &members, None)
                })
                .await;
            let p = probe.finish().await;
            let (took, snap) = back?;
            seen.push(format!(
                "{} back at 3 after {}; the API was down {}",
                plan.group,
                secs(took),
                secs(p.longest)
            ));
            seen.push(new_nodes(&snap, &plan.group, &members));
            let (took, _) = t
                .until(WORKLOADS_BACK, out, &|s| settled(s, &before))
                .await?;
            seen.push(format!("every workload ready {} later", secs(took)));
        }
        Drill::Location => {
            let result = lose_location(t, plan, &snap, out, seen).await;
            if let Err(e) = t.mark_down(None).await {
                out(&format!("  couldn't clear {DOWN_ANNOTATION}: {e:#}"));
            }
            result?;
            let (took, _) = t.until(QUORUM_BACK, out, &|s| settled(s, &before)).await?;
            seen.push(format!(
                "with the location back, every group whole and every workload ready after {}",
                secs(took)
            ));
            let snap = t.snapshot().await?;
            if let Some((p, l)) = &plan.place {
                let left: Vec<&str> = snap
                    .servers
                    .iter()
                    .filter(|s| &s.provider == p && plan.nodes.contains(&s.name))
                    .filter(|s| &s.location == l)
                    .map(|s| s.name.as_str())
                    .collect();
                if !left.is_empty() {
                    seen.push(format!(
                        "note: servers left over in {l}: {}",
                        left.join(", ")
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The group's nodes that weren't there `before`.
fn new_nodes(snap: &Snapshot, group: &str, before: &BTreeSet<String>) -> String {
    let new: Vec<String> = snap
        .members(group)
        .iter()
        .filter(|n| !before.contains(name(n)))
        .map(|n| {
            format!(
                "{} ({} {})",
                name(n),
                provider_of(n).unwrap_or("?"),
                location(n).unwrap_or("?")
            )
        })
        .collect();
    format!(
        "new: {}",
        if new.is_empty() {
            "none".into()
        } else {
            new.join(", ")
        }
    )
}

/// Whether `group` can refill outside `place`: another place, and for
/// controllers enough other locations to stay one per location.
fn refills_without(group: &Group, place: &(String, String)) -> bool {
    let others: BTreeSet<&str> = group
        .providers
        .iter()
        .flat_map(|o| {
            o.locations
                .iter()
                .map(move |l| (o.name.as_str(), l.as_str()))
        })
        .filter(|(p, l)| (*p, *l) != (place.0.as_str(), place.1.as_str()))
        .map(|(_, l)| l)
        .collect();
    match group.role {
        Role::Controller => others.len() as u32 >= group.floor(),
        _ => !others.is_empty(),
    }
}

async fn lose_location(
    t: &Target,
    plan: &Plan,
    snap: &Snapshot,
    out: &mut dyn FnMut(&str),
    seen: &mut Vec<String>,
) -> Result<()> {
    let place = plan.place.clone().context("no place")?;
    let l = place.1.clone();
    let bound = snap.bound_to(&l);
    // The groups losing a node there, and the ones whose pods' volumes
    // are there: those can't refill and must say so.
    let hit: BTreeSet<String> = plan
        .nodes
        .iter()
        .filter_map(|n| snap.node(n).and_then(|n| label(n, GROUP_LABEL)))
        .map(str::to_string)
        .collect();
    let bound_groups: BTreeSet<String> = plan
        .nodes
        .iter()
        .filter(|n| !snap.volume_locations(n).is_empty())
        .filter_map(|n| snap.node(n).and_then(|n| label(n, GROUP_LABEL)))
        .map(str::to_string)
        .collect();
    seen.push(format!(
        "bound to {l}: {}",
        if bound.is_empty() {
            "nothing".into()
        } else {
            bound.join(", ")
        }
    ));
    let mut probes = vec![(
        "the API".to_string(),
        Probe::start(Duration::from_secs(2), api_probe(&t.context)),
    )];
    if let Some(host) = &plan.host {
        for ip in &plan.ips {
            probes.push((
                format!("the edge on {ip}"),
                Probe::start(Duration::from_secs(2), edge_probe(host, ip)),
            ));
        }
    }
    t.mark_down(Some(&place)).await?;
    let started = chrono::Utc::now().timestamp();
    for node in &plan.nodes {
        t.power_off(snap, node).await?;
        out(&format!("  powered {node} off"));
    }
    let lost = RefCell::new(BTreeSet::new());
    let waited = t
        .until(CONTROLLER_BACK, out, &|s| {
            lost.borrow_mut().extend(
                s.down_workloads()
                    .into_iter()
                    .filter(|w| plan.spread.contains(w)),
            );
            for g in &hit {
                let group = s.groups.get(g)?;
                let reported = s
                    .warnings
                    .iter()
                    .any(|(at, m)| *at >= started && m.starts_with(&format!("{g}:")));
                if refills_without(group, &place) && !bound_groups.contains(g) {
                    let up = s
                        .members(g)
                        .iter()
                        .filter(|n| ready(n) && location(n) != Some(l.as_str()))
                        .count() as u32;
                    if up < group.floor() {
                        return Some(format!("{g}: {up} of {} Ready outside {l}", group.floor()));
                    }
                } else if !reported {
                    return Some(format!("{g} can't refill outside {l}, and hasn't said so"));
                }
            }
            None
        })
        .await;
    let mut failed = Vec::new();
    for (what, probe) in probes {
        let p = probe.finish().await;
        seen.push(format!(
            "{what}: {} of {} probes failed, longest outage {}s",
            p.fails,
            p.tries,
            p.longest.as_secs()
        ));
        if p.longest >= BLIP {
            failed.push(format!("{what} was down {}s", p.longest.as_secs()));
        }
    }
    let lost = lost.into_inner();
    if !lost.is_empty() {
        failed.push(format!(
            "spread across locations, every copy gone: {}",
            lost.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    let (took, now) = waited?;
    seen.push(format!("groups refilled or reported after {}", secs(took)));
    for (_, m) in now.warnings.iter().filter(|(at, _)| *at >= started) {
        if hit.iter().any(|g| m.starts_with(&format!("{g}:"))) {
            seen.push(format!("reported: {m}"));
        }
    }
    let gone: Vec<String> = bound
        .iter()
        .filter(|b| {
            let pv = b.split(' ').next().unwrap_or_default();
            !now.pvs.iter().any(|p| name(p) == pv)
        })
        .cloned()
        .collect();
    if !gone.is_empty() {
        failed.push(format!("volumes in {l} gone: {}", gone.join(", ")));
    }
    if !failed.is_empty() {
        bail!("{}", failed.join("; "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::groups::{CONTROL_PLANE_LABEL, FloatingIp, Offer};

    fn offer(name: &str, locations: &[&str]) -> Offer {
        Offer {
            name: name.into(),
            server_type: "cx23".into(),
            locations: locations.iter().map(|l| l.to_string()).collect(),
        }
    }

    fn group(role: Role, zone: Option<&str>, size: u32, locations: &[&str]) -> Group {
        serde_json::from_value(json!({
            "role": role,
            "zone": zone,
            "providers": [offer("hetzner", locations)],
            "size": size,
        }))
        .unwrap()
    }

    fn node(name: &str, group: &str, loc: &str, by_group: bool) -> Value {
        let mut labels = json!({
            GROUP_LABEL: group,
            REGION_LABEL: loc,
            "provider": "hetzner",
        });
        if by_group {
            labels[TEMPLATE_LABEL] = json!("abc");
            labels[PROVIDER_LABEL] = json!("hetzner");
        }
        if group == "controllers" {
            labels[CONTROL_PLANE_LABEL] = json!("true");
            labels["node-role.kubernetes.io/etcd"] = json!("true");
        }
        json!({
            "kind": "Node",
            "metadata": {"name": name, "labels": labels},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        })
    }

    fn server(name: &str, id: &str, loc: &str) -> cloud::Server {
        cloud::Server {
            provider: "hetzner".into(),
            id: id.into(),
            name: name.into(),
            status: "running".into(),
            server_type: "cx23".into(),
            city: String::new(),
            location: loc.into(),
            public_ip4: None,
            public_ip6: None,
            labels: Default::default(),
            created: None,
        }
    }

    fn fip(ip: &str, server: Option<&str>) -> cloud::FloatingIp {
        serde_json::from_value(json!({
            "provider": "hetzner", "id": ip, "name": ip, "ip": ip,
            "family": "ipv4", "server": server, "location": "nbg1",
            "network_zone": "eu-central",
        }))
        .unwrap()
    }

    /// `core` as it is today: everything adopted, nothing group-made.
    fn today() -> Snapshot {
        let mut groups = Groups::new();
        groups.insert(
            "workers".into(),
            group(Role::Worker, Some("worker"), 2, &["nbg1", "fsn1"]),
        );
        groups.insert(
            "controllers".into(),
            group(Role::Controller, None, 3, &["nbg1", "fsn1", "hel1"]),
        );
        groups.insert(
            "bastion".into(),
            group(Role::Bastion, None, 1, &["dk-cph1"]),
        );
        Snapshot {
            now: 1000,
            lease_renewed: Some(990),
            etcd_ok: true,
            groups,
            nodes: vec![
                node("worker-1", "workers", "nbg1", false),
                node("worker-2", "workers", "fsn1", false),
                node("cp-1", "controllers", "nbg1", false),
                node("cp-2", "controllers", "nbg1", false),
                node("cp-3", "controllers", "hel1", false),
            ],
            ..Snapshot::default()
        }
    }

    /// Everything group-made and in place.
    fn healed() -> Snapshot {
        let mut snap = today();
        snap.nodes = vec![
            node("workers-a", "workers", "nbg1", true),
            node("workers-b", "workers", "fsn1", true),
            node("controllers-a", "controllers", "nbg1", true),
            node("controllers-b", "controllers", "fsn1", true),
            node("controllers-c", "controllers", "hel1", true),
            node("bastion-a", "bastion", "dk-cph1", true),
        ];
        let c = snap.groups.get_mut("controllers").unwrap();
        c.floating_ips.push(FloatingIp {
            ip: "192.0.2.1".into(),
            purpose: Purpose::Api,
            provider: "hetzner".into(),
            location: "nbg1".into(),
            traffic: Vec::new(),
        });
        snap.servers = vec![
            server("controllers-a", "1", "nbg1"),
            server("controllers-b", "2", "fsn1"),
            server("controllers-c", "3", "hel1"),
        ];
        snap.floating_ips = vec![fip("192.0.2.1", Some("1"))];
        snap
    }

    #[test]
    fn hand_made_nodes_block_the_drills_that_would_lose_them() {
        let snap = today();
        let why = plan(&snap, Drill::WorkerForced, None).unwrap_err();
        assert!(
            why.iter()
                .any(|w| w.contains("worker-1, worker-2") && w.contains("#120"))
        );
        let why = plan(&snap, Drill::Controller, None).unwrap_err();
        assert!(why.iter().any(|w| w.contains("#123")));
        assert!(why.iter().any(|w| w.contains("one per location")));
        let why = plan(&snap, Drill::Bastion, None).unwrap_err();
        assert!(
            why.iter()
                .any(|w| w.contains("no bastion Floating IP (#122)"))
        );
        let why = plan(&snap, Drill::ApiHolder, None).unwrap_err();
        assert!(why.iter().any(|w| w.contains("#112")));
        let why = plan(&snap, Drill::Location, Some("nbg1")).unwrap_err();
        assert!(why.iter().any(|w| w.contains("hand-made nodes in nbg1")));
    }

    #[test]
    fn nothing_runs_without_the_autoscaler() {
        let mut snap = healed();
        snap.lease_renewed = Some(snap.now - 600);
        let why = plan(&snap, Drill::WorkerGraceful, None).unwrap_err();
        assert!(why[0].contains("isn't acting"));
    }

    #[test]
    fn nothing_runs_when_new_nodes_boot_only_from_the_cluster_itself() {
        let mut snap = healed();
        snap.hosts = vec!["git.example".into(), "example.com".into()];
        snap.uzcoded = vec!["https://git.example/api/packages/o/generic/uzcoded/1".into()];
        let why = plan(&snap, Drill::WorkerForced, None).unwrap_err();
        assert!(why[0].contains("only from git.example"), "{why:?}");
        assert!(why[0].contains("#98"));
        snap.uzcoded
            .push("https://github.example/o/r/releases/download/uzcoded-1".into());
        assert!(snap.uzcoded_on_itself().is_none());
    }

    #[test]
    fn group_made_nodes_are_killed_the_api_holder_last() {
        let snap = healed();
        let p = plan(&snap, Drill::WorkerForced, None).unwrap();
        assert_eq!(p.group, "workers");
        let p = plan(&snap, Drill::Controller, None).unwrap();
        assert_ne!(p.nodes, vec!["controllers-a".to_string()]);
        let p = plan(&snap, Drill::ApiHolder, None).unwrap();
        assert_eq!(p.nodes, vec!["controllers-a".to_string()]);
        // Losing a location takes one without the API's holder.
        let p = plan(&snap, Drill::Location, None);
        let why = p.unwrap_err();
        assert!(why.iter().any(|w| w.contains("ingress")), "{why:?}");
    }

    #[test]
    fn flannel_on_a_floating_ip_blocks_the_drills() {
        let mut snap = healed();
        for n in snap.nodes.iter_mut().filter(|n| name(n) != "controllers-c") {
            n["metadata"]["annotations"] = json!({FLANNEL_PUBLIC_IP: "192.0.2.1"});
        }
        let why = plan(&snap, Drill::Controller, None).unwrap_err();
        assert!(
            why.iter()
                .any(|w| w.contains("controllers-a, controllers-b") && w.contains("#130")),
            "{why:?}"
        );
        // A node's own address is fine.
        for n in snap.nodes.iter_mut() {
            n["metadata"]["annotations"] = json!({FLANNEL_PUBLIC_IP: "203.0.113.9"});
        }
        assert!(plan(&snap, Drill::Controller, None).is_ok());
    }

    #[test]
    fn quorum_needs_snapshots_and_recovery() {
        let mut snap = healed();
        let why = plan(&snap, Drill::TwoControllers, None).unwrap_err();
        assert!(why.iter().any(|w| w.contains("#103")));
        assert!(why.iter().any(|w| w.contains("no quorum recovery")));
        snap.snapshots = vec![json!({
            "spec": {"s3": {"bucket": "b"}},
            "status": {"creationTime": "1970-01-01T00:10:00Z"},
        })];
        for n in snap.nodes.iter_mut() {
            n["metadata"]["annotations"] = json!({QUORUM_RECOVERY_ANNOTATION: "on"});
        }
        let p = plan(&snap, Drill::TwoControllers, None).unwrap();
        assert_eq!(p.nodes.len(), 2);
        assert!(!p.nodes.contains(&"controllers-a".to_string()));
    }

    #[test]
    fn a_replacement_counts_only_new_ready_group_made_nodes_where_needed() {
        let mut snap = healed();
        let before: BTreeSet<String> = ["workers-a", "workers-b"].map(String::from).into();
        let killed = vec!["workers-a".to_string()];
        assert!(group_back(&snap, "workers", &killed, &before, Some("nbg1")).is_some());
        snap.nodes[0] = node("workers-c", "workers", "fsn1", true);
        assert_eq!(
            group_back(&snap, "workers", &killed, &before, Some("nbg1")).unwrap(),
            "workers: no new node in nbg1 yet"
        );
        snap.nodes[0] = node("workers-c", "workers", "nbg1", true);
        assert_eq!(
            group_back(&snap, "workers", &killed, &before, Some("nbg1")),
            None
        );
    }

    #[test]
    fn controllers_come_back_one_per_location() {
        let mut snap = healed();
        let before: BTreeSet<String> = snap
            .members("controllers")
            .iter()
            .map(|n| name(n).to_string())
            .collect();
        let killed = vec!["controllers-b".to_string()];
        snap.nodes[3] = node("controllers-d", "controllers", "nbg1", true);
        assert_eq!(
            group_back(&snap, "controllers", &killed, &before, None).unwrap(),
            "controllers: two controllers share a location"
        );
        snap.nodes[3] = node("controllers-d", "controllers", "fsn1", true);
        assert_eq!(
            group_back(&snap, "controllers", &killed, &before, None).unwrap(),
            "controllers-d: uzcoded doesn't watch quorum yet (uzcode.ai/quorum-recovery)"
        );
        snap.nodes[3]["metadata"]["annotations"] = json!({QUORUM_RECOVERY_ANNOTATION: "on"});
        assert_eq!(
            group_back(&snap, "controllers", &killed, &before, None),
            None
        );
    }

    #[test]
    fn the_api_is_back_when_its_first_outage_ends() {
        let killed = Instant::now();
        let s = Duration::from_secs;
        let mut p = Probed::default();
        assert_eq!(p.back_after(killed), None);
        // Down 8 s while the IP moved, then 4 s while etcd dropped the
        // dead member, 33 s after the kill.
        p.outages = vec![(killed + s(1), s(8)), (killed + s(29), s(4))];
        assert_eq!(p.back_after(killed), Some((s(9), s(4))));
        p.outages.truncate(1);
        assert_eq!(p.back_after(killed), Some((s(9), Duration::ZERO)));
    }

    #[test]
    fn controllers_refill_only_with_a_location_to_spare() {
        let c = group(Role::Controller, None, 3, &["nbg1", "fsn1", "hel1"]);
        let place = ("hetzner".to_string(), "nbg1".to_string());
        assert!(!refills_without(&c, &place));
        let w = group(Role::Worker, Some("worker"), 2, &["nbg1", "fsn1"]);
        assert!(refills_without(&w, &place));
        let one = group(Role::Ingress, Some("ingress"), 1, &["nbg1"]);
        assert!(!refills_without(&one, &place));
    }

    #[test]
    fn down_places_parse() {
        assert_eq!(
            parse_down("hetzner:nbg1, upcloud:de-fra1,bad,"),
            [
                ("hetzner".to_string(), "nbg1".to_string()),
                ("upcloud".to_string(), "de-fra1".to_string())
            ]
            .into()
        );
    }

    #[test]
    fn workloads_in_one_location_are_found() {
        let mut snap = healed();
        snap.workloads = vec![json!({
            "kind": "Deployment",
            "metadata": {"namespace": "kube-system", "name": "coredns"},
            "spec": {"replicas": 2, "selector": {"matchLabels": {"app": "dns"}}},
            "status": {"readyReplicas": 2},
        })];
        let pod = |n: &str, on: &str| {
            json!({
                "metadata": {"namespace": "kube-system", "name": n, "labels": {"app": "dns"}},
                "spec": {"nodeName": on},
                "status": {"conditions": [{"type": "Ready", "status": "True"}]},
            })
        };
        snap.pods = vec![pod("a", "workers-a"), pod("b", "controllers-a")];
        assert_eq!(
            snap.one_location_workloads(),
            vec!["Deployment kube-system/coredns"]
        );
        snap.pods[1] = pod("b", "workers-b");
        assert!(snap.one_location_workloads().is_empty());
        assert_eq!(
            snap.ready_workloads(),
            ["Deployment kube-system/coredns".to_string()].into()
        );
    }

    #[test]
    fn losing_a_location_checks_only_what_is_already_spread() {
        let mut snap = healed();
        for (g, l) in [("ingress-a", "nbg1"), ("ingress-b", "fsn1")] {
            snap.groups
                .insert(g.into(), group(Role::Ingress, Some("ingress"), 1, &[l]));
            snap.nodes.push(node(&format!("{g}-x"), g, l, true));
        }
        snap.hosts = vec!["example.com".into()];
        let workload = |name: &str, app: &str| {
            json!({
                "kind": "Deployment",
                "metadata": {"namespace": "ns", "name": name},
                "spec": {"replicas": 2, "selector": {"matchLabels": {"app": app}}},
                "status": {"readyReplicas": 2},
            })
        };
        snap.workloads = vec![workload("dns", "dns"), workload("web", "web")];
        let pod = |n: &str, app: &str, on: &str| {
            json!({
                "metadata": {"namespace": "ns", "name": n, "labels": {"app": app}},
                "spec": {"nodeName": on},
                "status": {"conditions": [{"type": "Ready", "status": "True"}]},
            })
        };
        let autoscaler = |n: &str, on: &str| {
            json!({
                "metadata": {"namespace": NAMESPACE, "name": n,
                             "labels": {"app.kubernetes.io/name": super::super::roles::autoscaler::NAME}},
                "spec": {"nodeName": on},
                "status": {"conditions": [{"type": "Ready", "status": "True"}]},
            })
        };
        snap.pods = vec![
            pod("dns-1", "dns", "workers-a"),
            pod("dns-2", "dns", "workers-b"),
            pod("web-1", "web", "workers-a"),
            pod("web-2", "web", "controllers-a"),
            autoscaler("as-1", "controllers-a"),
        ];
        // Every copy of the autoscaler in the location lost: nothing heals.
        let why = plan(&snap, Drill::Location, Some("nbg1")).unwrap_err();
        assert!(
            why.iter()
                .any(|w| w.contains("autoscaler is Ready outside nbg1")),
            "{why:?}"
        );
        snap.pods.push(autoscaler("as-2", "controllers-b"));
        let p = plan(&snap, Drill::Location, Some("nbg1")).unwrap();
        assert_eq!(p.spread, ["Deployment ns/dns".to_string()].into());
        assert_eq!(p.unchecked, vec!["Deployment ns/web".to_string()]);
        assert!(p.describe().contains("#114"), "{}", p.describe());
    }

    #[test]
    fn volumes_say_where_a_node_must_come_back() {
        let mut snap = healed();
        snap.pods = vec![json!({
            "metadata": {"namespace": "forgejo", "name": "forgejo-0"},
            "spec": {"nodeName": "workers-a", "volumes": [{"persistentVolumeClaim": {"claimName": "data"}}]},
        })];
        snap.pvcs = vec![json!({
            "metadata": {"namespace": "forgejo", "name": "data"},
            "spec": {"volumeName": "pv-1"},
        })];
        snap.pvs = vec![json!({
            "metadata": {"name": "pv-1"},
            "spec": {
                "claimRef": {"namespace": "forgejo", "name": "data"},
                "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                    {"key": "csi.hetzner.cloud/location", "operator": "In", "values": ["nbg1"]}
                ]}]}},
            },
        })];
        let p = plan(&snap, Drill::WorkerForced, None).unwrap();
        assert_eq!(p.nodes, vec!["workers-a".to_string()]);
        assert_eq!(p.needs.as_deref(), Some("nbg1"));
        assert_eq!(snap.bound_to("nbg1"), vec!["pv-1 (forgejo/data)"]);
    }

    fn pv(name: &str, claim: &str, key: &str, value: &str) -> Value {
        json!({
            "metadata": {"name": name},
            "spec": {
                "claimRef": {"namespace": "forgejo", "name": claim},
                "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                    {"key": key, "operator": "In", "values": [value]}
                ]}]}},
            },
        })
    }

    fn pvc(name: &str, volume: &str, mode: &str) -> Value {
        json!({
            "metadata": {"namespace": "forgejo", "name": name},
            "spec": {"volumeName": volume, "accessModes": [mode]},
        })
    }

    fn pod(name: &str, node: &str, claim: &str, ready: bool) -> Value {
        json!({
            "metadata": {"namespace": "forgejo", "name": name,
                "labels": {"pod-template-hash": "5d8f"},
                "ownerReferences": [{"kind": "ReplicaSet", "name": "forgejo-5d8f", "controller": true}]},
            "spec": {"nodeName": node, "volumes": [{"persistentVolumeClaim": {"claimName": claim}}]},
            "status": {"phase": "Running", "conditions": [
                {"type": "Ready", "status": if ready { "True" } else { "False" }}
            ]},
        })
    }

    /// `core` today with Forgejo on worker-1, on a Hetzner Volume in nbg1.
    fn with_forgejo() -> Snapshot {
        let mut snap = today();
        snap.pods = vec![pod("forgejo-a", "worker-1", "data", true)];
        snap.pvcs = vec![
            pvc("data", "pv-1", "ReadWriteOnce"),
            pvc("shared", "pv-2", "ReadWriteMany"),
        ];
        snap.pvs = vec![
            pv("pv-1", "data", "csi.hetzner.cloud/location", "nbg1"),
            pv("pv-2", "shared", "csi.hetzner.cloud/location", "nbg1"),
        ];
        snap
    }

    #[test]
    fn single_pod_services_are_found_by_their_one_node_volumes() {
        let mut snap = with_forgejo();
        let forgejo = Single {
            namespace: "forgejo".into(),
            workload: "forgejo/forgejo".into(),
            claims: vec!["data".into()],
        };
        assert_eq!(snap.singles_on("worker-1"), vec![forgejo.clone()]);
        // On a volume many nodes can use, it may run twice: no single.
        snap.pods[0]["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"] = json!("shared");
        assert!(snap.singles_on("worker-1").is_empty());

        // Served: Ready, not going, and not on the node that died.
        let pods = vec![pod("forgejo-a", "worker-1", "data", true)];
        assert!(served(&pods, &forgejo, None));
        assert!(!served(&pods, &forgejo, Some("worker-1")));
        let mut going = pods.clone();
        going[0]["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        assert!(!served(&going, &forgejo, None));
        let pods = vec![
            pod("forgejo-a", "worker-1", "data", true),
            pod("forgejo-b", "workers-x", "data", false),
        ];
        assert!(!served(&pods, &forgejo, Some("worker-1")));
        let pods = vec![pod("forgejo-b", "workers-x", "data", true)];
        assert!(served(&pods, &forgejo, Some("worker-1")));
    }

    #[test]
    fn the_worker_running_single_pods_is_rotated_even_made_by_hand() {
        let mut snap = with_forgejo();
        // Killing a hand-made worker waits for #120; rotating it doesn't.
        assert!(plan(&snap, Drill::WorkerForced, None).is_err());
        let p = plan(&snap, Drill::WorkerRotate, None).unwrap();
        assert_eq!(p.nodes, vec!["worker-1".to_string()]);
        assert_eq!(p.needs.as_deref(), Some("nbg1"));
        assert_eq!(p.singles.len(), 1);
        assert!(
            p.describe().contains("within 2m: forgejo/forgejo"),
            "{}",
            p.describe()
        );

        // Outside the group's rotate_window: not now. (now is 00:16 UTC.)
        snap.groups.get_mut("workers").unwrap().rotate_window = Some("02:00-05:00".into());
        let why = plan(&snap, Drill::WorkerRotate, None).unwrap_err();
        assert!(why.iter().any(|w| w.contains("rotate_window")), "{why:?}");
        snap.groups.get_mut("workers").unwrap().rotate_window = None;

        // One rotation at a time.
        snap.nodes[1]["metadata"]["annotations"] = json!({REPLACE_ANNOTATION: "900"});
        let why = plan(&snap, Drill::WorkerRotate, None).unwrap_err();
        assert!(
            why.iter().any(|w| w.contains("rotating worker-2")),
            "{why:?}"
        );
        snap.nodes[1]["metadata"]["annotations"] = json!({});

        // A local volume on it: never rotated.
        snap.pods.push(pod("cache-a", "worker-1", "cache", true));
        snap.pvcs.push(pvc("cache", "pv-3", "ReadWriteOnce"));
        snap.pvs
            .push(pv("pv-3", "cache", "kubernetes.io/hostname", "worker-1"));
        let why = plan(&snap, Drill::WorkerRotate, None).unwrap_err();
        assert!(why.iter().any(|w| w.contains("forgejo/cache")), "{why:?}");
        snap.pods.pop();

        // A pod pinned to it by hostname: nothing could take it.
        snap.pods[0]["spec"]["affinity"] = json!({"nodeAffinity": {
            "requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
                {"matchExpressions": [
                    {"key": "kubernetes.io/hostname", "operator": "In", "values": ["worker-1"]}
                ]}
            ]}
        }});
        let why = plan(&snap, Drill::WorkerRotate, None).unwrap_err();
        assert!(
            why.iter().any(|w| w.contains("pinned by hostname")),
            "{why:?}"
        );

        // Nothing single-pod on the workers: nothing to show.
        let why = plan(&today(), Drill::WorkerRotate, None).unwrap_err();
        assert!(why.iter().any(|w| w.contains("no single-pod")), "{why:?}");
    }

    #[test]
    fn the_bastion_being_no_node_doesnt_keep_the_cluster_unsettled() {
        let mut snap = healed();
        snap.nodes.retain(|n| name(n) != "bastion-a");
        assert_eq!(settled(&snap, &BTreeSet::new()), None);
        let mut short = healed();
        short.nodes.retain(|n| name(n) != "workers-a");
        assert!(
            settled(&short, &BTreeSet::new())
                .unwrap()
                .contains("workers")
        );
    }

    #[test]
    fn a_rotation_is_over_once_the_old_node_is_gone_and_a_new_one_is_where_needed() {
        let mut snap = with_forgejo();
        let before: BTreeSet<String> = ["worker-1", "worker-2"].map(String::from).into();
        let wait = |s: &Snapshot| rotated(s, "workers", "worker-1", &before, Some("nbg1"));
        assert!(wait(&snap).unwrap().contains("no new node in nbg1"));
        snap.nodes.push(node("workers-x", "workers", "nbg1", true));
        snap.nodes[0]["spec"]["unschedulable"] = json!(true);
        snap.nodes[0]["metadata"]["annotations"] = json!({
            "uzcode.ai/moving": r#"{"workload": "forgejo/forgejo"}"#
        });
        assert!(wait(&snap).unwrap().contains("moving forgejo/forgejo"));
        snap.nodes.remove(0);
        // worker-2 is still hand-made, and counts.
        assert_eq!(wait(&snap), None);
    }

    #[test]
    fn the_bastion_drill_deletes_the_group_server_holding_its_ip() {
        let mut snap = healed();
        let b = snap.groups.get_mut("bastion").unwrap();
        b.floating_ips.push(FloatingIp {
            ip: "198.51.100.7".into(),
            purpose: Purpose::Bastion,
            provider: "hetzner".into(),
            location: "nbg1".into(),
            traffic: Vec::new(),
        });
        // Held by the hand-made bastion: blocked on #122.
        snap.servers.push(server("bastion", "9", "nbg1"));
        snap.floating_ips.push(fip("198.51.100.7", Some("9")));
        let why = plan(&snap, Drill::Bastion, None).unwrap_err();
        assert!(
            why.iter().any(|w| w.contains("not a server bastion made")),
            "{why:?}"
        );
        // Held by the group's own server, no node: that's the target.
        let mut own = server("bastion-x1y2z3", "8", "nbg1");
        own.labels.insert(
            super::super::groups::SERVER_GROUP_LABEL.into(),
            "bastion".into(),
        );
        snap.servers.push(own);
        snap.floating_ips.last_mut().unwrap().server = Some("8".into());
        let p = plan(&snap, Drill::Bastion, None).unwrap();
        assert_eq!(p.nodes, ["bastion-x1y2z3"]);
        assert_eq!(p.ips, ["198.51.100.7"]);
    }
}
