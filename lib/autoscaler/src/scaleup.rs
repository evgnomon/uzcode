// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Scaling up with the load (#94), for the groups with `min` and `max`
//! (workers, `ci`, `workspace`).
//!
//! * **Pending pods.** A pod the scheduler marked unschedulable is matched
//!   to the group whose new node would take it: the zone's taint and
//!   label, its node selector and affinity, its requests against the
//!   server type's size, the places its bound volumes reach ([`Need`]),
//!   and its spread and pod (anti-)affinity. The pods are packed onto the
//!   nodes already coming up first, then onto as few new nodes as hold
//!   them, up to `max`, each where the group has the fewest.
//! * **Pressure.** When a group's nodes stay above [`PRESSURE`] of their
//!   CPU or memory, by requests or by use (metrics-server), for
//!   [`PRESSURE_FOR`], one node is added where the group has the fewest.
//!
//! Everything here is pure, so it's tested without a cluster.

use crate::placement::{self, HOST_LABEL, Labels, Need, Place};
use serde_json::Value;
use std::collections::BTreeMap;
use uz::kube::groups::{Group, Role};

/// Above this share of their CPU or memory, a group's nodes are under
/// pressure.
pub const PRESSURE: f64 = 0.8;
/// How long the pressure has to last before a node is added for it.
pub const PRESSURE_FOR: i64 = 3 * 60;
/// A node Ready this short a time is still coming up: the scheduler may
/// not have tried the pending pods on it yet.
pub const SETTLE: i64 = 60;
/// What the kernel and the system keep of a server's memory, for a server
/// type no node runs on yet.
const KERNEL_KEEPS: i64 = 300 << 20;

/// CPU in millicores, memory in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Size {
    pub cpu: i64,
    pub memory: i64,
}

impl Size {
    pub fn plus(self, o: Size) -> Size {
        Size {
            cpu: self.cpu + o.cpu,
            memory: self.memory + o.memory,
        }
    }

    pub fn minus(self, o: Size) -> Size {
        Size {
            cpu: self.cpu - o.cpu,
            memory: self.memory - o.memory,
        }
    }

    pub fn max(self, o: Size) -> Size {
        Size {
            cpu: self.cpu.max(o.cpu),
            memory: self.memory.max(o.memory),
        }
    }

    /// Whether `o` fits in it.
    pub fn holds(self, o: Size) -> bool {
        o.cpu <= self.cpu && o.memory <= self.memory
    }

    /// `1.5 CPU, 3.0Gi`.
    pub fn text(self) -> String {
        format!(
            "{} CPU, {:.1}Gi",
            self.cpu as f64 / 1000.0,
            self.memory as f64 / (1u64 << 30) as f64
        )
    }
}

/// Room of unknown size (a server type the catalog doesn't have) holds
/// anything: a node too few is made next round, a node too many never.
fn holds(room: Option<Size>, o: Size) -> bool {
    room.is_none_or(|r| r.holds(o))
}

/// A Kubernetes quantity (`100m`, `1.5`, `3Gi`, `1e3`) in its base unit.
pub fn quantity(text: &str) -> Option<f64> {
    let t = text.trim();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '+' | '-')))
        .unwrap_or(t.len());
    let (number, suffix) = t.split_at(split);
    let n: f64 = number.parse().ok()?;
    let binary = |p: i32| 1024f64.powi(p);
    let factor = match suffix {
        "" => 1.0,
        "n" => 1e-9,
        "u" => 1e-6,
        "m" => 1e-3,
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        "P" => 1e15,
        "E" => 1e18,
        "Ki" => binary(1),
        "Mi" => binary(2),
        "Gi" => binary(3),
        "Ti" => binary(4),
        "Pi" => binary(5),
        "Ei" => binary(6),
        s if s.starts_with(['e', 'E']) => 10f64.powi(s[1..].parse().ok()?),
        _ => return None,
    };
    Some(n * factor)
}

fn amount(v: &Value) -> Option<f64> {
    match v {
        Value::String(s) => quantity(s),
        Value::Number(n) => n.as_f64(),
        _ => None,
    }
}

/// A `{cpu, memory}` map (requests, allocatable, usage).
pub fn size_of(map: &Value) -> Size {
    Size {
        cpu: amount(&map["cpu"]).map_or(0, |c| (c * 1000.0).ceil() as i64),
        memory: amount(&map["memory"]).map_or(0, |m| m.ceil() as i64),
    }
}

fn list(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

/// What a container asks for: its requests, or its limits where it has no
/// request.
fn container(c: &Value) -> Size {
    let r = &c["resources"];
    let pick = |key: &str| {
        let v = &r["requests"][key];
        if v.is_null() { &r["limits"][key] } else { v }
    };
    size_of(&serde_json::json!({"cpu": pick("cpu"), "memory": pick("memory")}))
}

/// What a pod asks of its node: its containers and sidecars together, or
/// its biggest init container, whichever is more, plus its overhead.
pub fn requests(pod: &Value) -> Size {
    let spec = &pod["spec"];
    let mut running = list(&spec["containers"])
        .iter()
        .fold(Size::default(), |s, c| s.plus(container(c)));
    let mut init = Size::default();
    for c in list(&spec["initContainers"]) {
        if c["restartPolicy"] == "Always" {
            running = running.plus(container(&c));
        } else {
            init = init.max(container(&c));
        }
    }
    running.max(init).plus(size_of(&spec["overhead"]))
}

/// Whether the scheduler found no node for it. One it nominated a node
/// for has one: it's being bound there (its volumes made first) or waits
/// for the pods it preempts, and its Unschedulable condition is stale.
pub fn unschedulable(pod: &Value) -> bool {
    pod["status"]["phase"] == "Pending"
        && pod["spec"]["nodeName"].as_str().is_none_or(str::is_empty)
        && pod["status"]["nominatedNodeName"]
            .as_str()
            .is_none_or(str::is_empty)
        && !pod["metadata"]["deletionTimestamp"].is_string()
        && list(&pod["status"]["conditions"]).iter().any(|c| {
            c["type"] == "PodScheduled" && c["status"] == "False" && c["reason"] == "Unschedulable"
        })
}

/// A group that follows the load.
pub fn scalable(group: &Group) -> bool {
    group.role == Role::Worker && group.size.is_none() && group.min.is_some() && group.max.is_some()
}

/// What a new node of each server type (`provider/type`) holds: the
/// allocatable of a node already on that type, else the provider's
/// catalog less what the kernel keeps.
pub fn node_sizes(
    catalog: &BTreeMap<String, Vec<Value>>,
    nodes: &[Value],
    servers: &BTreeMap<String, Option<Vec<cloud::Server>>>,
) -> BTreeMap<String, Size> {
    let mut sizes = BTreeMap::new();
    for (provider, types) in catalog {
        for t in types {
            let (Some(name), Some(cpu), Some(gb)) = (
                t["provider_server_type"].as_str(),
                t["cpu"].as_f64(),
                t["memory_gb"].as_f64(),
            ) else {
                continue;
            };
            sizes.insert(
                format!("{provider}/{name}"),
                Size {
                    cpu: (cpu * 1000.0) as i64,
                    memory: (gb * (1u64 << 30) as f64) as i64 - KERNEL_KEEPS,
                },
            );
        }
    }
    for node in nodes {
        let name = node["metadata"]["name"].as_str().unwrap_or_default();
        let allocatable = size_of(&node["status"]["allocatable"]);
        if allocatable.cpu == 0 || allocatable.memory == 0 {
            continue;
        }
        for s in servers.values().flatten().flatten() {
            if s.name == name && !s.server_type.is_empty() {
                sizes.insert(format!("{}/{}", s.provider, s.server_type), allocatable);
            }
        }
    }
    sizes
}

/// The pods on the nodes, as the scheduler sees them: each placed pod with
/// the labels of its node, and every node's labels.
#[derive(Default)]
pub struct Scene<'a> {
    pub nodes: Vec<Labels>,
    pub pods: Vec<(&'a Value, usize)>,
}

fn object_labels(v: &Value) -> Labels {
    crate::decide::labels(v)
}

/// A LabelSelector; none selects nothing.
fn selector_matches(selector: &Value, labels: &Labels) -> bool {
    if !selector.is_object() {
        return false;
    }
    let by_label = selector["matchLabels"]
        .as_object()
        .into_iter()
        .flatten()
        .all(|(k, v)| labels.get(k).map(String::as_str) == v.as_str());
    by_label
        && list(&selector["matchExpressions"])
            .iter()
            .all(|e| placement::matches_expression(e, labels))
}

fn namespace(pod: &Value) -> &str {
    pod["metadata"]["namespace"].as_str().unwrap_or_default()
}

/// Whether `other` is a pod an affinity term of `pod` is about.
fn term_matches(term: &Value, pod: &Value, other: &Value) -> bool {
    let named: Vec<&str> = term["namespaces"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let all = term["namespaceSelector"]
        .as_object()
        .is_some_and(|s| s.is_empty());
    let in_scope = all
        || if named.is_empty() {
            namespace(other) == namespace(pod)
        } else {
            named.contains(&namespace(other))
        };
    in_scope && selector_matches(&term["labelSelector"], &object_labels(other))
}

/// Whether a new node with `at` keeps the pod's hard topology spread.
pub fn spread_allows(pod: &Value, at: &Labels, scene: &Scene) -> bool {
    for c in list(&pod["spec"]["topologySpreadConstraints"]) {
        if c["whenUnsatisfiable"] == "ScheduleAnyway" {
            continue;
        }
        let key = c["topologyKey"].as_str().unwrap_or_default();
        // A new node is a domain of its own, with none of the pods.
        if key == HOST_LABEL {
            continue;
        }
        let Some(here) = at.get(key) else {
            return false;
        };
        let skew = c["maxSkew"].as_i64().unwrap_or(1);
        let mut counts: BTreeMap<&str, i64> = BTreeMap::new();
        for n in &scene.nodes {
            if placement::selects(pod, n)
                && let Some(d) = n.get(key)
            {
                counts.entry(d).or_insert(0);
            }
        }
        for (other, i) in &scene.pods {
            let n = &scene.nodes[*i];
            if namespace(other) == namespace(pod)
                && selector_matches(&c["labelSelector"], &object_labels(other))
                && placement::selects(pod, n)
                && let Some(d) = n.get(key)
            {
                *counts.entry(d).or_insert(0) += 1;
            }
        }
        let mine = *counts.entry(here).or_insert(0);
        let min = counts.values().min().copied().unwrap_or(0);
        if mine + 1 - min > skew {
            return false;
        }
    }
    true
}

/// Whether a new node with `at` keeps the pod's required pod affinity and
/// anti-affinity.
pub fn affinity_allows(pod: &Value, at: &Labels, scene: &Scene) -> bool {
    let affinity = &pod["spec"]["affinity"];
    let required = "requiredDuringSchedulingIgnoredDuringExecution";
    for term in list(&affinity["podAntiAffinity"][required]) {
        let key = term["topologyKey"].as_str().unwrap_or_default();
        let Some(here) = at.get(key).filter(|_| key != HOST_LABEL) else {
            continue;
        };
        if scene
            .pods
            .iter()
            .any(|(o, i)| term_matches(&term, pod, o) && scene.nodes[*i].get(key) == Some(here))
        {
            return false;
        }
    }
    for term in list(&affinity["podAffinity"][required]) {
        let key = term["topologyKey"].as_str().unwrap_or_default();
        let matching: Vec<usize> = scene
            .pods
            .iter()
            .filter(|(o, _)| term_matches(&term, pod, o))
            .map(|(_, i)| *i)
            .collect();
        if matching.is_empty() {
            // The first of its kind goes anywhere it matches itself.
            if term_matches(&term, pod, pod) {
                continue;
            }
            return false;
        }
        let Some(here) = at.get(key).filter(|_| key != HOST_LABEL) else {
            return false;
        };
        if !matching
            .iter()
            .any(|i| scene.nodes[*i].get(key) == Some(here))
        {
            return false;
        }
    }
    true
}

/// Why no new node of a group would take a pod.
#[derive(Debug, Clone, PartialEq)]
pub enum Miss {
    /// Its node selector, affinity or tolerations rule the group out.
    Selector,
    /// A volume it's bound to is where the group has no place.
    Volume(String),
    /// It asks for more than a node of the group holds.
    TooBig { asks: Size, holds: Size },
    /// Its spread or pod affinity rules out every place.
    Rules,
}

impl Miss {
    pub fn text(&self, group: &str) -> String {
        match self {
            Miss::Selector => {
                format!("its node selector, affinity or tolerations rule {group} out")
            }
            Miss::Volume(v) => format!("{v}, and {group} has no place there"),
            Miss::TooBig { asks, holds } => format!(
                "it asks for {}, more than a {group} node holds ({})",
                asks.text(),
                holds.text()
            ),
            Miss::Rules => format!("its spread or pod affinity rules out every place of {group}"),
        }
    }

    /// How close it came, to say the most telling miss.
    pub fn rank(&self) -> u8 {
        match self {
            Miss::Selector => 0,
            Miss::Volume(_) => 1,
            Miss::TooBig { .. } => 2,
            Miss::Rules => 3,
        }
    }
}

/// The places a new node of `group` would take `pod` in, in the group's
/// order. `room` is what a new node holds in a place, less its
/// DaemonSets; `needs` the pod's volumes bound to a place.
pub fn places_for(
    pod: &Value,
    group_name: &str,
    group: &Group,
    asks: Size,
    needs: &[Need],
    room: &dyn Fn(&Place) -> Option<Size>,
    scene: &Scene,
) -> Result<Vec<Place>, Miss> {
    let fit: Vec<(Place, Labels)> = placement::places(group)
        .into_iter()
        .map(|p| {
            let l = placement::labels_at(group_name, group, &p.0, &p.1);
            (p, l)
        })
        .filter(|(_, l)| placement::fits(pod, group, l))
        .collect();
    if fit.is_empty() {
        return Err(Miss::Selector);
    }
    let reach: Vec<&(Place, Labels)> = fit
        .iter()
        .filter(|(_, l)| needs.iter().all(|n| n.met_by(l)))
        .collect();
    if reach.is_empty() {
        let need = needs
            .iter()
            .find(|n| !fit.iter().any(|(_, l)| n.met_by(l)))
            .or(needs.first());
        return Err(Miss::Volume(match need {
            Some(n) => format!("volume {} is where {}", n.volume, n.place()),
            None => "its volumes are bound to a place".into(),
        }));
    }
    let big: Vec<&&(Place, Labels)> = reach.iter().filter(|(p, _)| holds(room(p), asks)).collect();
    if big.is_empty() {
        let most = reach
            .iter()
            .filter_map(|(p, _)| room(p))
            .max_by_key(|s| (s.cpu, s.memory))
            .unwrap_or_default();
        return Err(Miss::TooBig { asks, holds: most });
    }
    let ok: Vec<Place> = big
        .iter()
        .filter(|(_, l)| spread_allows(pod, l, scene) && affinity_allows(pod, l, scene))
        .map(|(p, _)| p.clone())
        .collect();
    if ok.is_empty() {
        return Err(Miss::Rules);
    }
    Ok(ok)
}

/// A pending pod a group's new node would take.
#[derive(Debug, Clone)]
pub struct Waiting {
    /// `namespace/name`.
    pub pod: String,
    pub asks: Size,
    /// Where a new node would take it, in the group's order.
    pub places: Vec<Place>,
}

/// A node the plan puts pods on: one coming up, or a new one.
struct Bin {
    place: Place,
    free: Option<Size>,
    /// Where else a new one could go and still take its pods.
    allowed: Vec<Place>,
    pods: Vec<String>,
    new: bool,
}

/// What to make for the pending pods of a group.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Plan {
    /// Each new node: its places, best first, and the pods it's for.
    pub new: Vec<(Vec<Place>, Vec<String>)>,
    /// The pods a node already coming up will take.
    pub coming: Vec<String>,
    /// The pods no node is made for, the group being at its `max`.
    pub left: Vec<String>,
}

/// Packs `waiting` onto the nodes `coming` up (each place and what it
/// still holds) first, then onto as few new nodes as hold them, at most
/// `room` of them, each where the group has the fewest nodes (`count`
/// per location, the new ones included) and then in the group's order.
pub fn plan(
    waiting: &[Waiting],
    coming: &[(Place, Option<Size>)],
    size: &dyn Fn(&Place) -> Option<Size>,
    count: &dyn Fn(&str) -> usize,
    room: usize,
) -> Plan {
    let mut pods: Vec<&Waiting> = waiting.iter().collect();
    // The biggest first, so the small ones fill the gaps.
    pods.sort_by_key(|w| std::cmp::Reverse((w.asks.cpu, w.asks.memory)));
    let mut bins: Vec<Bin> = coming
        .iter()
        .map(|(place, free)| Bin {
            place: place.clone(),
            free: *free,
            allowed: vec![place.clone()],
            pods: Vec::new(),
            new: false,
        })
        .collect();
    let mut out = Plan::default();
    for w in pods {
        let found = bins
            .iter_mut()
            .find(|b| w.places.contains(&b.place) && holds(b.free, w.asks));
        if let Some(b) = found {
            b.free = b.free.map(|f| f.minus(w.asks));
            b.allowed.retain(|p| w.places.contains(p));
            b.pods.push(w.pod.clone());
            if !b.new {
                out.coming.push(w.pod.clone());
            }
            continue;
        }
        let made = bins.iter().filter(|b| b.new).count();
        let place = w
            .places
            .iter()
            .filter(|p| holds(size(p), w.asks))
            .enumerate()
            .min_by_key(|(i, p)| {
                let planned = bins.iter().filter(|b| b.new && b.place.1 == p.1).count();
                (count(&p.1) + planned, *i)
            })
            .map(|(_, p)| p.clone());
        match place {
            Some(place) if made < room => bins.push(Bin {
                free: size(&place).map(|s| s.minus(w.asks)),
                place,
                allowed: w.places.clone(),
                pods: vec![w.pod.clone()],
                new: true,
            }),
            _ => out.left.push(w.pod.clone()),
        }
    }
    for b in bins.into_iter().filter(|b| b.new) {
        let mut places = vec![b.place.clone()];
        let mut rest: Vec<Place> = b.allowed.into_iter().filter(|p| *p != b.place).collect();
        rest.sort_by_key(|p| count(&p.1));
        places.extend(rest);
        out.new.push((places, b.pods));
    }
    out
}

/// How full a group's nodes are, when it's over [`PRESSURE`]: the
/// requests of the pods on them, or their use, against what they hold.
/// `nodes` are its Ready, schedulable ones, each with what its pods ask.
pub fn pressure(nodes: &[(&Value, Size)], usage: &BTreeMap<String, Size>) -> Option<String> {
    let mut holds = Size::default();
    let mut asked = Size::default();
    let mut used = Size::default();
    let mut measured = Size::default();
    for (node, asks) in nodes {
        let allocatable = size_of(&node["status"]["allocatable"]);
        holds = holds.plus(allocatable);
        asked = asked.plus(*asks);
        if let Some(u) = node["metadata"]["name"].as_str().and_then(|n| usage.get(n)) {
            used = used.plus(*u);
            measured = measured.plus(allocatable);
        }
    }
    let share = |part: i64, whole: i64| {
        if whole > 0 {
            part as f64 / whole as f64
        } else {
            0.0
        }
    };
    [
        ("CPU requests", share(asked.cpu, holds.cpu)),
        ("memory requests", share(asked.memory, holds.memory)),
        ("CPU use", share(used.cpu, measured.cpu)),
        ("memory use", share(used.memory, measured.memory)),
    ]
    .into_iter()
    .filter(|(_, s)| *s >= PRESSURE)
    .max_by(|a, b| a.1.total_cmp(&b.1))
    .map(|(what, s)| format!("{what} at {:.0}% of its {} node(s)", s * 100.0, nodes.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const GI: i64 = 1 << 30;

    fn ci() -> Group {
        serde_json::from_value(json!({
            "role": "worker", "zone": "ci", "min": 0, "max": 3,
            "providers": [
                {"name": "hetzner", "server_type": "cx23", "locations": ["nbg1", "fsn1"]},
            ],
        }))
        .unwrap()
    }

    fn job(name: &str, cpu: &str, memory: &str) -> Value {
        json!({
            "metadata": {"namespace": "ci", "name": name, "labels": {"app": "job"}},
            "spec": {
                "nodeSelector": {"node-restriction.kubernetes.io/zone": "ci"},
                "tolerations": [{"key": "uzcode.ai/zone", "operator": "Equal", "value": "ci", "effect": "NoExecute"}],
                "initContainers": [{"name": "runner", "resources": {}}],
                "containers": [{"name": "job", "resources": {
                    "requests": {"cpu": cpu, "memory": memory}, "limits": {"memory": memory}}}],
            },
            "status": {"phase": "Pending", "conditions": [
                {"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}
            ]},
        })
    }

    fn cx23() -> Size {
        Size {
            cpu: 2000,
            memory: 3918252 * 1024,
        }
    }

    #[test]
    fn quantities() {
        assert_eq!(quantity("100m"), Some(0.1));
        assert_eq!(quantity("2"), Some(2.0));
        assert_eq!(quantity("3Gi"), Some(3.0 * GI as f64));
        assert_eq!(quantity("1e3"), Some(1000.0));
        assert_eq!(quantity("1.5k"), Some(1500.0));
        assert_eq!(quantity("12x"), None);
        let pod = job("a", "1500m", "3Gi");
        assert_eq!(
            requests(&pod),
            Size {
                cpu: 1500,
                memory: 3 * GI
            }
        );
        assert!(unschedulable(&pod));
        // Nominated: a node is in hand, its volume being made.
        let mut bound = pod.clone();
        bound["status"]["nominatedNodeName"] = json!("ws-1");
        assert!(!unschedulable(&bound));
    }

    #[test]
    fn limits_stand_in_for_requests_and_init_containers_count_alone() {
        let pod = json!({"spec": {
            "initContainers": [{"resources": {"requests": {"cpu": "3"}}}],
            "containers": [
                {"resources": {"limits": {"cpu": "1", "memory": "1Gi"}}},
                {"resources": {"requests": {"cpu": "500m"}}},
            ],
        }});
        assert_eq!(
            requests(&pod),
            Size {
                cpu: 3000,
                memory: GI
            }
        );
    }

    #[test]
    fn a_ci_job_goes_on_a_ci_node_that_holds_it() {
        let g = ci();
        let room = |_: &Place| Some(cx23());
        let scene = Scene::default();
        let pod = job("a", "2", "3Gi");
        let places = places_for(&pod, "ci", &g, requests(&pod), &[], &room, &scene).unwrap();
        assert_eq!(places.len(), 2);
        let huge = job("b", "4", "3Gi");
        let miss = places_for(&huge, "ci", &g, requests(&huge), &[], &room, &scene).unwrap_err();
        assert!(matches!(miss, Miss::TooBig { .. }), "{miss:?}");
        let mut web = job("c", "1", "1Gi");
        web["spec"]["tolerations"] = json!([]);
        let miss = places_for(&web, "ci", &g, requests(&web), &[], &room, &scene).unwrap_err();
        assert_eq!(miss, Miss::Selector);
    }

    #[test]
    fn a_volume_picks_the_place() {
        let g = ci();
        let need = Need {
            volume: "pvc-1".into(),
            pod: "ci/a".into(),
            terms: json!([{"matchExpressions": [
                {"key": "csi.hetzner.cloud/location", "operator": "In", "values": ["fsn1"]}
            ]}]),
        };
        let pod = job("a", "1", "1Gi");
        let places = places_for(
            &pod,
            "ci",
            &g,
            requests(&pod),
            std::slice::from_ref(&need),
            &|_| None,
            &Scene::default(),
        )
        .unwrap();
        assert_eq!(places, vec![("hetzner".to_string(), "fsn1".to_string())]);
        let mut hel1 = need;
        hel1.terms[0]["matchExpressions"][0]["values"] = json!(["hel1"]);
        let miss = places_for(
            &pod,
            "ci",
            &g,
            requests(&pod),
            &[hel1],
            &|_| None,
            &Scene::default(),
        )
        .unwrap_err();
        assert!(
            matches!(miss, Miss::Volume(ref v) if v.contains("hel1")),
            "{miss:?}"
        );
    }

    #[test]
    fn spread_and_anti_affinity_rule_out_places() {
        let g = ci();
        let at = |l: &str| placement::labels_at("ci", &g, "hetzner", l);
        let scene = Scene {
            nodes: vec![at("nbg1"), at("fsn1")],
            pods: vec![],
        };
        let other = job("x", "1", "1Gi");
        let scene = Scene {
            pods: vec![(&other, 0)],
            ..scene
        };
        let mut pod = job("a", "1", "1Gi");
        pod["spec"]["topologySpreadConstraints"] = json!([{
            "maxSkew": 1, "topologyKey": "topology.kubernetes.io/region",
            "whenUnsatisfiable": "DoNotSchedule", "labelSelector": {"matchLabels": {"app": "job"}},
        }]);
        // nbg1 has one already, fsn1 none: only fsn1 keeps the skew.
        assert!(!spread_allows(&pod, &at("nbg1"), &scene));
        assert!(spread_allows(&pod, &at("fsn1"), &scene));
        let mut lonely = job("b", "1", "1Gi");
        lonely["spec"]["affinity"] = json!({"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
            {"topologyKey": "topology.kubernetes.io/region", "labelSelector": {"matchLabels": {"app": "job"}}}
        ]}});
        assert!(!affinity_allows(&lonely, &at("nbg1"), &scene));
        assert!(affinity_allows(&lonely, &at("fsn1"), &scene));
        // Apart by host: any new node will do.
        lonely["spec"]["affinity"]["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
            [0]["topologyKey"] = json!(HOST_LABEL);
        assert!(affinity_allows(&lonely, &at("nbg1"), &scene));
        // Together on one host: no new node helps.
        let mut buddy = job("c", "1", "1Gi");
        buddy["spec"]["affinity"] = json!({"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
            {"topologyKey": HOST_LABEL, "labelSelector": {"matchLabels": {"app": "job"}}}
        ]}});
        assert!(!affinity_allows(&buddy, &at("nbg1"), &scene));
    }

    fn waiting(n: usize, cpu: i64) -> Vec<Waiting> {
        (0..n)
            .map(|i| Waiting {
                pod: format!("ci/job-{i}"),
                asks: Size { cpu, memory: GI },
                places: vec![
                    ("hetzner".into(), "nbg1".into()),
                    ("hetzner".into(), "fsn1".into()),
                ],
            })
            .collect()
    }

    #[test]
    fn twenty_jobs_get_as_many_nodes_as_hold_them_up_to_max() {
        let size = |_: &Place| Some(cx23());
        // One job per node, and room for three.
        let p = plan(&waiting(20, 2000), &[], &size, &|_| 0, 3);
        assert_eq!(p.new.len(), 3);
        assert_eq!(p.left.len(), 17);
        // Spread: nbg1, fsn1, nbg1.
        let first: Vec<&str> = p
            .new
            .iter()
            .map(|(places, _)| places[0].1.as_str())
            .collect();
        assert_eq!(first, ["nbg1", "fsn1", "nbg1"]);
        // Two per node: five jobs on three nodes.
        let p = plan(&waiting(5, 1000), &[], &size, &|_| 0, 10);
        assert_eq!(p.new.len(), 3);
        assert!(p.left.is_empty());
    }

    #[test]
    fn a_node_coming_up_is_not_made_again() {
        let size = |_: &Place| Some(cx23());
        let coming = [(("hetzner".to_string(), "nbg1".to_string()), Some(cx23()))];
        let p = plan(&waiting(1, 2000), &coming, &size, &|_| 0, 3);
        assert!(p.new.is_empty(), "{p:?}");
        assert_eq!(p.coming, ["ci/job-0"]);
        // A second job doesn't fit on it: one new node, where there are fewer.
        let p = plan(
            &waiting(2, 2000),
            &coming,
            &size,
            &|l| (l == "nbg1") as usize,
            3,
        );
        assert_eq!(p.new.len(), 1);
        assert_eq!(p.new[0].0[0].1, "fsn1");
    }

    #[test]
    fn pressure_is_requests_or_use() {
        let node = json!({"metadata": {"name": "ci-1"}, "status": {"allocatable": {"cpu": "2", "memory": "4Gi"}}});
        let busy = Size {
            cpu: 1800,
            memory: GI,
        };
        assert!(
            pressure(&[(&node, busy)], &BTreeMap::new())
                .unwrap()
                .contains("CPU requests at 90%")
        );
        let idle = Size::default();
        assert_eq!(pressure(&[(&node, idle)], &BTreeMap::new()), None);
        let usage = [(
            "ci-1".to_string(),
            Size {
                cpu: 100,
                memory: 3 * GI + GI * 6 / 10,
            },
        )]
        .into();
        assert!(
            pressure(&[(&node, idle)], &usage)
                .unwrap()
                .contains("memory use at 90%")
        );
    }

    #[test]
    fn sizes_come_from_a_node_of_the_type_or_the_catalog() {
        let catalog = [(
            "hetzner".to_string(),
            vec![json!({"provider_server_type": "cx33", "cpu": 4, "memory_gb": 8.0})],
        )]
        .into();
        let node = json!({"metadata": {"name": "ci-1"}, "status": {"allocatable": {"cpu": "2", "memory": "3918252Ki"}}});
        let server = cloud::Server {
            provider: "hetzner".into(),
            name: "ci-1".into(),
            server_type: "cx23".into(),
            ..Default::default()
        };
        let servers = [("hetzner".to_string(), Some(vec![server]))].into();
        let sizes = node_sizes(&catalog, &[node], &servers);
        assert_eq!(sizes["hetzner/cx23"], cx23());
        assert_eq!(
            sizes["hetzner/cx33"],
            Size {
                cpu: 4000,
                memory: 8 * GI - KERNEL_KEEPS
            }
        );
    }
}
