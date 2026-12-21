// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! How each group is doing, for the console (#97).
//!
//! Each round the leader puts a [`Status`] in the [`STATUS`] ConfigMap:
//! every group with its size (or `min`/`max`), its nodes (and servers not
//! yet nodes) with their state, provider, location, server type, age and
//! whether they're up to date, what the group costs per hour now and has
//! cost this month, and the autoscaler's recent decisions. A controller's
//! uzcoded hands it to uzcode.ai, whose Groups page shows it.
//!
//! The cost is the providers' prices per hour of the servers' types (net,
//! in euros, as both providers bill). This month's runs on from the last
//! status, whatever ran since it at the hourly cost it had; a month with
//! no status yet starts from what runs now, since each server was made.
//!
//! It's written when something but the clock changed, else once a
//! [`WRITE_EVERY`], so the API server isn't written to each round.
//!
//! [`STATUS`]: uz::kube::groups::STATUS

use crate::decide::{
    self, RETIRING_ANNOTATION, World, deleting, epoch, fenced, label, name, readiness, replacing,
    text,
};
use crate::rotate;
use crate::scaledown;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use uz::kube::groups::{
    GROUP_LABEL, Group, Offer, REGION_LABEL, Role, SERVER_CLUSTER_LABEL, SERVER_GROUP_LABEL,
};

/// The most decisions kept.
pub const KEEP: usize = 200;
/// How often the status is written when only the clock moved.
pub const WRITE_EVERY: i64 = 60;
/// What the prices are in.
pub const CURRENCY: &str = "EUR";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    /// When it was made, seconds since the epoch.
    pub at: i64,
    pub currency: String,
    /// The month `month_cost` is for, `2026-12`.
    pub month: String,
    pub groups: Vec<GroupStatus>,
    /// The autoscaler's decisions, newest first.
    #[serde(default)]
    pub events: Vec<Decision>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GroupStatus {
    pub name: String,
    /// `controller`, `worker`, `ingress` or `bastion`.
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
    #[serde(default)]
    pub providers: Vec<Offer>,
    /// What its servers cost per hour now.
    pub hourly: f64,
    /// What it cost this month so far.
    pub month_cost: f64,
    /// Servers whose price isn't known, so `hourly` leaves them out.
    #[serde(default)]
    pub unpriced: u32,
    pub nodes: Vec<NodeStatus>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub name: String,
    /// `ready`, `not ready`, `cordoned`, `creating` (a server, no Node
    /// yet), `replacing` (marked out of date, its successor coming),
    /// `draining` (rotated out), `retiring` (a controller being replaced),
    /// `removing` (given back, or deleted), `dead` (fenced), or for a
    /// bastion's server, the provider's status of it.
    pub state: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub server_type: String,
    /// When it was made, seconds since the epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<i64>,
    pub up_to_date: bool,
    /// Why it isn't up to date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_of_date: Option<String>,
    /// Since when it has had nothing to do, for a group that gives idle
    /// nodes back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_since: Option<i64>,
    /// Its price per hour, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hourly: Option<f64>,
}

/// One of the autoscaler's decisions: an Event it made on the groups'
/// ConfigMap.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub at: i64,
    /// `Normal`, or `Warning` for a failure or a report.
    #[serde(rename = "type")]
    pub kind: String,
    pub reason: String,
    /// The group it's about, when it's about one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    pub message: String,
}

impl Decision {
    /// The group a message that starts `<group>: ` is about, taken off it.
    fn split(mut self, groups: &BTreeMap<String, Group>) -> Decision {
        if self.group.is_empty()
            && let Some((g, rest)) = self.message.split_once(": ")
            && groups.contains_key(g)
        {
            self.group = g.to_string();
            self.message = rest.to_string();
        }
        self
    }
}

/// `2026-12`, and when that month began.
pub fn month(now: i64) -> (String, i64) {
    use chrono::{Datelike, NaiveDate, TimeZone, Utc};
    let today = Utc
        .timestamp_opt(now, 0)
        .single()
        .unwrap_or_default()
        .date_naive();
    let first = NaiveDate::from_ymd_opt(today.year(), today.month(), 1).unwrap_or(today);
    let start = first
        .and_hms_opt(0, 0, 0)
        .map(|t| t.and_utc().timestamp())
        .unwrap_or(now);
    (format!("{:04}-{:02}", today.year(), today.month()), start)
}

/// A server type's price per hour at a provider's location, else in any
/// of its locations.
fn price(
    prices: &BTreeMap<String, Vec<cloud::Price>>,
    p: &str,
    kind: &str,
    at: &str,
) -> Option<f64> {
    let list = prices.get(p)?;
    let of_kind = || list.iter().filter(|x| x.server_type == kind);
    of_kind()
        .find(|x| x.location == at)
        .or_else(|| of_kind().next())
        .map(|x| x.hourly)
}

fn role(r: Role) -> String {
    match r {
        Role::Controller => "controller",
        Role::Worker => "worker",
        Role::Ingress => "ingress",
        Role::Bastion => "bastion",
    }
    .into()
}

/// What a node is doing, as the page says it.
fn state(node: &Value) -> &'static str {
    if fenced(node) {
        "dead"
    } else if deleting(node) || scaledown::removing(node).is_some() {
        "removing"
    } else if rotate::rotating(node).is_some() {
        "draining"
    } else if node["metadata"]["annotations"][RETIRING_ANNOTATION].is_string() {
        "retiring"
    } else if replacing(node).is_some() {
        "replacing"
    } else if !readiness(node).0 {
        "not ready"
    } else if node["spec"]["unschedulable"] == true {
        "cordoned"
    } else {
        "ready"
    }
}

/// The status of every group in `world`, priced with `prices`, this
/// month's cost running on from `last`, with `events` (newest first).
pub fn build(
    world: &World,
    prices: &BTreeMap<String, Vec<cloud::Price>>,
    last: Option<&Status>,
    events: Vec<Decision>,
) -> Status {
    let now = world.now;
    let (month_name, month_start) = month(now);
    let servers: Vec<&cloud::Server> = world.servers.values().flatten().flatten().collect();
    let mut groups = Vec::new();
    for (gname, group) in &world.groups {
        let offer_type = |p: &str| {
            group
                .providers
                .iter()
                .find(|o| o.name == p)
                .map(|o| o.server_type.clone())
                .unwrap_or_default()
        };
        let mut nodes = Vec::new();
        let members = world
            .nodes
            .iter()
            .filter(|n| label(n, GROUP_LABEL) == Some(gname.as_str()));
        for node in members {
            let node_name = name(node);
            let server = servers.iter().find(|s| s.name == node_name);
            let provider = server
                .map(|s| s.provider.clone())
                .or_else(|| decide::provider_of(node).map(str::to_string))
                .unwrap_or_default();
            let location = server
                .map(|s| s.location.clone())
                .or_else(|| label(node, REGION_LABEL).map(str::to_string))
                .unwrap_or_default();
            let server_type = server
                .map(|s| s.server_type.clone())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| offer_type(&provider));
            let marked = replacing(node).is_some();
            let stale = rotate::out_of_date(group, node, now);
            let out_of_date = stale.or_else(|| marked.then(|| "marked to be rotated".to_string()));
            nodes.push(NodeStatus {
                name: node_name.to_string(),
                state: state(node).into(),
                hourly: server.and_then(|_| price(prices, &provider, &server_type, &location)),
                provider,
                location,
                server_type,
                created: text(node, &["metadata", "creationTimestamp"]).and_then(epoch),
                up_to_date: out_of_date.is_none(),
                out_of_date,
                idle_since: world.idle_since.get(node_name).copied(),
            });
        }
        // Servers of the group that aren't nodes: coming up, or a bastion.
        for s in &servers {
            let ours = s.labels.get(SERVER_GROUP_LABEL) == Some(gname)
                && s.labels.get(SERVER_CLUSTER_LABEL) == Some(&world.cluster_id);
            if !ours || nodes.iter().any(|n| n.name == s.name) {
                continue;
            }
            let state = if group.role == Role::Bastion {
                s.status.clone()
            } else {
                "creating".to_string()
            };
            let created = s.created.as_deref().and_then(epoch).or_else(|| {
                world
                    .first_seen
                    .get(&format!("{}/{}", s.provider, s.id))
                    .copied()
            });
            nodes.push(NodeStatus {
                name: s.name.clone(),
                state,
                provider: s.provider.clone(),
                location: s.location.clone(),
                server_type: s.server_type.clone(),
                created,
                up_to_date: true,
                out_of_date: None,
                idle_since: None,
                hourly: price(prices, &s.provider, &s.server_type, &s.location),
            });
        }
        nodes.sort_by(|a, b| a.name.cmp(&b.name));
        let hourly: f64 = nodes.iter().filter_map(|n| n.hourly).sum();
        let unpriced = nodes.iter().filter(|n| n.hourly.is_none()).count() as u32;
        let before = last.and_then(|l| Some((l, l.groups.iter().find(|g| g.name == *gname)?)));
        let month_cost = match before {
            Some((l, g)) => {
                let base = if l.month == month_name {
                    g.month_cost
                } else {
                    0.0
                };
                let from = l.at.max(month_start);
                base + g.hourly * (now - from).max(0) as f64 / 3600.0
            }
            // A month with no status yet: what runs now, since each was made.
            None => nodes
                .iter()
                .filter_map(|n| {
                    let from = n.created.unwrap_or(now).max(month_start);
                    Some(n.hourly? * (now - from).max(0) as f64 / 3600.0)
                })
                .sum(),
        };
        groups.push(GroupStatus {
            name: gname.clone(),
            role: role(group.role),
            zone: group.zone.clone(),
            size: group.size,
            min: group.min,
            max: group.max,
            providers: group.providers.clone(),
            hourly,
            month_cost,
            unpriced,
            nodes,
        });
    }
    let mut events: Vec<Decision> = events.into_iter().map(|e| e.split(&world.groups)).collect();
    events.truncate(KEEP);
    Status {
        at: now,
        currency: CURRENCY.into(),
        month: month_name,
        groups,
        events,
    }
}

/// Whether `a` and `b` say the same but for the clock: when and what
/// this month cost so far.
pub fn same(a: &Status, b: &Status) -> bool {
    let strip = |s: &Status| {
        let mut s = s.clone();
        s.at = 0;
        for g in &mut s.groups {
            g.month_cost = 0.0;
        }
        s
    };
    strip(a) == strip(b)
}

/// The decisions of `stored` (newest first), with those of `mine` it
/// doesn't have that came after it: what another copy said while this
/// one didn't lead, and what this one said since.
pub fn merge(stored: &Status, mine: &[Decision]) -> Vec<Decision> {
    let mut out: Vec<Decision> = mine
        .iter()
        .filter(|d| d.at > stored.at && !stored.events.contains(d))
        .cloned()
        .collect();
    out.extend(stored.events.iter().cloned());
    out.sort_by_key(|d| std::cmp::Reverse(d.at));
    out.truncate(KEEP);
    out
}

/// The status in the ConfigMap, if it has one that reads.
pub fn from_config(config: &Value) -> Option<Status> {
    let text = config["data"][uz::kube::groups::STATUS_KEY].as_str()?;
    serde_json::from_str(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use uz::kube::groups::PROVIDER_LABEL;

    fn world(groups: Value, nodes: Vec<Value>, servers: Vec<cloud::Server>) -> World {
        let mut w = World {
            now: 1_796_000_000,
            cluster_id: "k1".into(),
            groups: serde_json::from_value(groups).unwrap(),
            nodes,
            ..World::default()
        };
        w.servers.insert("hetzner".into(), Some(servers));
        w
    }

    fn server(name: &str, group: &str) -> cloud::Server {
        cloud::Server {
            provider: "hetzner".into(),
            id: name.into(),
            name: name.into(),
            status: "running".into(),
            server_type: "cx23".into(),
            location: "fsn1".into(),
            labels: [
                (SERVER_GROUP_LABEL.to_string(), group.to_string()),
                (SERVER_CLUSTER_LABEL.to_string(), "k1".to_string()),
            ]
            .into(),
            ..Default::default()
        }
    }

    fn node(name: &str, group: &str, made: &str) -> Value {
        json!({"metadata": {"name": name, "creationTimestamp": made,
                            "labels": {GROUP_LABEL: group, PROVIDER_LABEL: "hetzner"}},
               "status": {"conditions": [{"type": "Ready", "status": "True"}]}})
    }

    fn prices() -> BTreeMap<String, Vec<cloud::Price>> {
        BTreeMap::from([(
            "hetzner".to_string(),
            vec![cloud::Price {
                provider: "hetzner".into(),
                server_type: "cx23".into(),
                location: "fsn1".into(),
                hourly: 0.01,
            }],
        )])
    }

    #[test]
    fn a_group_shows_its_nodes_servers_coming_up_and_cost() {
        let groups = json!({"ci": {"role": "worker", "zone": "ci", "min": 1, "max": 3,
            "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["fsn1"]}]}});
        let w = world(
            groups,
            vec![node("ci-a", "ci", "2026-10-01T00:00:00Z")],
            vec![server("ci-a", "ci"), server("ci-b", "ci")],
        );
        let s = build(&w, &prices(), None, vec![]);
        let g = &s.groups[0];
        assert_eq!((g.min, g.max, g.size), (Some(1), Some(3), None));
        assert_eq!(g.nodes.len(), 2);
        assert_eq!(g.nodes[0].state, "ready");
        assert_eq!(g.nodes[0].location, "fsn1");
        assert!(
            g.nodes[0].up_to_date,
            "made by hand: no template, never stale"
        );
        assert_eq!(g.nodes[1].state, "creating");
        assert!((g.hourly - 0.02).abs() < 1e-9);
        // Seeded: ci-a since the month began, ci-b with no age yet.
        let (_, start) = month(w.now);
        let want = 0.01 * (w.now - start) as f64 / 3600.0;
        assert!(
            (g.month_cost - want).abs() < 1e-6,
            "{} vs {want}",
            g.month_cost
        );
    }

    #[test]
    fn the_month_runs_on_at_what_ran_and_starts_again_with_a_new_one() {
        let groups = json!({"w": {"role": "worker", "size": 1,
            "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["fsn1"]}]}});
        let w = world(
            groups,
            vec![node("w-a", "w", "2026-11-01T00:00:00Z")],
            vec![server("w-a", "w")],
        );
        let (name, start) = month(w.now);
        let mut last = build(&w, &prices(), None, vec![]);
        last.at = w.now - 3600;
        last.groups[0].month_cost = 5.0;
        last.groups[0].hourly = 1.0;
        let s = build(&w, &prices(), Some(&last), vec![]);
        assert!((s.groups[0].month_cost - 6.0).abs() < 1e-9);
        last.month = "1999-01".into();
        last.at = start - 100;
        let s = build(&w, &prices(), Some(&last), vec![]);
        assert_eq!(s.month, name);
        let want = (w.now - start) as f64 / 3600.0;
        assert!((s.groups[0].month_cost - want).abs() < 1e-9);
        assert!(same(&s, &build(&w, &prices(), Some(&last), vec![])));
    }

    #[test]
    fn decisions_name_their_group_and_merge_newest_first() {
        let groups = json!({"ci": {"role": "worker", "size": 1, "providers": []}});
        let w = world(groups, vec![], vec![]);
        let said = |at, m: &str| Decision {
            at,
            kind: "Normal".into(),
            reason: "NodeCreated".into(),
            group: String::new(),
            message: m.into(),
        };
        let s = build(
            &w,
            &prices(),
            None,
            vec![said(5, "ci: made ci-b"), said(4, "x: y")],
        );
        assert_eq!(s.events[0].group, "ci");
        assert_eq!(s.events[0].message, "made ci-b");
        assert_eq!(s.events[1].group, "");
        let merged = merge(&s, &[said(1, "old"), said(w.now + 1, "new")]);
        assert_eq!(merged[0].message, "new");
        assert_eq!(merged.len(), 3);
    }

    #[test]
    fn states_say_what_the_autoscaler_does_to_a_node() {
        let mut n = node("a", "g", "2026-11-01T00:00:00Z");
        assert_eq!(state(&n), "ready");
        n["spec"]["unschedulable"] = json!(true);
        assert_eq!(state(&n), "cordoned");
        n["metadata"]["annotations"] = json!({uz::kube::groups::REPLACE_ANNOTATION: "1"});
        assert_eq!(state(&n), "replacing");
        n["metadata"]["annotations"][rotate::ROTATING_ANNOTATION] = json!("2");
        assert_eq!(state(&n), "draining");
        n["metadata"]["deletionTimestamp"] = json!("2026-11-02T00:00:00Z");
        assert_eq!(state(&n), "removing");
    }
}
