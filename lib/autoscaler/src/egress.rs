// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Egress Floating IPs (#113): the address chosen traffic leaves from.
//!
//! An egress IP moves between its group's nodes like any other
//! ([`decide::ip_moves`]), but no node answers on it: the one holding it
//! sends the IP's traffic with it as the source (SNAT), and the replies
//! come back to that node as its connections'. Which pods' traffic that
//! is (the IP's `traffic` in groups.yaml) is told to every node here: the
//! node holding the IP carries [`EGRESS_ANNOTATION`], the IP and, for each
//! rule, the addresses of the pods it picks now. Every node's uzcoded
//! reads it, routes those pods' traffic to that node through a tunnel on
//! the pod network, and the holder sends it from the IP.
//!
//! Each round the annotation goes where the provider says the IP is, or
//! where this round just moved it, and comes off every other node.

use crate::decide::{self, Lookup, World};
use std::collections::BTreeMap;
use uz::kube::groups::{
    EGRESS_ANNOTATION, EgressEntry, FloatingIp, GROUP_LABEL, Group, Purpose, egress_entry,
};

/// Where an egress IP is, as far as this round knows.
enum Holder {
    Node(String),
    /// On no node of its group.
    Nowhere,
    /// The provider's list couldn't be read: as the annotations say.
    Unknown,
}

fn holder(
    world: &World,
    servers: &BTreeMap<String, Option<Vec<cloud::Server>>>,
    group_name: &str,
    group: &Group,
    ip: &FloatingIp,
) -> Holder {
    let Some((provider, _)) = group.ip_home(ip) else {
        return Holder::Nowhere;
    };
    let Some(Some(list)) = world.floating_ips.get(&provider) else {
        return Holder::Unknown;
    };
    let Some(server) = list
        .iter()
        .find(|f| f.ip == ip.ip)
        .and_then(|f| f.server.clone())
    else {
        return Holder::Nowhere;
    };
    world
        .nodes
        .iter()
        .filter(|n| decide::label(n, GROUP_LABEL) == Some(group_name))
        .find(|n| {
            matches!(decide::lookup(n, servers),
                Lookup::Found(s) if s.id == server && s.provider == provider)
        })
        .map_or(Holder::Nowhere, |n| {
            Holder::Node(decide::name(n).to_string())
        })
}

/// The egress IPs a node's annotation lists now.
pub fn listed(node: &serde_json::Value) -> Vec<EgressEntry> {
    node["metadata"]["annotations"][EGRESS_ANNOTATION]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default()
}

/// The nodes whose [`EGRESS_ANNOTATION`] has to change, with what it
/// should say (none: off). `moved` are the IPs (address to node) given this
/// round, which the provider's list read before doesn't show yet.
pub fn annotations(
    world: &World,
    moved: &BTreeMap<String, String>,
) -> BTreeMap<String, Option<String>> {
    let servers = decide::trusted_servers(world);
    let mut held: BTreeMap<String, Vec<EgressEntry>> = BTreeMap::new();
    for (group_name, group) in &world.groups {
        for ip in group
            .floating_ips
            .iter()
            .filter(|ip| ip.purpose == Purpose::Egress && !ip.ip.is_empty())
        {
            let at = match moved.get(&ip.ip) {
                Some(node) => Holder::Node(node.clone()),
                None => holder(world, &servers, group_name, group, ip),
            };
            let nodes: Vec<String> = match at {
                Holder::Node(node) => vec![node],
                Holder::Nowhere => Vec::new(),
                Holder::Unknown => world
                    .nodes
                    .iter()
                    .filter(|n| listed(n).iter().any(|e| e.ip == ip.ip))
                    .map(|n| decide::name(n).to_string())
                    .collect(),
            };
            for node in nodes {
                held.entry(node)
                    .or_default()
                    .push(egress_entry(ip, &world.pods));
            }
        }
    }
    world
        .nodes
        .iter()
        .filter_map(|n| {
            let name = decide::name(n);
            let now = n["metadata"]["annotations"][EGRESS_ANNOTATION].as_str();
            let want = held
                .get(name)
                .map(|e| serde_json::to_string(e).unwrap_or_default());
            (now != want.as_deref()).then(|| (name.to_string(), want))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn world(on: Option<&str>) -> World {
        let mut w = World {
            now: 1_000_000,
            ..World::default()
        };
        w.groups = serde_json::from_value(json!({"workers": {
            "role": "worker", "zone": "worker", "size": 2,
            "providers": [{"name": "hetzner", "server_type": "cx23", "locations": ["fsn1", "nbg1"]}],
            "floating_ips": [{"ip": "198.51.100.9", "for": "egress", "provider": "hetzner",
                "location": "fsn1", "traffic": [{"namespace": "mail", "ports": [25]}]}],
        }}))
        .unwrap();
        let node = |name: &str| {
            json!({"metadata": {"name": name, "labels": {GROUP_LABEL: "workers",
                "uzcode.ai/provider": "hetzner"}}})
        };
        w.nodes = vec![node("w-1"), node("w-2")];
        let server = |id: &str, name: &str| cloud::Server {
            provider: "hetzner".into(),
            id: id.into(),
            name: name.into(),
            location: "fsn1".into(),
            ..cloud::Server::default()
        };
        w.servers = [(
            "hetzner".to_string(),
            Some(vec![server("1", "w-1"), server("2", "w-2")]),
        )]
        .into();
        w.floating_ips = [(
            "hetzner".to_string(),
            Some(vec![cloud::FloatingIp {
                id: "9".into(),
                ip: "198.51.100.9".into(),
                provider: "hetzner".into(),
                location: "fsn1".into(),
                network_zone: "eu-central".into(),
                server: on.map(str::to_string),
                ..cloud::FloatingIp::default()
            }]),
        )]
        .into();
        w.pods = vec![
            json!({"metadata": {"namespace": "mail", "name": "stalwart"},
                "status": {"phase": "Running", "podIP": "10.42.3.65"}}),
            json!({"metadata": {"namespace": "web", "name": "site"},
                "status": {"phase": "Running", "podIP": "10.42.3.66"}}),
        ];
        w
    }

    #[test]
    fn the_holder_carries_the_ip_and_the_pods_it_picks() {
        let w = world(Some("2"));
        let a = annotations(&w, &BTreeMap::new());
        assert_eq!(a.len(), 1, "{a:?}");
        let entries: Vec<EgressEntry> = serde_json::from_str(a["w-2"].as_deref().unwrap()).unwrap();
        assert_eq!(entries[0].ip, "198.51.100.9");
        assert_eq!(entries[0].traffic[0].sources, ["10.42.3.65"]);
        assert_eq!(entries[0].traffic[0].ports, [25]);
    }

    #[test]
    fn a_moved_ip_takes_its_annotation_along_and_the_old_holder_loses_it() {
        let mut w = world(Some("2"));
        let now = annotations(&w, &BTreeMap::new())["w-2"].clone().unwrap();
        w.nodes[1]["metadata"]["annotations"][EGRESS_ANNOTATION] = json!(now);
        assert!(
            annotations(&w, &BTreeMap::new()).is_empty(),
            "nothing to change"
        );
        let moved = [("198.51.100.9".to_string(), "w-1".to_string())].into();
        let a = annotations(&w, &moved);
        assert_eq!(a["w-1"].as_deref(), Some(now.as_str()));
        assert_eq!(a["w-2"], None);
    }

    #[test]
    fn an_unlisted_provider_leaves_the_annotation_where_it_is() {
        let mut w = world(Some("2"));
        let now = annotations(&w, &BTreeMap::new())["w-2"].clone().unwrap();
        w.nodes[1]["metadata"]["annotations"][EGRESS_ANNOTATION] = json!(now);
        w.floating_ips = [("hetzner".to_string(), None)].into();
        assert!(annotations(&w, &BTreeMap::new()).is_empty());
        w.floating_ips = [("hetzner".to_string(), Some(vec![]))].into();
        assert_eq!(
            annotations(&w, &BTreeMap::new())["w-2"],
            None,
            "the IP is gone"
        );
    }
}
