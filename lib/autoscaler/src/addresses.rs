// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The cluster's addresses: which servers have them, and which had them
//! and left.
//!
//! The autoscaler replaces servers by itself, and the provider gives their
//! addresses to others. Your machines can't tell such an address from one
//! they never heard of, so the leader keeps a book, beside the status
//! ([`STATUS`], key [`ADDRESSES_KEY`]): every address of a node or of a
//! server made for this cluster, and since when it's gone. `uz net forget`
//! reads it, and only what's in it is ever forgotten.
//!
//! An address is written off only in a round where every provider listed
//! its servers: one that can't be asked doesn't mean its servers are gone.
//!
//! [`STATUS`]: uz::kube::groups::STATUS
//! [`ADDRESSES_KEY`]: uz::kube::groups::ADDRESSES_KEY

use crate::decide::World;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use uz::kube::groups::SERVER_CLUSTER_LABEL;

/// How long an address that left is kept: a year and a bit, longer than
/// anything written for it is likely to lie around unread.
const KEEP_SECS: i64 = 400 * 86_400;
/// The most of them kept, the last to leave first: a ConfigMap holds 1 MiB,
/// and one takes some 80 bytes.
const KEEP: usize = 5_000;

/// Whose an address is, or was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Booked {
    /// The node's or server's name.
    pub name: String,
    /// Since when it's no server's of the cluster, in seconds since the
    /// epoch; left out while it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<i64>,
}

pub type Book = BTreeMap<IpAddr, Booked>;

/// The addresses the cluster has now, and whether that's all of them
/// (every provider answered).
fn held(world: &World) -> (BTreeMap<IpAddr, String>, bool) {
    let mut held = BTreeMap::new();
    for node in &world.nodes {
        let name = node["metadata"]["name"].as_str().unwrap_or_default();
        for address in node["status"]["addresses"].as_array().into_iter().flatten() {
            if let Some(ip) = address["address"].as_str().and_then(|a| a.parse().ok()) {
                held.insert(ip, name.to_string());
            }
        }
    }
    let ours = |s: &&cloud::Server| {
        !world.cluster_id.is_empty()
            && s.labels.get(SERVER_CLUSTER_LABEL) == Some(&world.cluster_id)
    };
    for server in world.servers.values().flatten().flatten().filter(ours) {
        for address in [&server.public_ip4, &server.public_ip6]
            .into_iter()
            .flatten()
        {
            if let Ok(ip) = address.parse() {
                held.entry(ip).or_insert_with(|| server.name.clone());
            }
        }
    }
    let all = !world.nodes.is_empty() && world.servers.values().all(Option::is_some);
    (held, all)
}

/// The book after this round: the addresses `world` has, and those of
/// `book` it doesn't have any more.
pub fn next(book: &Book, world: &World) -> Book {
    let (held, all) = held(world);
    let mut next = book.clone();
    for (ip, booked) in &mut next {
        if all && booked.left.is_none() && !held.contains_key(ip) {
            booked.left = Some(world.now);
        }
    }
    for (ip, name) in held {
        next.insert(ip, Booked { name, left: None });
    }
    next.retain(|_, b| b.left.is_none_or(|at| world.now - at < KEEP_SECS));
    let mut left: Vec<(i64, IpAddr)> = next
        .iter()
        .filter_map(|(ip, b)| Some((b.left?, *ip)))
        .collect();
    left.sort_unstable_by(|a, b| b.cmp(a));
    for (_, ip) in left.into_iter().skip(KEEP) {
        next.remove(&ip);
    }
    next
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const NOW: i64 = 1_800_000_000;

    fn node(name: &str, ip: &str) -> Value {
        json!({
            "metadata": {"name": name},
            "status": {"addresses": [
                {"type": "InternalIP", "address": ip},
                {"type": "Hostname", "address": name},
            ]},
        })
    }

    fn server(name: &str, ip: &str, cluster: &str) -> cloud::Server {
        cloud::Server {
            name: name.into(),
            public_ip4: Some(ip.into()),
            labels: [(SERVER_CLUSTER_LABEL.to_string(), cluster.to_string())].into(),
            ..cloud::Server::default()
        }
    }

    fn world(nodes: Vec<Value>, servers: Option<Vec<cloud::Server>>) -> World {
        World {
            now: NOW,
            cluster_id: "c1".into(),
            nodes,
            servers: [("hetzner".to_string(), servers)].into(),
            ..World::default()
        }
    }

    fn of<'a>(book: &'a Book, ip: &str) -> Option<&'a Booked> {
        book.get(&ip.parse().unwrap())
    }

    #[test]
    fn a_server_that_left_is_written_off_once() {
        let first = world(
            vec![node("a", "192.0.2.1"), node("b", "192.0.2.2")],
            Some(vec![
                server("bastion", "192.0.2.3", "c1"),
                server("x", "192.0.2.4", "c2"),
            ]),
        );
        let book = next(&Book::new(), &first);
        assert_eq!(book.len(), 3, "another cluster's server isn't ours");
        assert!(book.values().all(|b| b.left.is_none()));
        assert_eq!(next(&book, &first), book);

        let gone = world(vec![node("a", "192.0.2.1")], Some(vec![]));
        let book = next(&book, &gone);
        assert_eq!(of(&book, "192.0.2.2").unwrap().left, Some(NOW));
        assert_eq!(of(&book, "192.0.2.3").unwrap().left, Some(NOW));
        assert_eq!(of(&book, "192.0.2.1").unwrap().left, None);
        // The day it left doesn't move.
        let mut later = gone;
        later.now += 1000;
        assert_eq!(next(&book, &later), book);

        // The provider gave it to us again: it's the new node's.
        let back = world(
            vec![node("a", "192.0.2.1"), node("c", "192.0.2.2")],
            Some(vec![]),
        );
        let now = next(&book, &back);
        assert_eq!(of(&now, "192.0.2.2").unwrap().name, "c");
        assert_eq!(of(&now, "192.0.2.2").unwrap().left, None);

        // After a good year, nobody asks any more.
        later.now = NOW + KEEP_SECS;
        assert_eq!(next(&book, &later).len(), 1);
    }

    #[test]
    fn a_provider_that_doesnt_answer_writes_nobody_off() {
        let full = world(
            vec![node("a", "192.0.2.1")],
            Some(vec![server("bastion", "192.0.2.3", "c1")]),
        );
        let book = next(&Book::new(), &full);
        let blind = world(vec![node("n", "192.0.2.9")], None);
        let after = next(&book, &blind);
        assert!(after.values().all(|b| b.left.is_none()));
        assert!(
            of(&after, "192.0.2.9").is_some(),
            "a new one is written down"
        );
    }

    #[test]
    fn the_book_reads_as_uz_net_forget_reads_it() {
        let book: Book = [
            (
                "192.0.2.1".parse().unwrap(),
                Booked {
                    name: "a".into(),
                    left: None,
                },
            ),
            (
                "2001:db8::1".parse().unwrap(),
                Booked {
                    name: "b".into(),
                    left: Some(5),
                },
            ),
        ]
        .into();
        assert_eq!(
            serde_json::to_string(&book).unwrap(),
            r#"{"192.0.2.1":{"name":"a"},"2001:db8::1":{"name":"b","left":5}}"#
        );
    }
}
