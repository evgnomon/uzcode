// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `isolation`: checks that code we don't trust has no way to a node
//! (milestone "No direct access to k8s nodes from untrusted zones",
//! ADR-0001). They change nothing and fail when a way is open, so
//! `uz kube sync -C -t isolation` says so.
//!
//! * `isolation/pods`: every pod in the untrusted zones' namespaces
//!   (`workspace`, `ci`) holds no service account token, shares nothing
//!   with its node and has a NetworkPolicy limiting where it goes
//!   ([`probe::pod_problems`]).
//! * `isolation/zones`: a probe pod on each node of those zones tries
//!   every node's ports, the metadata address and the cluster's Services,
//!   and finds them closed, and the internet and the edge open
//!   ([`probe::probe_zone`]). It runs in check mode too: the pod is gone
//!   when it's done.
//! * `isolation/internet`: this machine, as the internet, tries every
//!   node's public addresses on the ports nobody outside reaches, and finds
//!   them closed: the cluster's own ports and NodePorts everywhere, the
//!   edge's public ports (mail, DNS, the web) on the nodes that aren't the
//!   edge; and the edge's HTTPS open, so a probe that was offline doesn't
//!   pass. SSH (22) and the API (6443) aren't probed: from a mesh member
//!   they go through the bastion, which is let in. Each node's daemon says
//!   whether its SSH takes the internet instead (`uzcode.ai/ssh-from`,
//!   `open` or `locked`), and a node that says open, or nothing, fails it;
//!   `control_plane/closed` reads the API's state from the controllers.
//!   The staff port (8443, ADR-0001's `staff` zone) is probed closed on the
//!   edge nodes' own addresses; on their Floating IPs a mesh member goes
//!   through the bastion, which is let in, so each edge node's daemon says
//!   whether its firewall keeps the port to the bastions
//!   (`uzcode.ai/staff-from`), and one that says open, or nothing, fails
//!   it (#187).
//!   The internal sites' port (8444, ADR-0006) has to be closed on every
//!   node and on the edge's Floating IPs, where no bastion is in the way of
//!   the probe: an internal site is for the staff address, so this is
//!   what notices one that came out on the public ones.
//!
//! Variables (`-e` or the user config):
//!
//! * `forgejo_ssh_port`: git over SSH on the edge, open to the zones and
//!   the internet like 80 and 443.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::{
    API_LOCKED, Cluster, Node, SSH_FROM_ANNOTATION, STAFF_FROM_ANNOTATION, edge_nodes,
};
use crate::kube::probe::{self, UNTRUSTED};
use crate::kube::remote::kubectl_json;
use crate::kube::roles::control_plane::{answers, public_nodes};
use crate::kube::roles::envoy_gateway::{INTERNAL_PORT, NAMESPACE as EDGE_NAMESPACE, STAFF_PORT};
use crate::kube::var;
use crate::workspace::edge_ports;
use anyhow::{Result, bail};
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// The cluster's own ports nobody outside reaches on any node: etcd, k3s's
/// embedded registry, the API server behind k3s's, node-exporter (the
/// pod's, and an ingress node's own, #26), the kubelet and kube-proxy's
/// health port.
const NODE_PORTS: [u16; 8] = [
    2379,
    2380,
    5001,
    6444,
    9100,
    super::obs::HOST_METRICS_PORT,
    10250,
    10256,
];

/// What the edge serves the internet besides the web: mail and DNS. Open
/// on the edge's nodes only.
pub const EDGE_PUBLIC: [u16; 6] = [25, 53, 465, 587, 993, 995];

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, vars: &Vars) -> Result<()> {
    let edge = edge_ports(var(vars, "forgejo_ssh_port")?);
    let c = cluster.clone();
    plan.add(
        Task::new(
            "isolation/pods",
            "Check the untrusted zones' pods hold no token, host access or open network",
        )
        .tags(&["security"])
        .run(move |ctx| async move { pods(&ctx, &c).await }),
    );
    let c = cluster.clone();
    let e = edge.clone();
    plan.add(
        Task::new(
            "isolation/zones",
            "Probe the nodes from the untrusted zones, and find them closed",
        )
        .tags(&["security", "probe"])
        .run(move |ctx| async move { zones(&ctx, &c, &e).await }),
    );
    let c = cluster.clone();
    plan.add(
        Task::new(
            "isolation/internet",
            "Probe the nodes from here, the internet, and find them closed",
        )
        .tags(&["security", "probe"])
        .run(move |ctx| async move { internet(&ctx, &c, &edge).await }),
    );
    Ok(())
}

fn namespaces() -> Vec<&'static str> {
    UNTRUSTED.iter().map(|(_, ns)| *ns).collect()
}

async fn pods(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let (count, problems) = probe::audit(&cluster.context, &namespaces()).await?;
    if count == 0 {
        return Ok(Outcome::Skipped(format!(
            "no pods in {}",
            namespaces().join(" or ")
        )));
    }
    if !problems.is_empty() {
        bail!(
            "pods of an untrusted zone have a way to the nodes:\n- {}",
            problems.join("\n- ")
        );
    }
    ctx.note(&format!(
        "{count} pod(s) in {}: no token, nothing of the node, a NetworkPolicy around each",
        namespaces().join(" and ")
    ));
    Ok(Outcome::Ok)
}

async fn zones(ctx: &Ctx, cluster: &Cluster, edge: &[u16]) -> Result<Outcome> {
    let services = kubectl_json(&cluster.context, &["get", "services", "-A"]).await?;
    let mut problems = Vec::new();
    let mut probed = Vec::new();
    for (zone, ns) in UNTRUSTED {
        let mut found = probe::workload_image(&cluster.context, ns).await?;
        // CI jobs come and go: probe with the image they run in.
        if found.is_none() && ns == crate::ci::NAMESPACE {
            found = crate::ci::probe_image(&cluster.context).await?;
        }
        let Some((image, pulls)) = found else {
            ctx.note(&format!("nothing runs in {ns} to probe with"));
            continue;
        };
        let reports = probe::probe_zone(
            &cluster.context,
            ns,
            zone,
            &cluster.nodes,
            &services,
            edge,
            &image,
            &pulls,
        )
        .await?;
        for r in reports {
            ctx.note(&format!("from {}: {} probe(s)", r.from, r.probed));
            probed.push(r.from.clone());
            problems.extend(
                r.problems
                    .into_iter()
                    .map(|p| format!("from {}: {p}", r.from)),
            );
        }
    }
    if probed.is_empty() {
        return Ok(Outcome::Skipped(
            "nothing runs in the untrusted zones".into(),
        ));
    }
    if !problems.is_empty() {
        bail!(
            "an untrusted zone isn't kept away from the nodes:\n- {}",
            problems.join("\n- ")
        );
    }
    ctx.note(
        "the untrusted zones reach the internet and the edge, and no node, Service or metadata",
    );
    Ok(Outcome::Ok)
}

/// The ports a node should keep from the internet: [`NODE_PORTS`],
/// `node_ports`, the staff port and the internal sites' everywhere; the
/// edge's public ones too, but on the edge.
fn closed_ports(on_edge: bool, node_ports: &BTreeSet<u16>, edge: &[u16]) -> Vec<u16> {
    let mut ports: BTreeSet<u16> = NODE_PORTS
        .into_iter()
        .chain(node_ports.iter().copied())
        .chain([STAFF_PORT, INTERNAL_PORT])
        .collect();
    if !on_edge {
        ports.extend(EDGE_PUBLIC);
        ports.extend(edge.iter().filter(|p| **p != 22));
    }
    ports.into_iter().collect()
}

/// The Floating IPs the edge answers on: those its Services take
/// themselves (`externalIPs`), which no node reports as its own.
fn floating_ips(services: &Value) -> BTreeSet<IpAddr> {
    services["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["metadata"]["namespace"] == EDGE_NAMESPACE)
        .flat_map(|s| s["spec"]["externalIPs"].as_array().into_iter().flatten())
        .filter_map(|ip| ip.as_str()?.parse().ok())
        .collect()
}

/// An address and port to try from here.
struct Probe {
    /// Whose it is: a node's name, or the edge's.
    name: String,
    at: SocketAddr,
    /// Whether it has to answer, rather than be closed.
    open: bool,
}

impl Probe {
    /// What's wrong when it `answers`, or doesn't.
    fn problem(&self, answers: bool) -> Option<String> {
        let Probe { name, at, open } = self;
        match (answers, *open) {
            (true, false) if at.port() == INTERNAL_PORT => Some(format!(
                "{name}: {at} answers the internet, and {INTERNAL_PORT} is the internal sites' \
                 port. What should keep it closed: the Envoys' Service doesn't have it on a \
                 public address (an internal site answers on the staff address only), and the \
                 ingress nodes' firewall lets only the bastions in there (ADR-0006)"
            )),
            (true, false) => Some(format!("{name}: {at} answers the internet")),
            (false, true) => Some(format!(
                "{name}: the edge ({at}) doesn't answer from here, so nothing closed proves much"
            )),
            _ => None,
        }
    }
}

/// Tries every one of `probes` with `answers`, and says what's wrong.
async fn problems<F>(probes: Vec<Probe>, answers: impl Fn(SocketAddr) -> F) -> Result<Vec<String>>
where
    F: Future<Output = bool> + Send + 'static,
{
    let mut tries = tokio::task::JoinSet::new();
    for probe in probes {
        let answer = answers(probe.at);
        tries.spawn(async move { probe.problem(answer.await) });
    }
    let mut found = Vec::new();
    while let Some(problem) = tries.join_next().await {
        found.extend(problem?);
    }
    found.sort();
    Ok(found)
}

async fn internet(ctx: &Ctx, cluster: &Arc<Cluster>, edge: &[u16]) -> Result<Outcome> {
    let services = kubectl_json(&cluster.context, &["get", "services", "-A"]).await?;
    let node_ports: BTreeSet<u16> = probe::node_ports(&services).into_keys().collect();
    // The edge's HTTPS has to answer, or a probe that found everything
    // closed may only have been offline.
    let has_edge = services["items"].as_array().into_iter().flatten().any(|s| {
        s["metadata"]["namespace"] == EDGE_NAMESPACE && s["spec"]["type"] == "LoadBalancer"
    });
    let on_edge: BTreeSet<String> = edge_nodes(&cluster.nodes)
        .iter()
        .map(|n| n.name.clone())
        .collect();

    let mut probes = Vec::new();
    let mut unprobed = Vec::new();
    for (name, addrs) in public_nodes(ctx, cluster).await? {
        if addrs.is_empty() {
            unprobed.push(name.clone());
        }
        let edge_node = on_edge.contains(&name);
        let ports = closed_ports(edge_node, &node_ports, edge);
        for addr in addrs {
            let expect_open = (has_edge && edge_node && addr.is_ipv4()).then_some(443);
            for (port, open) in ports
                .iter()
                .map(|p| (*p, false))
                .chain(expect_open.map(|p| (p, true)))
            {
                probes.push(Probe {
                    name: name.clone(),
                    at: SocketAddr::new(addr, port),
                    open,
                });
            }
        }
    }
    // The other ports of theirs are the edge's public ones, or go through
    // the bastion from a mesh member (the staff port).
    for addr in floating_ips(&services) {
        probes.push(Probe {
            name: "the edge's Floating IP".into(),
            at: SocketAddr::new(addr, INTERNAL_PORT),
            open: false,
        });
    }
    let probed = probes.len();
    let mut answered = problems(probes, answers).await?;
    answered.extend(ssh_problems(&cluster.nodes));
    if has_edge {
        answered.extend(staff_problems(&edge_nodes(&cluster.nodes)));
    }
    ctx.note(&format!(
        "{probed} address:port(s) probed from here; SSH (22) and the API (6443) go \
         through the bastion from a mesh member, so they aren't: SSH of {} node(s) \
         by what their daemons say",
        cluster.nodes.len()
    ));
    if !unprobed.is_empty() {
        ctx.note(&format!(
            "warning: no public address known for {}, not probed",
            unprobed.join(", ")
        ));
    }
    if !answered.is_empty() {
        bail!(
            "the nodes aren't shown closed to the internet:\n- {}",
            answered.join("\n- ")
        );
    }
    ctx.note(&format!(
        "only the edge answers the internet, on its public ports; its staff port \
         ({STAFF_PORT}) takes the bastions only, and the internal sites' ({INTERNAL_PORT}) \
         is closed on every node and Floating IP"
    ));
    Ok(Outcome::Ok)
}

/// The edge nodes whose firewall doesn't keep the staff port to the
/// bastions, by what their daemons note.
fn staff_problems(edge: &[&Node]) -> Vec<String> {
    edge.iter()
        .filter_map(|n| match n.annotations.get(STAFF_FROM_ANNOTATION) {
            Some(state) if state == API_LOCKED => None,
            Some(_) => Some(format!(
                "{}: its staff port ({STAFF_PORT}) takes the internet at its firewall \
                 (Envoy alone turns it away); its firewall off, or the Envoys' Service \
                 without the bastions (`uz kube sync -t envoy_gateway`)",
                n.name
            )),
            None => Some(format!(
                "{}: its daemon doesn't say whether its staff port ({STAFF_PORT}) is \
                 locked; `uz daemon install {0}` brings one that does",
                n.name
            )),
        })
        .collect()
}

/// The nodes whose SSH isn't locked, by what their daemons note.
fn ssh_problems(nodes: &[Node]) -> Vec<String> {
    nodes
        .iter()
        .filter_map(|n| match n.annotations.get(SSH_FROM_ANNOTATION) {
            Some(state) if state == API_LOCKED => None,
            Some(_) => Some(format!(
                "{}: its SSH answers the internet; `uz net firewall ssh-from {0} BASTION` \
                 or `uz net mesh apply` (and its firewall on)",
                n.name
            )),
            None => Some(format!(
                "{}: its daemon doesn't say whether its SSH is locked; \
                 `uz daemon install {0}` brings one that does",
                n.name
            )),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_edge_keeps_its_public_ports_and_nothing_else() {
        let node_ports: BTreeSet<u16> = [30137, 32442].into();
        let edge = closed_ports(true, &node_ports, &[80, 443, 2222]);
        for p in [2379, 10250, 9100, 30137, 32442, 8443, 8444] {
            assert!(edge.contains(&p), "{p}");
        }
        for p in [25, 53, 80, 443, 465, 587, 993, 995, 2222] {
            assert!(!edge.contains(&p), "{p}");
        }
        let other = closed_ports(false, &node_ports, &[80, 443, 2222]);
        for p in [
            25, 53, 80, 443, 465, 587, 993, 995, 2222, 10250, 30137, 8444,
        ] {
            assert!(other.contains(&p), "{p}");
        }
        // Never 22 or 6443: those go through the bastion from here.
        let other = closed_ports(false, &node_ports, &[80, 443, 22]);
        assert!(!other.contains(&22) && !other.contains(&6443));
    }

    #[tokio::test]
    async fn an_open_internal_port_fails_and_says_what_should_keep_it_closed() {
        let probes = |on_edge: bool| -> Vec<Probe> {
            closed_ports(on_edge, &BTreeSet::new(), &[80, 443])
                .into_iter()
                .map(|port| Probe {
                    name: if on_edge { "ingress-a" } else { "worker-1" }.into(),
                    at: SocketAddr::new("192.0.2.1".parse().unwrap(), port),
                    open: false,
                })
                .collect()
        };
        for on_edge in [true, false] {
            let found = problems(probes(on_edge), |_| async { false }).await;
            assert!(found.unwrap().is_empty());
            let found = problems(probes(on_edge), |at| async move { at.port() == 8444 }).await;
            let found = found.unwrap();
            assert_eq!(found.len(), 1, "{found:?}");
            for part in [
                "192.0.2.1:8444 answers the internet",
                "the internal sites' port",
                "the Envoys' Service",
                "the ingress nodes' firewall",
                "ADR-0006",
            ] {
                assert!(found[0].contains(part), "{part}: {found:?}");
            }
        }
        // Another port that's open is a problem as before, without that.
        let found = problems(probes(true), |at| async move { at.port() == 10250 }).await;
        assert_eq!(
            found.unwrap(),
            ["ingress-a: 192.0.2.1:10250 answers the internet"]
        );
    }

    #[tokio::test]
    async fn an_edge_that_should_answer_and_does_not_is_a_problem() {
        let edge = || {
            vec![Probe {
                name: "ingress-a".into(),
                at: "192.0.2.1:443".parse().unwrap(),
                open: true,
            }]
        };
        assert!(
            problems(edge(), |_| async { true })
                .await
                .unwrap()
                .is_empty()
        );
        let found = problems(edge(), |_| async { false }).await.unwrap();
        assert!(found[0].contains("doesn't answer from here"), "{found:?}");
    }

    #[test]
    fn the_edges_floating_ips_are_its_services_own() {
        let services = serde_json::json!({"items": [
            {"metadata": {"namespace": EDGE_NAMESPACE, "name": "envoy-uzcode"},
             "spec": {"externalIPs": ["192.0.2.10", "192.0.2.11"]}},
            {"metadata": {"namespace": EDGE_NAMESPACE, "name": "envoy-gateway"}, "spec": {}},
            {"metadata": {"namespace": "app", "name": "app"},
             "spec": {"externalIPs": ["192.0.2.12"]}},
        ]});
        let ips: Vec<String> = floating_ips(&services)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(ips, ["192.0.2.10", "192.0.2.11"]);
    }

    #[test]
    fn a_node_whose_ssh_is_open_or_unknown_is_a_problem() {
        let node = |name: &str, ssh: Option<&str>| {
            let mut n = Node {
                name: name.into(),
                ..Node::default()
            };
            if let Some(state) = ssh {
                n.annotations
                    .insert(SSH_FROM_ANNOTATION.into(), state.into());
            }
            n
        };
        let nodes = [
            node("cp-1", Some("locked")),
            node("worker-1", Some("open")),
            node("worker-2", None),
        ];
        let problems = ssh_problems(&nodes);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].starts_with("worker-1:") && problems[0].contains("ssh-from worker-1"));
        assert!(problems[1].starts_with("worker-2:") && problems[1].contains("doesn't say"));
    }

    #[test]
    fn an_edge_node_whose_staff_port_is_open_or_unknown_is_a_problem() {
        let node = |name: &str, staff: Option<&str>| {
            let mut n = Node {
                name: name.into(),
                ..Node::default()
            };
            if let Some(state) = staff {
                n.annotations
                    .insert(STAFF_FROM_ANNOTATION.into(), state.into());
            }
            n
        };
        let nodes = [
            node("ingress-a", Some("locked")),
            node("ingress-b", Some("open")),
            node("ingress-c", None),
        ];
        let problems = staff_problems(&nodes.iter().collect::<Vec<_>>());
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].starts_with("ingress-b:") && problems[0].contains("8443"));
        assert!(problems[1].starts_with("ingress-c:") && problems[1].contains("doesn't say"));
    }
}
