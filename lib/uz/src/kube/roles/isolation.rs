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
use crate::kube::roles::envoy_gateway::{NAMESPACE as EDGE_NAMESPACE, STAFF_PORT};
use crate::kube::var;
use crate::workspace::edge_ports;
use anyhow::{Result, bail};
use std::collections::BTreeSet;
use std::net::SocketAddr;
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
/// `node_ports` and the staff port everywhere; the edge's public ones too,
/// but on the edge.
fn closed_ports(on_edge: bool, node_ports: &BTreeSet<u16>, edge: &[u16]) -> Vec<u16> {
    let mut ports: BTreeSet<u16> = NODE_PORTS
        .into_iter()
        .chain(node_ports.iter().copied())
        .chain([STAFF_PORT])
        .collect();
    if !on_edge {
        ports.extend(EDGE_PUBLIC);
        ports.extend(edge.iter().filter(|p| **p != 22));
    }
    ports.into_iter().collect()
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

    let mut probes = tokio::task::JoinSet::new();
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
                let name = name.clone();
                let at = SocketAddr::new(addr, port);
                probes.spawn(async move { (name, at, open, answers(at).await) });
            }
        }
    }
    let mut answered = Vec::new();
    let mut probed = 0;
    while let Some(probe) = probes.join_next().await {
        let (name, at, expected, open) = probe?;
        probed += 1;
        if open && !expected {
            answered.push(format!("{name}: {at} answers the internet"));
        } else if expected && !open {
            answered.push(format!(
                "{name}: the edge ({at}) doesn't answer from here, so nothing closed proves much"
            ));
        }
    }
    answered.sort();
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
         ({STAFF_PORT}) takes the bastions only"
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
        for p in [2379, 10250, 9100, 30137, 32442, 8443] {
            assert!(edge.contains(&p), "{p}");
        }
        for p in [25, 53, 80, 443, 465, 587, 993, 995, 2222] {
            assert!(!edge.contains(&p), "{p}");
        }
        let other = closed_ports(false, &node_ports, &[80, 443, 2222]);
        for p in [25, 53, 80, 443, 465, 587, 993, 995, 2222, 10250, 30137] {
            assert!(other.contains(&p), "{p}");
        }
        // Never 22 or 6443: those go through the bastion from here.
        let other = closed_ports(false, &node_ports, &[80, 443, 22]);
        assert!(!other.contains(&22) && !other.contains(&6443));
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
