// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `netpol`: no pod takes a connection it doesn't need (#24, milestone "No
//! pod holds more than it needs"). A pod broken into, anywhere in the
//! cluster, then reaches no role's pods but through the edge.
//!
//! Every role's namespace ([`CHECKED`]) has [`deny`], a NetworkPolicy that
//! selects every pod there and lets nothing in, and the role adds what its
//! pods do take, each as a policy of its own ([`allow`]):
//!
//! * the backends ([`BEHIND_THE_EDGE`]): the Envoys, their own namespace,
//!   and the namespaces each names (RustFS: `rustfs_clients`, and obs's
//!   VictoriaMetrics on its gate's port; mail: clusterlean's contact form,
//!   on its gate's port, [`mesh`](super::mesh); the Envoys only on the
//!   gates' doors where a namespace has them); the databases
//!   the CloudNativePG operator ([`envoy_gateway::edge_policies`]);
//! * `obs`: its own pods, vl-collector writing to VictoriaLogs, and the
//!   API server's proxy on the stores' and vmalert's ports, from the
//!   controllers' addresses on the pod network ([`control_plane`]), and
//!   the nodes' hosts writing to VictoriaLogs ([`hosts`]): the edge's own
//!   logs (#25) and every node's Falco events (#31);
//!   `obs-agents` takes nothing (node-exporter is on the host's network,
//!   which no NetworkPolicy covers);
//! * `envoy-gateway-system`: the Envoys from anyone (they are the edge),
//!   the controller from the Envoys (xDS) and VictoriaMetrics;
//! * `cert-manager`, `cnpg-system`, `uz-autoscaler`: their webhooks, and
//!   VictoriaMetrics on the ports it scrapes ([`scraper`]);
//! * `ci`, `ci-system` and `workspace` take nothing (their own policies,
//!   from `uz ci` and `uz ws`).
//!
//! The webhooks ([`OPEN`]) take anyone on their port: the API server calls
//! them from whichever controller it runs on, and a controller the
//! autoscaler just replaced isn't in a policy until the next sync, while a
//! webhook that fails closed would stop every write it checks. They only
//! answer admission reviews. The kubelets' probes come from the pod's own
//! node, which kube-router always lets in.
//!
//! Going out (#188), the namespaces whose pods need no API server
//! ([`EGRESS_HELD`], none on [`tokens::MAY_MOUNT`]) have [`egress`]: DNS,
//! their own pods, the gates of the Services they call through the mesh
//! ([`callers`]: clusterlean's contact form to Stalwart), the edge from
//! inside (a public name of the cluster's own resolves to the edge, and
//! kube-proxy sends it on to an Envoy: Forgejo's mail and OIDC go that
//! way), and the internet but the cluster's ranges, every node's address
//! and the metadata address (Stalwart's mail out and its resolver,
//! Forgejo's mirrors and webhooks): kube-router has no FQDN rules, so
//! that is as close as it gets, as the workspaces have it. A pod broken
//! into there reaches no kubelet, node-exporter, API server or pod of a
//! namespace of your own. A node the autoscaler adds since the last sync
//! isn't among the addresses held back until the next one. The
//! namespaces on `MAY_MOUNT` keep their egress open until they can be
//! let at the API server with the controllers' addresses kept current
//! (#217); the untrusted zones' pods hold theirs themselves (`uz ws`,
//! `uz ci`). While Traefik runs, egress stays open: the edge from inside
//! is then ServiceLB's pods in kube-system.
//!
//! The backends keep their namespace open while Traefik still runs: its
//! pods and ServiceLB's reach them from kube-system
//! ([`envoy_gateway::guarded`]). kube-system is k3s's: a hardened cluster's
//! daemon brings its policies (`uz_daemon::kube::hardening_manifest`).
//!
//! * `netpol/cert-manager`: cert-manager's policies, once it is there (it
//!   comes from `lib/infra/k8s/cert-manager/install.sh`, not a role).
//! * `netpol/check`: every namespace in [`CHECKED`] that exists denies by
//!   default. It changes nothing; namespaces of your own that take
//!   connections from every pod are named in a note.
//! * `netpol/probe`: a pod in `default`, as anything broken into would be,
//!   tries every port of every pod in those namespaces and finds them
//!   closed, but the Envoys and [`OPEN`]'s, which it finds open. The pod is
//!   gone when it's done, under `--check` too.
//! * `netpol/egress`: [`egress`] in each of [`EGRESS_HELD`] that exists,
//!   with the nodes' addresses as they are now.
//! * `netpol/egress-probe`: a pod in each of those namespaces, held like
//!   its pods, tries what [`isolation`]'s probe tries from the untrusted
//!   zones (every node's own ports and NodePorts, the metadata address,
//!   every other namespace's Services) and finds it closed, and the
//!   internet, the edge and its mesh callees open ([`egress_targets`]).
//!   Its pods are gone when it's done, under `--check` too.
//!
//! k3s enforces NetworkPolicy with kube-router, which logs no drops: a
//! missing rule fails quietly, and `netpol/probe` is how one shows. It
//! also takes a few seconds to count a new pod among the peers a rule
//! lets in, so a pod's first connections right after it starts may be
//! dropped: our workloads retry, a one-off test should wait a moment.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::{Cluster, Node};
use crate::kube::probe::{self, Target};
use crate::kube::roles::envoy_gateway::{self, CLASS, OWNING_CLASS};
use crate::kube::roles::static_site::{self, Found};
use crate::kube::roles::{clusterlean, isolation, mesh, obs, tokens};
use crate::kube::{apply, get_json, kubectl, restricted_container, restricted_pod, var};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

/// The name of [`deny`].
pub const DENY: &str = "deny-by-default";

/// The label every namespace carries with its name.
const NAMESPACE_KEY: &str = "kubernetes.io/metadata.name";

/// The namespaces the roles keep closed by default, and who does.
pub const CHECKED: [(&str, &str); 19] = [
    ("cert-manager", "netpol/cert-manager"),
    ("envoy-gateway-system", "envoy_gateway"),
    ("cnpg-system", "cnpg"),
    ("console", "console"),
    ("iam", "iam"),
    ("clusterlean", "clusterlean"),
    ("vaultwarden", "vaultwarden"),
    ("vault-sync", "vault_sync"),
    ("forgejo", "forgejo"),
    ("registry", "registry"),
    ("rustfs", "rustfs"),
    ("mail", "mail"),
    ("dns", "dns"),
    ("obs", "obs"),
    ("obs-agents", "obs"),
    ("uz-autoscaler", "autoscaler"),
    ("ci", "uz ci"),
    ("ci-system", "uz ci"),
    ("workspace", "uz ws"),
];

/// The backends behind the edge: open while Traefik runs.
pub const BEHIND_THE_EDGE: [&str; 9] = [
    "console",
    "iam",
    "clusterlean",
    "vaultwarden",
    "forgejo",
    "registry",
    "rustfs",
    "mail",
    "dns",
];

/// Something every pod reaches in a role's namespace, on purpose.
#[derive(Debug, Clone, Copy)]
pub struct Open {
    pub namespace: &'static str,
    /// The policy's name.
    pub name: &'static str,
    /// A label of the pods, `(key, value)`.
    pub pods: (&'static str, &'static str),
    /// The port; `None` for every port.
    pub port: Option<u16>,
    pub why: &'static str,
}

/// What every pod reaches in the roles' namespaces, on purpose.
pub const OPEN: [Open; 4] = [
    Open {
        namespace: envoy_gateway::NAMESPACE,
        name: "to-the-envoys",
        pods: (OWNING_CLASS, CLASS),
        port: None,
        why: "the Envoys: the edge, which the internet and every pod reach",
    },
    Open {
        namespace: envoy_gateway::NAMESPACE,
        name: "to-the-webhook",
        pods: ("control-plane", "envoy-gateway"),
        port: Some(9443),
        why: "the Envoy Gateway controller's webhook, which the API server calls",
    },
    Open {
        namespace: "cert-manager",
        name: "to-the-webhook",
        pods: ("app.kubernetes.io/component", "webhook"),
        port: Some(10250),
        why: "cert-manager's webhook, which the API server calls",
    },
    Open {
        namespace: "cnpg-system",
        name: "to-the-webhook",
        pods: ("app.kubernetes.io/name", "cloudnative-pg"),
        port: Some(9443),
        why: "the CloudNativePG operator's webhook, which the API server calls",
    },
];

/// The policy that selects every pod in `namespace` and lets nothing in:
/// what the namespace takes is what the other policies there let in.
pub fn deny(namespace: &str) -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": DENY, "namespace": namespace},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress"]},
    })
}

/// Who a policy of [`allow`] lets in.
#[derive(Debug, Clone)]
pub enum Peers {
    /// Every pod, and anything outside the cluster.
    Anyone,
    /// Only these (`from` entries). None lets nothing in, never everyone.
    Only(Vec<Value>),
}

/// The policy `name` in `namespace`: the pods with the labels `pods`
/// (`{}`: all of them) take `from` on the TCP `ports` (none: every port).
pub fn allow(namespace: &str, name: &str, pods: Value, from: Peers, ports: &[u16]) -> Value {
    let mut rule = json!({});
    if !ports.is_empty() {
        rule["ports"] = ports
            .iter()
            .map(|p| json!({"port": p, "protocol": "TCP"}))
            .collect();
    }
    let ingress = match from {
        Peers::Anyone => vec![rule],
        // An empty `from` would let in everyone.
        Peers::Only(peers) if peers.is_empty() => vec![],
        Peers::Only(peers) => {
            rule["from"] = json!(peers);
            vec![rule]
        }
    };
    // Every pod as the API server keeps it, so a diff finds nothing.
    let selector = match pods.as_object() {
        Some(labels) if !labels.is_empty() => json!({"matchLabels": pods}),
        _ => json!({}),
    };
    let mut policy = json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"podSelector": selector, "policyTypes": ["Ingress"]},
    });
    // No rule at all lets nothing in; the API server drops an empty list.
    if !ingress.is_empty() {
        policy["spec"]["ingress"] = json!(ingress);
    }
    policy
}

/// Every pod of `namespace`.
pub fn namespace(namespace: &str) -> Value {
    json!({"namespaceSelector": {"matchLabels": {NAMESPACE_KEY: namespace}}})
}

/// The pods with the labels `pods` in `namespace`.
pub fn pods_in(namespace: &str, pods: Value) -> Value {
    json!({
        "namespaceSelector": {"matchLabels": {NAMESPACE_KEY: namespace}},
        "podSelector": {"matchLabels": pods},
    })
}

/// The pods of the policy's own namespace.
pub fn own_namespace() -> Value {
    json!({"podSelector": {}})
}

/// VictoriaMetrics, which scrapes what carries `prometheus.io/scrape`.
pub fn scraper() -> Value {
    pods_in(obs::NAMESPACE, obs::metrics_labels())
}

/// The policy `scraped` in `namespace`: VictoriaMetrics reaches every pod
/// there on `ports`.
pub fn scraped(namespace: &str, ports: &[u16]) -> Value {
    allow(
        namespace,
        "from-the-scraper",
        json!({}),
        Peers::Only(vec![scraper()]),
        ports,
    )
}

/// The controllers' own addresses on the pod network (the first of each
/// one's pod range, flannel's), which the API server's proxy to a pod
/// comes from. A controller added since is in from the next sync on.
pub fn control_plane(nodes: &[Node]) -> Vec<Value> {
    pod_network_addresses(nodes.iter().filter(|n| n.control_plane))
}

/// Every node's own address on the pod network, where its host's
/// connections to a pod on another node come from (kube-router lets a
/// pod's own node in anyway): the daemon ships the edge's logs (#25) and
/// every node's Falco events (#31) from there. A node added since is in
/// from the next sync on; until then its daemon holds its place.
pub fn hosts(nodes: &[Node]) -> Vec<Value> {
    pod_network_addresses(nodes.iter())
}

/// The first address of each node's pod range, flannel's own.
fn pod_network_addresses<'a>(nodes: impl Iterator<Item = &'a Node>) -> Vec<Value> {
    let mut found: Vec<String> = nodes
        .flat_map(|n| n.pod_cidrs.iter())
        .filter_map(|c| {
            let ip: IpAddr = c.split('/').next()?.parse().ok()?;
            Some(match ip {
                IpAddr::V4(ip) => format!("{ip}/32"),
                IpAddr::V6(ip) => format!("{ip}/128"),
            })
        })
        .collect();
    found.sort();
    found.dedup();
    found
        .into_iter()
        .map(|cidr| json!({"ipBlock": {"cidr": cidr}}))
        .collect()
}

/// The roles' namespaces whose pods go out only where they need to
/// ([`egress`], #188): every one in [`CHECKED`] that has no pod on
/// [`tokens::MAY_MOUNT`] and isn't an untrusted zone's.
pub const EGRESS_HELD: [&str; 7] = [
    "clusterlean",
    "vaultwarden",
    "forgejo",
    "registry",
    "rustfs",
    "mail",
    "dns",
];

/// The name of [`egress`].
pub const EGRESS: &str = "egress";

/// Every caller of the mesh's gates ([`mesh::Caller`]).
pub fn callers() -> Vec<mesh::Caller<'static>> {
    vec![
        clusterlean::caller(),
        obs::alerts_caller(),
        obs::dashboards_caller(),
    ]
}

/// The Services, `(namespace, name)`, the pods of `ns` call through the
/// mesh, on its port ([`mesh::PORT`]).
pub fn callees(ns: &str) -> Vec<(&'static str, &'static str)> {
    callers()
        .into_iter()
        .filter(|c| c.namespace == ns)
        .flat_map(|c| c.callees.into_iter().map(|e| (e.namespace, e.name)))
        .collect()
}

/// What the roles' pods reach on the edge from inside, `(TCP, UDP)`: the
/// web, git over SSH on `forgejo_ssh`, and the edge's mail and DNS ports
/// (Forgejo sends its mail to the mail name's 465, Stalwart's resolver
/// asks the cluster's own name servers).
pub fn edge_ports(forgejo_ssh: Option<u16>) -> (Vec<u16>, Vec<u16>) {
    let mut tcp = crate::workspace::edge_ports(forgejo_ssh);
    tcp.extend(isolation::EDGE_PUBLIC);
    tcp.sort_unstable();
    tcp.dedup();
    (tcp, vec![53])
}

/// The policy that holds what the pods of `ns` (one of [`EGRESS_HELD`])
/// reach: DNS, the internet but the cluster, `nodes` and the metadata
/// address, the edge on `edge_tcp` and `edge_udp` (at the Envoys and the
/// edge's nodes), its own pods, and its [`callees`]' namespaces on the
/// mesh's port. It says nothing on what comes in.
pub fn egress(ns: &str, nodes: &[Node], edge_tcp: &[u16], edge_udp: &[u16]) -> Value {
    let mut policy = crate::workspace::egress_policy(ns, EGRESS, nodes, edge_tcp, edge_udp);
    let callees: BTreeSet<&str> = callees(ns).into_iter().map(|(n, _)| n).collect();
    if let Some(rules) = policy["spec"]["egress"].as_array_mut() {
        rules.push(json!({"to": [own_namespace()]}));
        if !callees.is_empty() {
            rules.push(json!({
                "to": callees.iter().map(|n| namespace(n)).collect::<Vec<_>>(),
                "ports": [{"port": mesh::PORT, "protocol": "TCP"}],
            }));
        }
    }
    policy
}

/// What the egress probe from `ns` tries ([`probe::targets`], the untrusted
/// zones' probe, with the edge's `edge_tcp`): every node's own ports and
/// NodePorts, the metadata address and every other namespace's Services,
/// to be closed, but its [`callees`]' gates; the internet and the edge, to
/// be open. Its own namespace's Services aren't tried: it reaches them,
/// and whether they answer is theirs to say. Nor are the Envoys'
/// NodePorts for `edge_tcp`: on the probe's own node kube-proxy sends them
/// on to an Envoy, on a port the namespace reaches anyway (the edge), and
/// elsewhere they're closed.
pub fn egress_targets(ns: &str, nodes: &[Node], services: &Value, edge_tcp: &[u16]) -> Vec<Target> {
    let callees = callees(ns);
    let mut by_address = BTreeMap::new();
    let mut edge_node_ports = BTreeSet::new();
    for s in services["items"].as_array().into_iter().flatten() {
        let ip = s["spec"]["clusterIP"].as_str().unwrap_or_default();
        let service = (
            s["metadata"]["namespace"].as_str().unwrap_or_default(),
            s["metadata"]["name"].as_str().unwrap_or_default(),
        );
        for p in s["spec"]["ports"].as_array().into_iter().flatten() {
            let number = |key: &str| p[key].as_u64().and_then(|n| u16::try_from(n).ok());
            let Some(port) = number("port") else {
                continue;
            };
            by_address.insert((ip.to_string(), port), service);
            if service.0 == envoy_gateway::NAMESPACE && edge_tcp.contains(&port) {
                edge_node_ports.extend(number("nodePort"));
            }
        }
    }
    let mut out = probe::targets(nodes, services, edge_tcp);
    out.retain(|t| !edge_node_ports.contains(&t.port));
    out.retain_mut(|t| match by_address.get(&(t.host.clone(), t.port)) {
        Some((n, _)) if *n == ns => false,
        Some(service) => {
            t.open = t.port == mesh::PORT && callees.contains(service);
            true
        }
        None => true,
    });
    out
}

/// The policies that let everyone at [`OPEN`]'s ports in `namespace`.
pub fn open(namespace: &str) -> Vec<Value> {
    OPEN.iter()
        .filter(|o| o.namespace == namespace)
        .map(|o| {
            let ports: Vec<u16> = o.port.into_iter().collect();
            let (key, value) = o.pods;
            allow(
                o.namespace,
                o.name,
                json!({key: value}),
                Peers::Anyone,
                &ports,
            )
        })
        .collect()
}

/// cert-manager's policies: its webhook to anyone, its metrics to
/// VictoriaMetrics, and nothing else.
pub fn cert_manager() -> Value {
    let ns = "cert-manager";
    let mut items = vec![deny(ns)];
    items.extend(open(ns));
    items.push(scraped(ns, &[9402]));
    json!({"apiVersion": "v1", "kind": "List", "items": items})
}

/// The NetworkPolicies in `manifest` (a List or one object).
fn policies(manifest: &Value) -> Vec<&Value> {
    match manifest["items"].as_array() {
        Some(items) => items.iter().collect(),
        None => vec![manifest],
    }
    .into_iter()
    .filter(|o| o["kind"] == "NetworkPolicy")
    .collect()
}

/// The policy `name` in `namespace` in `manifest`, for the roles' tests.
pub fn find<'a>(manifest: &'a Value, namespace: &str, name: &str) -> Option<&'a Value> {
    policies(manifest)
        .into_iter()
        .find(|p| p["metadata"]["namespace"] == namespace && p["metadata"]["name"] == name)
}

/// Whether `policy` selects every pod of its namespace for ingress: with
/// it, a pod there takes only what some policy lets in.
pub fn isolates(policy: &Value) -> bool {
    let selector = &policy["spec"]["podSelector"];
    let everyone = ["matchLabels", "matchExpressions"].iter().all(|k| {
        selector[k].is_null()
            || selector[k].as_object().is_some_and(|o| o.is_empty())
            || selector[k].as_array().is_some_and(|a| a.is_empty())
    });
    let types = &policy["spec"]["policyTypes"];
    // Without policyTypes, Ingress is always one.
    everyone
        && (types.is_null()
            || types
                .as_array()
                .is_some_and(|t| t.contains(&json!("Ingress"))))
}

/// What's wrong with a role's `manifest` for `namespaces`: one without
/// [`deny`], or a policy that lets everyone in that isn't [`OPEN`]'s. For
/// the roles' tests.
pub fn problems(manifest: &Value, namespaces: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for ns in namespaces {
        match find(manifest, ns, DENY) {
            None => found.push(format!("{ns} has no {DENY} NetworkPolicy")),
            Some(p) if !isolates(p) || !p["spec"]["ingress"].is_null() => {
                found.push(format!("{ns}'s {DENY} lets something in"))
            }
            Some(_) => {}
        }
    }
    let opened: BTreeSet<String> = OPEN
        .iter()
        .flat_map(|o| open(o.namespace))
        .map(|p| policy_id(&p))
        .collect();
    for p in policies(manifest) {
        let to_anyone = p["spec"]["ingress"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|r| r["from"].is_null() || r["from"].as_array().is_some_and(|f| f.is_empty()));
        if to_anyone && !opened.contains(&policy_id(p)) {
            found.push(format!(
                "{} lets everyone in, and isn't on netpol::OPEN",
                policy_id(p)
            ));
        }
    }
    found
}

fn policy_id(p: &Value) -> String {
    format!(
        "{}/{}",
        p["metadata"]["namespace"].as_str().unwrap_or_default(),
        p["metadata"]["name"].as_str().unwrap_or_default()
    )
}

#[derive(Debug, Default)]
pub struct Findings {
    pub notes: Vec<String>,
    pub problems: Vec<String>,
}

/// The namespaces k3s brings, which `check` leaves to k3s.
pub(super) const K3S_NAMESPACES: [&str; 4] =
    ["kube-system", "kube-public", "kube-node-lease", "default"];

/// What [`check`] finds: which namespaces deny by default.
pub fn findings(namespaces: &Value, netpols: &Value, traefik: bool) -> Findings {
    let mut found = Findings::default();
    let isolated: BTreeSet<&str> = netpols["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| isolates(p))
        .filter_map(|p| p["metadata"]["namespace"].as_str())
        .collect();
    let mut closed = Vec::new();
    let mut open_elsewhere = Vec::new();
    let names = namespaces["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| Some((n["metadata"]["name"].as_str()?, static_site::labelled(n))));
    for (ns, site) in names {
        let checked = CHECKED
            .iter()
            .find(|(n, _)| *n == ns)
            .map(|(_, by)| *by)
            .or(site.then_some("static_site"));
        match checked {
            _ if isolated.contains(ns) => closed.push(ns),
            Some(_) if traefik && (site || BEHIND_THE_EDGE.contains(&ns)) => found.notes.push(format!(
                "{ns} is open while Traefik runs: its pods and ServiceLB's reach the backends"
            )),
            Some(by) => found.problems.push(format!(
                "{ns} takes connections from every pod: no NetworkPolicy denies by default ({by} sets it)"
            )),
            None if K3S_NAMESPACES.contains(&ns) => {}
            None => open_elsewhere.push(ns),
        }
    }
    found.notes.push(format!(
        "{} namespace(s) deny by default: {}",
        closed.len(),
        closed.join(", ")
    ));
    if !open_elsewhere.is_empty() {
        found.notes.push(format!(
            "outside the roles' namespaces, open to every pod: {}",
            open_elsewhere.join(", ")
        ));
    }
    found
}

/// Whether `pod`'s labels have `key`=`value`.
fn labelled(pod: &Value, key: &str, value: &str) -> bool {
    pod["metadata"]["labels"][key] == value
}

/// What the probe from `default` tries: every TCP port of every running
/// pod in [`CHECKED`]'s namespaces and the static `sites`', to be closed,
/// but [`OPEN`]'s, to be open. Pods on the host's network are the node's, which no policy
/// covers; so are the backends while Traefik runs.
pub fn targets(pods: &Value, sites: &[Found], traefik: bool) -> Vec<Target> {
    let mut out = Vec::new();
    for pod in pods["items"].as_array().into_iter().flatten() {
        let ns = pod["metadata"]["namespace"].as_str().unwrap_or_default();
        let name = pod["metadata"]["name"].as_str().unwrap_or_default();
        let ip = pod["status"]["podIP"].as_str().unwrap_or_default();
        let site = sites.iter().any(|s| s.namespace == ns);
        if !(site || CHECKED.iter().any(|(n, _)| *n == ns))
            || (traefik && (site || BEHIND_THE_EDGE.contains(&ns)))
            || pod["spec"]["hostNetwork"] == true
            || pod["status"]["phase"] != "Running"
            || ip.parse::<IpAddr>().is_err()
        {
            continue;
        }
        let ports = pod["spec"]["containers"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|c| c["ports"].as_array().into_iter().flatten())
            .filter(|p| p["protocol"].as_str().unwrap_or("TCP") == "TCP")
            .filter_map(|p| {
                p["containerPort"]
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
            });
        for port in ports {
            let open = OPEN.iter().any(|o| {
                o.namespace == ns
                    && labelled(pod, o.pods.0, o.pods.1)
                    && o.port.is_none_or(|p| p == port)
            });
            out.push(Target {
                host: ip.to_string(),
                port,
                what: format!("{ns}/{name}'s {port}"),
                open,
            });
        }
    }
    let mut seen = BTreeSet::new();
    out.retain(|t| seen.insert((t.host.clone(), t.port)));
    out
}

/// The image of the probe pod: bash, for the probe's script.
pub const PROBE_IMAGE: &str = "docker.io/library/bash:5.3";

/// Where the probe runs from: where anything that isn't a role's runs.
const PROBE_NAMESPACE: &str = "default";

/// The egress probe's pod, in each of [`EGRESS_HELD`].
const EGRESS_PROBE: &str = "uz-probe-egress";
/// Who the egress probe runs as: nobody.
const EGRESS_PROBE_UID: u32 = 65534;
/// How long the egress probe waits before it tries anything: kube-router
/// takes a few seconds to hold a new pod to its namespace's policies.
const EGRESS_SETTLE_SECS: u32 = 5;

/// The tasks that apply the roles' policies.
fn after() -> Vec<String> {
    tokens::AFTER
        .iter()
        .map(|t| t.to_string())
        .chain(
            [
                "envoy_gateway/namespace*",
                "cnpg/namespace*",
                "obs/namespace*",
                "autoscaler/install*",
                "netpol/cert-manager",
            ]
            .map(String::from),
        )
        .collect()
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, vars: &Vars) -> Result<()> {
    let (edge_tcp, edge_udp) = edge_ports(var(vars, "forgejo_ssh_port")?);
    let c = cluster.clone();
    let manifest = cert_manager().to_string();
    plan.add(
        Task::new(
            "netpol/cert-manager",
            "Keep cert-manager to its webhook and its metrics",
        )
        .tags(&["netpol", "security"])
        .run(move |ctx| async move {
            let there = kubectl(&ctx, &c)
                .args(["get", "namespace", "cert-manager", "--ignore-not-found"])
                .args(["-o", "name"])
                .read_only()
                .output()
                .await?;
            if there.stdout.trim().is_empty() {
                return Ok(Outcome::Skipped("cert-manager is not installed".into()));
            }
            apply(&ctx, &c, &manifest).await
        }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "netpol/check",
            "Check every role's namespace takes no connection by default",
        )
        .tags(&["netpol", "security"])
        .after(after())
        .run(move |ctx| async move { check(&ctx, &c).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "netpol/probe",
            "Probe the roles' pods from the default namespace, and find them closed",
        )
        .tags(&["netpol", "security", "probe"])
        .after(after())
        .run(move |ctx| async move { probe_from_default(&ctx, &c).await }),
    );

    let c = cluster.clone();
    let tcp = edge_tcp.clone();
    plan.add(
        Task::new(
            "netpol/egress",
            "Keep the pods that need no API server to DNS, their peers, the edge and the internet",
        )
        .tags(&["netpol", "security"])
        .after(after())
        .run(move |ctx| async move { hold_egress(&ctx, &c, &tcp, &edge_udp).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "netpol/egress-probe",
            "Probe the nodes and the cluster from each held namespace, and find them closed",
        )
        .tags(&["netpol", "security", "probe"])
        .after(after().into_iter().chain(["netpol/egress".to_string()]))
        .run(move |ctx| async move { probe_egress(&ctx, &c, &edge_tcp).await }),
    );
    Ok(())
}

/// Which of [`EGRESS_HELD`] the cluster has.
async fn held_namespaces(ctx: &Ctx, cluster: &Cluster) -> Result<Vec<&'static str>> {
    let namespaces = get_json(ctx, cluster, &["get", "namespaces"]).await?;
    let there: BTreeSet<&str> = namespaces["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["metadata"]["name"].as_str())
        .collect();
    Ok(EGRESS_HELD
        .into_iter()
        .filter(|n| there.contains(n))
        .collect())
}

const TRAEFIK_EGRESS: &str =
    "egress stays open while Traefik runs: the edge from inside is ServiceLB's pods";

async fn hold_egress(
    ctx: &Ctx,
    cluster: &Cluster,
    edge_tcp: &[u16],
    edge_udp: &[u16],
) -> Result<Outcome> {
    if cluster.traefik() {
        return Ok(Outcome::Skipped(TRAEFIK_EGRESS.into()));
    }
    let held = held_namespaces(ctx, cluster).await?;
    if held.is_empty() {
        return Ok(Outcome::Skipped(
            "none of the held namespaces is there".into(),
        ));
    }
    let items: Vec<Value> = held
        .iter()
        .map(|ns| egress(ns, &cluster.nodes, edge_tcp, edge_udp))
        .collect();
    let list = json!({"apiVersion": "v1", "kind": "List", "items": items});
    apply(ctx, cluster, &list.to_string()).await
}

/// The egress probe's pod in `ns`: held like the pods there, and
/// restricted, as the namespace enforces.
pub fn egress_probe_pod(ns: &str, targets: &[Target]) -> Value {
    let script = format!("sleep {EGRESS_SETTLE_SECS}\n{}", probe::script(targets));
    let mut pod = probe::pod(
        EGRESS_PROBE,
        ns,
        None,
        None,
        PROBE_IMAGE,
        &json!([]),
        &script,
    );
    // Our own script, taking nothing from the internet: runc, where the
    // namespace requires gVisor of its pods (#238).
    pod["metadata"]["labels"][super::sandbox::NAMESPACE_LABEL] = json!(super::sandbox::EXEMPT);
    pod["spec"]["securityContext"] = restricted_pod(EGRESS_PROBE_UID);
    pod["spec"]["containers"][0]["securityContext"] = restricted_container();
    pod
}

async fn probe_egress(ctx: &Ctx, cluster: &Cluster, edge_tcp: &[u16]) -> Result<Outcome> {
    if cluster.traefik() {
        return Ok(Outcome::Skipped(TRAEFIK_EGRESS.into()));
    }
    let held = held_namespaces(ctx, cluster).await?;
    if held.is_empty() {
        return Ok(Outcome::Skipped(
            "none of the held namespaces is there".into(),
        ));
    }
    let services = get_json(ctx, cluster, &["get", "services", "-A"]).await?;
    let runs = held.iter().map(|ns| {
        let targets = egress_targets(ns, &cluster.nodes, &services, edge_tcp);
        let manifest = egress_probe_pod(ns, &targets);
        async move {
            let output = probe::run_pod(&cluster.context, ns, EGRESS_PROBE, &manifest).await?;
            Ok::<_, anyhow::Error>(probe::verdict(ns, &targets, &output))
        }
    });
    let mut problems = Vec::new();
    for report in futures_util::future::join_all(runs).await {
        let report = report?;
        ctx.note(&format!("from {}: {} probe(s)", report.from, report.probed));
        problems.extend(
            report
                .problems
                .into_iter()
                .map(|p| format!("from {}: {p}", report.from)),
        );
    }
    if !problems.is_empty() {
        bail!(
            "the held namespaces reach more, or less, than they need:\n- {}",
            problems.join("\n- ")
        );
    }
    ctx.note(&format!(
        "{} reach DNS, the internet, the edge and their peers, and no node, metadata or other namespace",
        held.join(", ")
    ));
    Ok(Outcome::Ok)
}

async fn check(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let namespaces = get_json(ctx, cluster, &["get", "namespaces"]).await?;
    let netpols = get_json(ctx, cluster, &["get", "networkpolicies", "-A"]).await?;
    let found = findings(&namespaces, &netpols, cluster.traefik());
    for note in &found.notes {
        ctx.note(note);
    }
    if found.problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!(
        "namespaces take connections they don't need:\n- {}",
        found.problems.join("\n- ")
    )
}

async fn probe_from_default(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let pods = get_json(ctx, cluster, &["get", "pods", "-A"]).await?;
    let targets = targets(&pods, &cluster.static_sites, cluster.traefik());
    if targets.is_empty() {
        return Ok(Outcome::Skipped("no role's pods to probe".into()));
    }
    let manifest = probe::pod(
        "uz-probe-netpol",
        PROBE_NAMESPACE,
        None,
        None,
        PROBE_IMAGE,
        &json!([]),
        &probe::script(&targets),
    );
    let output = probe::run_pod(
        &cluster.context,
        PROBE_NAMESPACE,
        "uz-probe-netpol",
        &manifest,
    )
    .await?;
    let report = probe::verdict(PROBE_NAMESPACE, &targets, &output);
    let open = targets.iter().filter(|t| t.open).count();
    ctx.note(&format!(
        "from {PROBE_NAMESPACE}: {} probe(s), {open} of them the edge's or a webhook's",
        report.probed
    ));
    if !report.problems.is_empty() {
        bail!(
            "from {PROBE_NAMESPACE}, the roles' pods aren't as their policies say:\n- {}",
            report.problems.join("\n- ")
        );
    }
    Ok(Outcome::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_lets_nothing_in() {
        let d = deny("dns");
        assert!(isolates(&d));
        assert!(d["spec"]["ingress"].is_null());
        assert!(problems(&json!({"items": [d]}), &["dns"]).is_empty());
        assert_eq!(
            problems(&json!({"items": []}), &["dns"]),
            ["dns has no deny-by-default NetworkPolicy"]
        );
    }

    #[test]
    fn no_peers_is_nobody_not_everybody() {
        let p = allow("obs", "x", json!({}), Peers::Only(vec![]), &[8428]);
        assert!(p["spec"]["ingress"].is_null());
        assert_eq!(p["spec"]["policyTypes"], json!(["Ingress"]));
        // Every pod, the way the API server keeps it.
        assert_eq!(p["spec"]["podSelector"], json!({}));
        let anyone = allow("obs", "x", json!({}), Peers::Anyone, &[8428]);
        assert!(anyone["spec"]["ingress"][0]["from"].is_null());
        let list = json!({"items": [deny("obs"), anyone]});
        assert_eq!(
            problems(&list, &["obs"]),
            ["obs/x lets everyone in, and isn't on netpol::OPEN"]
        );
    }

    #[test]
    fn the_webhooks_take_anyone_on_their_port_only() {
        let list = cert_manager();
        assert!(problems(&list, &["cert-manager"]).is_empty());
        let hook = find(&list, "cert-manager", "to-the-webhook").unwrap();
        assert_eq!(hook["spec"]["ingress"][0]["ports"][0]["port"], 10250);
        assert!(hook["spec"]["ingress"][0]["from"].is_null());
        let scrape = find(&list, "cert-manager", "from-the-scraper").unwrap();
        assert_eq!(
            scrape["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]
                [NAMESPACE_KEY],
            "obs"
        );
    }

    #[test]
    fn the_control_plane_is_its_flannel_addresses() {
        let node = |name: &str, cp: bool, cidr: &str| Node {
            name: name.into(),
            control_plane: cp,
            pod_cidrs: vec![cidr.into()],
            ..Node::default()
        };
        let nodes = [
            node("cp-1", true, "10.42.4.0/24"),
            node("cp-2", true, "10.42.2.0/24"),
            node("w-1", false, "10.42.20.0/24"),
        ];
        assert_eq!(
            control_plane(&nodes),
            [
                json!({"ipBlock": {"cidr": "10.42.2.0/32"}}),
                json!({"ipBlock": {"cidr": "10.42.4.0/32"}}),
            ]
        );
    }

    #[test]
    fn a_namespace_without_a_default_deny_fails() {
        let names = json!({"items": [
            {"metadata": {"name": "dns"}}, {"metadata": {"name": "obs"}},
            {"metadata": {"name": "mail"}}, {"metadata": {"name": "evgnomon"}},
            {"metadata": {"name": "kube-system"}},
        ]});
        let netpols = json!({"items": [
            deny("dns"),
            // The edge's policy selects every pod: the namespace is closed.
            envoy_gateway::edge_only("mail", &[]),
            allow("obs", "x", json!({"app": "x"}), Peers::Anyone, &[]),
        ]});
        let found = findings(&names, &netpols, false);
        assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
        assert!(found.problems[0].starts_with("obs takes connections from every pod"));
        assert_eq!(found.notes[0], "2 namespace(s) deny by default: dns, mail");
        assert!(found.notes[1].ends_with(": evgnomon"));
        // A static site's namespace is a role's too.
        let site = json!({"items": [
            {"metadata": {"name": "example-org", "labels": {static_site::LABEL: "true"}}},
        ]});
        let found = findings(&site, &json!({"items": []}), false);
        assert!(found.problems[0].ends_with("(static_site sets it)"));
        // While Traefik runs, a backend may be open.
        let names = json!({"items": [{"metadata": {"name": "forgejo"}}]});
        let found = findings(&names, &json!({"items": []}), true);
        assert!(found.problems.is_empty());
    }

    fn pod(ns: &str, name: &str, labels: Value, ports: &[u16]) -> Value {
        json!({
            "metadata": {"namespace": ns, "name": name, "labels": labels},
            "spec": {"containers": [{"ports": ports.iter().map(|p| json!({"containerPort": p})).collect::<Vec<_>>()}]},
            "status": {"phase": "Running", "podIP": format!("10.42.0.{}", name.len())},
        })
    }

    #[test]
    fn the_probe_expects_only_the_edge_and_the_webhooks_open() {
        let mut host = pod("obs-agents", "node-exporter-x", json!({}), &[9100]);
        host["spec"]["hostNetwork"] = json!(true);
        let pods = json!({"items": [
            pod("obs", "vlsingle-x", json!({"app": "server"}), &[9428]),
            pod("cert-manager", "webhook-x", json!({"app.kubernetes.io/component": "webhook"}), &[10250, 9402]),
            pod(envoy_gateway::NAMESPACE, "envoy-x", json!({OWNING_CLASS: CLASS}), &[19001]),
            pod("evgnomon", "web-x", json!({}), &[8080]),
            pod("forgejo", "forgejo-x", json!({}), &[3000]),
            host,
        ]});
        let t = targets(&pods, &[], false);
        let got: Vec<(u16, bool)> = t.iter().map(|t| (t.port, t.open)).collect();
        assert_eq!(
            got,
            [
                (9428, false),
                (10250, true),
                (9402, false),
                (19001, true),
                (3000, false)
            ]
        );
        assert_eq!(t[0].what, "obs/vlsingle-x's 9428");
        // While Traefik runs, the backends are open: not probed.
        assert!(targets(&pods, &[], true).iter().all(|t| t.port != 3000));
        // A static site's pods are closed too, and probed.
        let site = Found {
            namespace: "evgnomon".into(),
            data: None,
        };
        let t = targets(&pods, &[site], false);
        assert!(t.iter().any(|t| t.port == 8080 && !t.open));
    }

    #[test]
    fn egress_is_held_where_no_pod_needs_the_api() {
        let on_may_mount = |ns: &str| tokens::MAY_MOUNT.iter().any(|(n, _, _)| *n == ns);
        let untrusted = |ns: &str| ["workspace", "ci"].contains(&ns);
        for ns in EGRESS_HELD {
            assert!(CHECKED.iter().any(|(n, _)| *n == ns), "{ns}");
            assert!(!on_may_mount(ns), "{ns} has pods on MAY_MOUNT");
        }
        for (ns, _) in CHECKED {
            assert!(
                EGRESS_HELD.contains(&ns) || on_may_mount(ns) || untrusted(ns),
                "{ns}: hold its egress (EGRESS_HELD), or say why not"
            );
        }
    }

    fn nodes() -> Vec<Node> {
        let node = |name: &str, ip: &str, cidr: &str, ingress: bool| Node {
            name: name.into(),
            addresses: vec![ip.into()],
            pod_cidrs: vec![cidr.into()],
            labels: if ingress {
                [(
                    crate::kube::cluster::ZONE_LABEL.to_string(),
                    "ingress".to_string(),
                )]
                .into()
            } else {
                Default::default()
            },
            ..Node::default()
        };
        vec![
            node("ingress-1", "203.0.113.1", "10.42.1.0/24", true),
            node("worker-1", "203.0.113.2", "10.42.2.0/24", false),
        ]
    }

    #[test]
    fn a_held_namespace_goes_out_to_dns_its_peers_the_edge_and_the_internet() {
        let (tcp, udp) = edge_ports(None);
        assert_eq!(tcp, [25, 53, 80, 443, 465, 587, 993, 995]);
        let p = egress("clusterlean", &nodes(), &tcp, &udp);
        assert_eq!(p["metadata"]["name"], EGRESS);
        assert_eq!(p["spec"]["policyTypes"], json!(["Egress"]));
        assert!(p["spec"]["ingress"].is_null());
        // It says nothing on what comes in: the namespace's deny does.
        assert!(!isolates(&p));
        let rules = p["spec"]["egress"].as_array().unwrap();
        let text = p.to_string();
        // DNS to kube-dns.
        assert_eq!(
            rules[0]["to"][0]["podSelector"]["matchLabels"]["k8s-app"],
            "kube-dns"
        );
        // The internet, but no node and not the metadata address.
        let except = &rules[1]["to"][0]["ipBlock"]["except"];
        for held in [
            "169.254.0.0/16",
            "10.0.0.0/8",
            "203.0.113.1/32",
            "203.0.113.2/32",
        ] {
            assert!(except.as_array().unwrap().contains(&json!(held)), "{held}");
        }
        // The edge from inside: mail submission and DNS, at the Envoys.
        let envoys = rules[2]["ports"].as_array().unwrap();
        assert!(envoys.contains(&json!({"protocol": "TCP", "port": 10465})));
        assert!(envoys.contains(&json!({"protocol": "UDP", "port": 10053})));
        // And at the edge's nodes alone.
        assert_eq!(
            rules[3]["to"],
            json!([{"ipBlock": {"cidr": "203.0.113.1/32"}}])
        );
        // Its own pods, and Stalwart's gate.
        assert!(rules.contains(&json!({"to": [own_namespace()]})));
        assert!(text.contains(r#""kubernetes.io/metadata.name":"mail""#));
        assert!(rules.contains(&json!({
            "to": [namespace("mail")],
            "ports": [{"port": mesh::PORT, "protocol": "TCP"}],
        })));
        // A namespace that calls nobody reaches no other one's pods.
        let mail = egress("mail", &nodes(), &tcp, &udp);
        assert!(
            !mail
                .to_string()
                .contains(r#""kubernetes.io/metadata.name":"mail""#)
        );
    }

    #[test]
    fn the_egress_probe_expects_only_peers_the_edge_and_the_internet_open() {
        let service = |ns: &str, name: &str, ip: &str, ports: &[u16]| {
            json!({
                "metadata": {"namespace": ns, "name": name},
                "spec": {"clusterIP": ip, "ports": ports.iter().map(|p| json!({"port": p, "protocol": "TCP"})).collect::<Vec<_>>()},
            })
        };
        let services = json!({"items": [
            service("mail", "stalwart", "10.43.0.20", &[8080, mesh::PORT]),
            service("clusterlean", "web", "10.43.0.30", &[mesh::PORT]),
            service("evgnomon", "web", "10.43.0.40", &[80]),
            service("default", "kubernetes", "10.43.0.1", &[443]),
            json!({
                "metadata": {"namespace": envoy_gateway::NAMESPACE, "name": "envoy"},
                "spec": {"clusterIP": "10.43.0.50", "type": "LoadBalancer", "ports": [
                    {"port": 443, "nodePort": 30443, "protocol": "TCP"},
                    {"port": 8443, "nodePort": 30984, "protocol": "TCP"},
                ]},
            }),
        ]});
        let (tcp, _) = edge_ports(None);
        let open = |t: &[Target]| -> Vec<String> {
            t.iter()
                .filter(|t| t.open)
                .map(|t| format!("{}:{}", t.host, t.port))
                .collect()
        };
        let from = egress_targets("clusterlean", &nodes(), &services, &tcp);
        assert_eq!(
            open(&from),
            ["203.0.113.1:443", "10.43.0.20:15443", "1.1.1.1:443"]
        );
        // The Envoys' NodePorts: the edge's aren't tried, the staff port's is closed.
        assert!(from.iter().all(|t| t.port != 30443));
        assert!(from.iter().any(|t| t.port == 30984 && !t.open));
        assert!(
            from.iter()
                .any(|t| t.host == "10.43.0.50" && t.port == 8443 && !t.open)
        );
        // Its own Services aren't tried.
        assert!(from.iter().all(|t| t.host != "10.43.0.30"));
        for closed in [
            "10.43.0.20:8080",
            "10.43.0.40:80",
            "10.43.0.1:443",
            "169.254.169.254:80",
            "203.0.113.2:10250",
        ] {
            assert!(
                from.iter()
                    .any(|t| !t.open && format!("{}:{}", t.host, t.port) == closed),
                "{closed}"
            );
        }
        // Forgejo calls nobody through the mesh: Stalwart's gate is closed to it.
        let from = egress_targets("forgejo", &nodes(), &services, &tcp);
        assert!(
            from.iter()
                .any(|t| t.host == "10.43.0.20" && t.port == mesh::PORT && !t.open)
        );
        assert!(from.iter().any(|t| t.host == "10.43.0.30" && !t.open));
    }

    #[test]
    fn the_egress_probe_is_a_restricted_pod_without_a_token() {
        let pod = egress_probe_pod("mail", &[]);
        assert_eq!(
            crate::kube::restricted_violations(&pod["spec"]),
            Vec::<String>::new()
        );
        assert_eq!(pod["spec"]["automountServiceAccountToken"], false);
        assert_eq!(pod["metadata"]["namespace"], "mail");
    }
}
