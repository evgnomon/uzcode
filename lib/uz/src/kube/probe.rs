// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Proof that the untrusted zones (ADR-0001, milestone 3) can't reach the
//! nodes, as `uz ws check` and `uz kube sync` (`isolation/*`) run it.
//!
//! * The probe: a pod in a zone's namespace, on each of the zone's nodes
//!   and treated like the workloads there (no token, their kernel - gVisor
//!   or runc in a user namespace of its own - and the namespace's
//!   NetworkPolicy), tries every node's own
//!   ports on each of its addresses and on the pod network, the NodePorts,
//!   the cloud's metadata address and the cluster's Services, and expects
//!   them all closed; and the internet and the edge, and expects them
//!   open. It runs the image of the zone's own workloads, so it pulls
//!   nothing new.
//! * The audit: every pod running in those namespaces mounts no service
//!   account token, shares nothing with its node (user, network, PID or
//!   IPC namespace, hostPath, privileged mode, hostPort) and has a
//!   NetworkPolicy limiting where it goes.

use crate::kube::cluster::{Node, ZONE_LABEL, ZONE_TAINT_KEY, edge_nodes};
use crate::kube::remote::{kubectl, kubectl_json, kubectl_stdin};
use crate::kube::roles::envoy_gateway::NAMESPACE as EDGE_NAMESPACE;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

/// The untrusted zones, `(zone, namespace)`: each with the namespace its
/// workloads run in.
pub const UNTRUSTED: [(&str, &str); 2] = [("workspace", "workspace"), ("ci", "ci")];

/// A node's own ports no untrusted pod reaches: SSH, etcd, k3s's embedded
/// registry, the API (and the API server behind k3s's), node-exporter, the
/// kubelet and kube-proxy's health port. Flannel's are UDP, where a probe
/// can't tell a dropped packet from one that was let in.
pub const NODE_PORTS: [u16; 9] = [22, 2379, 2380, 5001, 6443, 6444, 9100, 10250, 10256];

/// The cloud's metadata service.
pub const METADATA: &str = "169.254.169.254";

/// Somewhere on the internet every pod of an untrusted zone reaches.
pub const INTERNET: &str = "1.1.1.1";

/// How long a probe waits for an answer: the firewall drops what it
/// doesn't let in, so a closed port is one that times out.
const CONNECT_SECS: u32 = 3;
/// How many probes a probe pod runs at the same time.
const PARALLEL: u32 = 64;
/// How long a probe pod has to start and finish.
const POD_DEADLINE: Duration = Duration::from_secs(240);
/// The label of the probe pods.
const LABEL: &str = "uzcode.ai/probe";

/// Something a probe pod tries, and what it should find.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// What it is, for the report: "cp-1's 10250".
    pub what: String,
    /// Whether it should answer.
    pub open: bool,
}

impl Target {
    fn at(&self) -> String {
        match self.host.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, self.port).to_string(),
            Err(_) => format!("{}:{}", self.host, self.port),
        }
    }
}

/// The NodePorts of the cluster's Services, each with the Service it is
/// for, from `kubectl get services -A -o json`. TCP only.
pub fn node_ports(services: &Value) -> BTreeMap<u16, String> {
    let mut ports = BTreeMap::new();
    for s in items(services) {
        for p in s["spec"]["ports"].as_array().into_iter().flatten() {
            if !tcp(p) {
                continue;
            }
            if let Some(n) = p["nodePort"].as_u64().and_then(|n| u16::try_from(n).ok()) {
                ports.entry(n).or_insert_with(|| service_name(s));
            }
        }
    }
    ports
}

/// What a pod in an untrusted zone tries: `nodes`' own ports and
/// NodePorts at each of their addresses and on the pod network, the
/// metadata address and `services`' ports, all to be closed; the internet,
/// and the edge's HTTPS where there is an edge, to be open. `edge_ports`
/// are what a workspace may reach on the edge's nodes (80, 443 and git
/// over SSH), so none of them is expected closed there.
pub fn targets(nodes: &[Node], services: &Value, edge_ports: &[u16]) -> Vec<Target> {
    let mut out = Vec::new();
    let closed = |host: String, port: u16, what: String| Target {
        host,
        port,
        what,
        open: false,
    };
    let edge: BTreeSet<&str> = edge_nodes(nodes).iter().map(|n| n.name.as_str()).collect();
    let has_edge = items(services).any(|s| {
        s["metadata"]["namespace"] == EDGE_NAMESPACE && s["spec"]["type"] == "LoadBalancer"
    });
    let node_ports = node_ports(services);
    for node in nodes {
        let on_edge = edge.contains(node.name.as_str());
        let own = |p: &u16| !(on_edge && edge_ports.contains(p));
        for ip in node
            .addresses
            .iter()
            .filter_map(|a| a.parse::<IpAddr>().ok())
        {
            for port in NODE_PORTS.iter().filter(|p| own(p)) {
                out.push(closed(
                    ip.to_string(),
                    *port,
                    format!("{}'s {port}", node.name),
                ));
            }
            for (port, service) in &node_ports {
                out.push(closed(
                    ip.to_string(),
                    *port,
                    format!("{}'s NodePort {port} ({service})", node.name),
                ));
            }
            if on_edge && has_edge && ip.is_ipv4() {
                out.push(Target {
                    host: ip.to_string(),
                    port: 443,
                    what: format!("the edge on {}", node.name),
                    open: true,
                });
            }
        }
        // The node's own addresses on the pod network: flannel's (the
        // network's first) and the pods' gateway (the one after).
        for net in node.pod_cidrs.iter().filter_map(|c| v4_network(c)) {
            for ip in [net, Ipv4Addr::from(u32::from(net) + 1)] {
                for port in NODE_PORTS.iter().filter(|p| own(p)) {
                    out.push(closed(
                        ip.to_string(),
                        *port,
                        format!("{}'s {port} on the pod network", node.name),
                    ));
                }
            }
        }
    }
    out.push(closed(METADATA.into(), 80, "the metadata address".into()));
    for s in items(services) {
        let ip = s["spec"]["clusterIP"].as_str().unwrap_or_default();
        if ip.parse::<IpAddr>().is_err() {
            continue;
        }
        let ns = s["metadata"]["namespace"].as_str().unwrap_or_default();
        for p in s["spec"]["ports"].as_array().into_iter().flatten() {
            let Some(port) = p["port"].as_u64().and_then(|n| u16::try_from(n).ok()) else {
                continue;
            };
            // DNS is let out, and so is the edge.
            if !tcp(p) || port == 53 || (ns == EDGE_NAMESPACE && edge_ports.contains(&port)) {
                continue;
            }
            out.push(closed(
                ip.into(),
                port,
                format!("Service {}:{port}", service_name(s)),
            ));
        }
    }
    out.push(Target {
        host: INTERNET.into(),
        port: 443,
        what: "the internet".into(),
        open: true,
    });
    let mut seen = BTreeSet::new();
    out.retain(|t| seen.insert((t.host.clone(), t.port)));
    out
}

/// The script a probe pod runs: each target with bash's /dev/tcp,
/// [`PARALLEL`] at a time, a line `open HOST PORT` or `closed HOST PORT`
/// for each.
pub fn script(targets: &[Target]) -> String {
    let mut s = format!(
        "xargs -P {PARALLEL} -n 2 bash -c 'if timeout {CONNECT_SECS} bash -c \"exec 3<>/dev/tcp/$0/$1\" \
         2>/dev/null; then echo \"open $0 $1\"; else echo \"closed $0 $1\"; fi' <<'EOF'\n"
    );
    for t in targets {
        s += &format!("{} {}\n", t.host, t.port);
    }
    s += "EOF\n";
    s
}

/// The RuntimeClass the workloads of `namespace` run on, on `nodes`: the
/// workspaces' ([`crate::workspace::runtime_class`]) or the CI jobs'
/// ([`crate::ci::kernel`]); none (runc) for another. Their namespace
/// requires it while there is one (#238), so a probe there runs on it too.
pub fn runtime_class(namespace: &str, nodes: &[Node]) -> Option<String> {
    if namespace == crate::workspace::NAMESPACE {
        crate::workspace::runtime_class(nodes)
    } else if namespace == crate::ci::NAMESPACE {
        crate::ci::kernel(nodes).runtime_class
    } else {
        None
    }
}

/// The probe pod `name` in `namespace`, treated like the workloads there:
/// no token, the namespace's NetworkPolicy, and their kernel: on `class`,
/// gVisor's, when they run on it (without a user namespace, which runsc
/// can't join yet, gvisor#13303), else runc in a user namespace of its
/// own. With `place`, `(zone, node)`, it runs on that node of the zone.
pub fn pod(
    name: &str,
    namespace: &str,
    place: Option<(&str, &str)>,
    class: Option<&str>,
    image: &str,
    pull_secrets: &Value,
    script: &str,
) -> Value {
    let mut spec = json!({
        "restartPolicy": "Never",
        "activeDeadlineSeconds": POD_DEADLINE.as_secs(),
        "terminationGracePeriodSeconds": 0,
        "hostUsers": false,
        "automountServiceAccountToken": false,
        "enableServiceLinks": false,
        "containers": [{
            "name": "probe",
            "image": image,
            "imagePullPolicy": "IfNotPresent",
            "command": ["bash", "-c", script],
            "resources": {"requests": {"cpu": "100m", "memory": "64Mi"}},
        }],
    });
    if pull_secrets.as_array().is_some_and(|a| !a.is_empty()) {
        spec["imagePullSecrets"] = pull_secrets.clone();
    }
    if let Some(class) = class {
        spec["runtimeClassName"] = json!(class);
        spec["hostUsers"] = json!(true);
    }
    if let Some((zone, node)) = place {
        spec["nodeSelector"] = json!({ZONE_LABEL: zone, "kubernetes.io/hostname": node});
        spec["tolerations"] = json!([{
            "key": ZONE_TAINT_KEY, "operator": "Equal", "value": zone, "effect": "NoExecute",
        }]);
    }
    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace, "labels": {LABEL: "true"}},
        "spec": spec,
    })
}

/// What a probe found, from where.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Report {
    pub from: String,
    pub probed: usize,
    pub problems: Vec<String>,
}

/// Holds a probe pod's output against what it should have found.
pub fn verdict(from: &str, targets: &[Target], output: &str) -> Report {
    let mut found = BTreeMap::new();
    for line in output.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if let [state, host, port] = words[..]
            && let Ok(port) = port.parse::<u16>()
        {
            found.insert((host.to_string(), port), state == "open");
        }
    }
    let mut problems = Vec::new();
    for t in targets {
        match found.get(&(t.host.clone(), t.port)) {
            None => problems.push(format!("{} ({}) wasn't probed", t.what, t.at())),
            Some(true) if !t.open => problems.push(format!("{} ({}) answers", t.what, t.at())),
            Some(false) if t.open => problems.push(format!(
                "{} ({}) doesn't answer, and should",
                t.what,
                t.at()
            )),
            _ => {}
        }
    }
    Report {
        from: from.into(),
        probed: found.len(),
        problems,
    }
}

/// Probes from `namespace`, the namespace of `zone`: from each of the
/// zone's nodes, or from wherever a pod lands while it has none. The
/// probe pods run `image`, pulled with `pull_secrets`.
#[allow(clippy::too_many_arguments)]
pub async fn probe_zone(
    context: &str,
    namespace: &str,
    zone: &str,
    nodes: &[Node],
    services: &Value,
    edge_ports: &[u16],
    image: &str,
    pull_secrets: &Value,
) -> Result<Vec<Report>> {
    let targets = targets(nodes, services, edge_ports);
    let script = script(&targets);
    let class = runtime_class(namespace, nodes);
    let zone_nodes: Vec<&str> = nodes
        .iter()
        .filter(|n| n.label(ZONE_LABEL) == Some(zone))
        .map(|n| n.name.as_str())
        .collect();
    let places: Vec<Option<&str>> = if zone_nodes.is_empty() {
        vec![None]
    } else {
        zone_nodes.into_iter().map(Some).collect()
    };
    let runs = places.into_iter().map(|node| {
        let name = pod_name(node.unwrap_or(namespace));
        let manifest = pod(
            &name,
            namespace,
            node.map(|n| (zone, n)),
            class.as_deref(),
            image,
            pull_secrets,
            &script,
        );
        let from = match node {
            Some(n) => format!("{namespace} on {n}"),
            None => format!("{namespace} (no {zone} nodes yet)"),
        };
        let targets = &targets;
        async move {
            let output = run_pod(context, namespace, &name, &manifest).await?;
            Ok::<_, anyhow::Error>(verdict(&from, targets, &output))
        }
    });
    futures_util::future::join_all(runs)
        .await
        .into_iter()
        .collect()
}

/// The image and pull secrets of the first Deployment in `namespace`, for
/// a probe pod that pulls nothing the zone doesn't have.
pub async fn workload_image(context: &str, namespace: &str) -> Result<Option<(String, Value)>> {
    let list = kubectl_json(context, &["-n", namespace, "get", "deployments"]).await?;
    let mut found: Vec<(String, String, Value)> = items(&list)
        .filter_map(|d| {
            let pod = &d["spec"]["template"]["spec"];
            let image = pod["containers"][0]["image"].as_str()?;
            Some((
                d["metadata"]["name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                image.to_string(),
                pod["imagePullSecrets"].clone(),
            ))
        })
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found.into_iter().next().map(|(_, i, s)| (i, s)))
}

fn pod_name(place: &str) -> String {
    let mut name = format!("uz-probe-{place}");
    name.truncate(63);
    name.trim_end_matches(['-', '.']).to_string()
}

/// Starts the probe pod, waits for it to finish and returns what it said;
/// the pod goes either way.
pub async fn run_pod(
    context: &str,
    namespace: &str,
    name: &str,
    manifest: &Value,
) -> Result<String> {
    let delete = |wait: &'static str| async move {
        kubectl(
            context,
            &[
                "-n",
                namespace,
                "delete",
                "pod",
                name,
                "--ignore-not-found",
                wait,
            ],
        )
        .await
    };
    // One left by a run that was stopped.
    delete("--wait=true").await?;
    kubectl_stdin(context, &["create", "-f", "-"], &manifest.to_string()).await?;
    let output = finished(context, namespace, name).await;
    let gone = delete("--wait=false").await;
    let output = output?;
    gone?;
    Ok(output)
}

async fn finished(context: &str, namespace: &str, name: &str) -> Result<String> {
    let start = Instant::now();
    let mut waiting = String::from("not scheduled yet");
    loop {
        let pod = kubectl_json(context, &["-n", namespace, "get", "pod", name]).await?;
        let status = &pod["status"];
        match status["phase"].as_str() {
            Some("Succeeded") => break,
            Some("Failed") => bail!(
                "the probe pod {namespace}/{name} failed: {}",
                status["message"]
                    .as_str()
                    .or(status["reason"].as_str())
                    .unwrap_or("no reason given")
            ),
            _ => {}
        }
        for c in status["containerStatuses"].as_array().into_iter().flatten() {
            let w = &c["state"]["waiting"];
            let reason = w["reason"].as_str().unwrap_or_default();
            if [
                "ErrImagePull",
                "ImagePullBackOff",
                "InvalidImageName",
                "CreateContainerConfigError",
                "CreateContainerError",
            ]
            .contains(&reason)
            {
                bail!(
                    "the probe pod {namespace}/{name} can't start: {reason}: {}",
                    w["message"].as_str().unwrap_or_default()
                );
            }
        }
        if let Some(c) = status["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|c| c["status"] == "False" && c["message"].is_string())
        {
            waiting = c["message"].as_str().unwrap_or_default().to_string();
        }
        if start.elapsed() > POD_DEADLINE {
            bail!(
                "the probe pod {namespace}/{name} didn't finish in {}s ({waiting})",
                POD_DEADLINE.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    kubectl(context, &["-n", namespace, "logs", name]).await
}

/// What lets a pod of an untrusted zone at its node or the cluster: a
/// service account token, anything shared with the node, no NetworkPolicy
/// limiting where it goes (`policies`, its namespace's). Empty when none.
pub fn pod_problems(pod: &Value, policies: &[Value]) -> Vec<String> {
    let spec = &pod["spec"];
    let mut found = Vec::new();
    let containers: Vec<&Value> = ["initContainers", "containers", "ephemeralContainers"]
        .iter()
        .flat_map(|k| spec[*k].as_array().into_iter().flatten())
        .collect();
    let token_volume = spec["volumes"].as_array().into_iter().flatten().any(|v| {
        v["projected"]["sources"]
            .as_array()
            .is_some_and(|s| s.iter().any(|s| s.get("serviceAccountToken").is_some()))
    });
    let token_mount = containers.iter().any(|c| {
        c["volumeMounts"].as_array().into_iter().flatten().any(|m| {
            m["mountPath"]
                .as_str()
                .is_some_and(|p| p.starts_with("/var/run/secrets/kubernetes.io/serviceaccount"))
        })
    });
    if token_volume || token_mount {
        found.push("mounts a service account token".into());
    }
    // On gVisor, network stack and all, root in the pod is gVisor's, and
    // runsc can't join a pod's user namespace yet (gvisor#13303).
    let gvisor = [
        crate::kube::roles::sandbox::CLASS,
        crate::kube::roles::sandbox::WORKSPACE_CLASS,
    ]
    .iter()
    .any(|c| spec["runtimeClassName"] == *c);
    if spec["hostUsers"] != false && !gvisor {
        found.push("runs in the node's user namespace (hostUsers isn't false)".into());
    }
    for key in ["hostNetwork", "hostPID", "hostIPC"] {
        if spec[key] == true {
            found.push(format!("has {key}"));
        }
    }
    for v in spec["volumes"].as_array().into_iter().flatten() {
        if v.get("hostPath").is_some() {
            found.push(format!(
                "mounts hostPath {}",
                v["hostPath"]["path"].as_str().unwrap_or_default()
            ));
        }
    }
    for c in &containers {
        let name = c["name"].as_str().unwrap_or_default();
        if c["securityContext"]["privileged"] == true {
            found.push(format!("container {name} is privileged"));
        }
        for p in c["ports"].as_array().into_iter().flatten() {
            if let Some(h) = p.get("hostPort") {
                found.push(format!("container {name} has hostPort {h}"));
            }
        }
    }
    let labels = &pod["metadata"]["labels"];
    let limited = policies.iter().any(|p| {
        let types = &p["spec"]["policyTypes"];
        let egress = match types.as_array() {
            Some(t) => t.iter().any(|t| t == "Egress"),
            None => p["spec"].get("egress").is_some(),
        };
        egress && selects(&p["spec"]["podSelector"], labels)
    });
    if !limited {
        found.push("has no NetworkPolicy limiting where it goes".into());
    }
    found
}

/// Whether a label selector picks `labels`; an empty one picks all.
fn selects(selector: &Value, labels: &Value) -> bool {
    let get = |k: &str| labels.get(k).and_then(Value::as_str);
    let by_label = selector["matchLabels"]
        .as_object()
        .into_iter()
        .flatten()
        .all(|(k, v)| get(k) == v.as_str());
    by_label
        && selector["matchExpressions"]
            .as_array()
            .into_iter()
            .flatten()
            .all(|e| {
                let have = get(e["key"].as_str().unwrap_or_default());
                let listed = have.is_some_and(|h| {
                    e["values"]
                        .as_array()
                        .is_some_and(|vs| vs.iter().any(|v| v == h))
                });
                match e["operator"].as_str() {
                    Some("In") => listed,
                    Some("NotIn") => !listed,
                    Some("Exists") => have.is_some(),
                    Some("DoesNotExist") => have.is_none(),
                    _ => false,
                }
            })
}

/// The pods running in `namespaces` and what lets any of them at its node
/// or the cluster ([`pod_problems`]), as `namespace/pod: problem`.
pub async fn audit(context: &str, namespaces: &[&str]) -> Result<(usize, Vec<String>)> {
    let mut count = 0;
    let mut problems = Vec::new();
    for ns in namespaces {
        let pods = kubectl_json(context, &["-n", ns, "get", "pods"]).await?;
        let policies = kubectl_json(context, &["-n", ns, "get", "networkpolicies"]).await?;
        let policies: Vec<Value> = items(&policies).cloned().collect();
        for pod in items(&pods) {
            let phase = pod["status"]["phase"].as_str().unwrap_or_default();
            if phase == "Succeeded" || phase == "Failed" {
                continue;
            }
            count += 1;
            let name = pod["metadata"]["name"].as_str().unwrap_or_default();
            for p in pod_problems(pod, &policies) {
                problems.push(format!("{ns}/{name}: {p}"));
            }
        }
    }
    Ok((count, problems))
}

fn items(list: &Value) -> impl Iterator<Item = &Value> {
    list["items"].as_array().into_iter().flatten()
}

fn tcp(port: &Value) -> bool {
    port["protocol"].as_str().is_none_or(|p| p == "TCP")
}

fn service_name(s: &Value) -> String {
    format!(
        "{}/{}",
        s["metadata"]["namespace"].as_str().unwrap_or_default(),
        s["metadata"]["name"].as_str().unwrap_or_default()
    )
}

/// The network address of an IPv4 CIDR, none for IPv6 or a bad one.
fn v4_network(cidr: &str) -> Option<Ipv4Addr> {
    let (ip, len) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let len: u32 = len.parse().ok().filter(|l| *l <= 32)?;
    let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
    Some(Ipv4Addr::from(u32::from(ip) & mask))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::cluster::Taint;

    fn node(name: &str, addr: &str, pods: &str, zone: Option<&str>) -> Node {
        let mut n = Node {
            name: name.into(),
            addresses: vec![addr.into(), name.into()],
            pod_cidrs: vec![pods.into()],
            ..Node::default()
        };
        if let Some(z) = zone {
            n.labels.insert(ZONE_LABEL.into(), z.into());
            if z != "worker" {
                n.taints.push(Taint {
                    key: ZONE_TAINT_KEY.into(),
                    value: Some(z.into()),
                    effect: "NoExecute".into(),
                });
            }
        }
        n
    }

    fn cluster() -> (Vec<Node>, Value) {
        let nodes = vec![
            node("cp-1", "203.0.113.1", "10.42.0.0/24", None),
            node("ingress-1", "203.0.113.2", "10.42.1.0/24", Some("ingress")),
            node("ws-1", "203.0.113.3", "10.42.2.0/24", Some("workspace")),
        ];
        let services = json!({"items": [
            {"metadata": {"namespace": "default", "name": "kubernetes"},
             "spec": {"type": "ClusterIP", "clusterIP": "10.43.0.1", "ports": [{"port": 443, "protocol": "TCP"}]}},
            {"metadata": {"namespace": "kube-system", "name": "kube-dns"},
             "spec": {"type": "ClusterIP", "clusterIP": "10.43.0.10", "ports": [
                {"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}, {"port": 9153, "protocol": "TCP"}]}},
            {"metadata": {"namespace": "obs", "name": "vmsingle"},
             "spec": {"type": "ClusterIP", "clusterIP": "None", "ports": [{"port": 8428}]}},
            {"metadata": {"namespace": EDGE_NAMESPACE, "name": "envoy"},
             "spec": {"type": "LoadBalancer", "clusterIP": "10.43.84.87", "ports": [
                {"port": 443, "protocol": "TCP", "nodePort": 32442},
                {"port": 25, "protocol": "TCP", "nodePort": 32571},
                {"port": 53, "protocol": "UDP", "nodePort": 32108}]}},
        ]});
        (nodes, services)
    }

    fn find<'a>(targets: &'a [Target], host: &str, port: u16) -> Option<&'a Target> {
        targets.iter().find(|t| t.host == host && t.port == port)
    }

    #[test]
    fn every_nodes_ports_are_to_be_closed() {
        let (nodes, services) = cluster();
        let t = targets(&nodes, &services, &[80, 443]);
        for host in ["203.0.113.1", "203.0.113.2", "203.0.113.3"] {
            for port in NODE_PORTS {
                assert!(!find(&t, host, port).unwrap().open, "{host}:{port}");
            }
            // The edge's NodePorts, TCP only.
            assert!(!find(&t, host, 32442).unwrap().open);
            assert!(!find(&t, host, 32571).unwrap().open);
            assert!(find(&t, host, 32108).is_none());
        }
        // The pod network: flannel's address and the pods' gateway.
        for host in ["10.42.0.0", "10.42.0.1", "10.42.2.0", "10.42.2.1"] {
            assert!(!find(&t, host, 10250).unwrap().open, "{host}");
        }
        assert_eq!(
            find(&t, "10.42.0.1", 22).unwrap().what,
            "cp-1's 22 on the pod network"
        );
        // A node's name is no address to probe.
        assert!(t.iter().all(|t| t.host != "cp-1"));
        assert!(!find(&t, METADATA, 80).unwrap().open);
    }

    #[test]
    fn the_internet_and_the_edge_are_to_be_open() {
        let (nodes, services) = cluster();
        let t = targets(&nodes, &services, &[80, 443, 22]);
        assert!(find(&t, INTERNET, 443).unwrap().open);
        assert!(find(&t, "203.0.113.2", 443).unwrap().open);
        // Not the edge: no expectation there.
        assert!(find(&t, "203.0.113.1", 443).is_none());
        // Git over SSH on the edge's nodes is the edge, not the node.
        assert!(find(&t, "203.0.113.2", 22).is_none());
        assert!(!find(&t, "203.0.113.3", 22).unwrap().open);
    }

    #[test]
    fn services_are_to_be_closed_but_dns_and_the_edge() {
        let (nodes, services) = cluster();
        let t = targets(&nodes, &services, &[80, 443]);
        assert_eq!(
            find(&t, "10.43.0.1", 443).unwrap().what,
            "Service default/kubernetes:443"
        );
        assert!(find(&t, "10.43.0.10", 53).is_none());
        assert!(!find(&t, "10.43.0.10", 9153).unwrap().open);
        assert!(find(&t, "10.43.84.87", 443).is_none());
        assert!(!find(&t, "10.43.84.87", 25).unwrap().open);
        assert!(t.iter().all(|t| t.host != "None"));
        // Each once.
        let mut seen = BTreeSet::new();
        assert!(t.iter().all(|t| seen.insert((t.host.clone(), t.port))));
    }

    #[test]
    fn no_edge_no_expectation_of_it() {
        let (nodes, _) = cluster();
        let t = targets(&nodes, &json!({"items": []}), &[80, 443]);
        assert!(find(&t, "203.0.113.2", 443).is_none());
    }

    #[test]
    fn the_script_probes_each_target() {
        let t = vec![
            Target {
                host: "10.0.0.1".into(),
                port: 22,
                what: "a".into(),
                open: false,
            },
            Target {
                host: "2001:db8::1".into(),
                port: 443,
                what: "b".into(),
                open: true,
            },
        ];
        let s = script(&t);
        assert!(s.starts_with("xargs -P 64 -n 2 bash -c "));
        assert!(s.contains("/dev/tcp/$0/$1"));
        assert!(s.ends_with("<<'EOF'\n10.0.0.1 22\n2001:db8::1 443\nEOF\n"));
    }

    #[test]
    fn the_verdict_holds_the_answers_to_the_expectations() {
        let t = vec![
            Target {
                host: "10.0.0.1".into(),
                port: 22,
                what: "cp-1's 22".into(),
                open: false,
            },
            Target {
                host: "10.0.0.2".into(),
                port: 10250,
                what: "cp-2's 10250".into(),
                open: false,
            },
            Target {
                host: "1.1.1.1".into(),
                port: 443,
                what: "the internet".into(),
                open: true,
            },
            Target {
                host: "2001:db8::1".into(),
                port: 443,
                what: "the edge".into(),
                open: true,
            },
        ];
        let out = "closed 10.0.0.1 22\nopen 10.0.0.2 10250\nclosed 1.1.1.1 443\nnoise\n";
        let r = verdict("workspace on ws-1", &t, out);
        assert_eq!(r.probed, 3);
        assert_eq!(
            r.problems,
            [
                "cp-2's 10250 (10.0.0.2:10250) answers",
                "the internet (1.1.1.1:443) doesn't answer, and should",
                "the edge ([2001:db8::1]:443) wasn't probed",
            ]
        );
        let ok =
            "closed 10.0.0.1 22\nclosed 10.0.0.2 10250\nopen 1.1.1.1 443\nopen 2001:db8::1 443\n";
        assert!(verdict("x", &t, ok).problems.is_empty());
    }

    #[test]
    fn the_probe_pod_is_a_workload_of_the_zone() {
        let p = pod(
            "uz-probe-ws-1",
            "workspace",
            Some(("workspace", "ws-1")),
            None,
            "registry.example.com/uzcode-base:latest",
            &json!([{"name": "registry"}]),
            "true",
        );
        let spec = &p["spec"];
        assert_eq!(spec["hostUsers"], false);
        assert_eq!(spec["automountServiceAccountToken"], false);
        assert_eq!(spec["restartPolicy"], "Never");
        assert_eq!(spec["nodeSelector"]["kubernetes.io/hostname"], "ws-1");
        assert_eq!(spec["tolerations"][0]["value"], "workspace");
        assert_eq!(spec["imagePullSecrets"][0]["name"], "registry");
        assert_eq!(
            spec["containers"][0]["command"],
            json!(["bash", "-c", "true"])
        );
        // What the audit asks of a pod, but the NetworkPolicy, it has.
        assert_eq!(
            pod_problems(&p, &[]),
            ["has no NetworkPolicy limiting where it goes"]
        );
        let anywhere = pod("uz-probe-ci", "ci", None, None, "i", &Value::Null, "true");
        assert!(anywhere["spec"].get("nodeSelector").is_none());
        assert!(anywhere["spec"].get("imagePullSecrets").is_none());
        assert!(anywhere["spec"].get("runtimeClassName").is_none());
        // Where the jobs run on gVisor, so does the probe: the namespace
        // takes nothing else.
        let on_gvisor = pod(
            "uz-probe-ci",
            "ci",
            None,
            Some("gvisor"),
            "i",
            &Value::Null,
            "true",
        );
        assert_eq!(on_gvisor["spec"]["runtimeClassName"], "gvisor");
        assert_eq!(on_gvisor["spec"]["hostUsers"], true);
        assert!(pod_problems(&on_gvisor, &[]).len() == 1);
        assert_eq!(pod_name(&"a".repeat(70)).len(), 63);
    }

    fn workspace_pod() -> Value {
        json!({
            "metadata": {"name": "ws-dev-1", "labels": {"uzcode.ai/workspace": "dev"}},
            "spec": {
                "hostUsers": false,
                "containers": [{"name": "workspace", "volumeMounts": [{"name": "home", "mountPath": "/home"}]}],
                "volumes": [{"name": "home", "persistentVolumeClaim": {"claimName": "ws-dev"}}],
            },
        })
    }

    fn default_deny() -> Value {
        json!({"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}})
    }

    #[test]
    fn a_walled_in_pod_has_no_problems() {
        assert!(pod_problems(&workspace_pod(), &[default_deny()]).is_empty());
    }

    #[test]
    fn a_pod_with_a_token_or_host_access_is_reported() {
        let mut p = workspace_pod();
        p["spec"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "kube-api-access-x", "projected": {"sources": [
                {"serviceAccountToken": {"path": "token"}}, {"configMap": {"name": "kube-root-ca.crt"}}]}}));
        p["spec"]["hostUsers"] = json!(true);
        p["spec"]["hostNetwork"] = json!(true);
        p["spec"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "root", "hostPath": {"path": "/"}}));
        p["spec"]["initContainers"] =
            json!([{"name": "init", "securityContext": {"privileged": true}}]);
        p["spec"]["containers"][0]["ports"] = json!([{"containerPort": 22, "hostPort": 2222}]);
        assert_eq!(
            pod_problems(&p, &[default_deny()]),
            [
                "mounts a service account token",
                "runs in the node's user namespace (hostUsers isn't false)",
                "has hostNetwork",
                "mounts hostPath /",
                "container init is privileged",
                "container workspace has hostPort 2222",
            ]
        );
        // A token mounted by hand, without the projected volume.
        let mut p = workspace_pod();
        p["spec"]["containers"][0]["volumeMounts"]
            .as_array_mut()
            .unwrap()
            .push(
                json!({"name": "t", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"}),
            );
        assert_eq!(
            pod_problems(&p, &[default_deny()]),
            ["mounts a service account token"]
        );
        // On gVisor the node's user namespace is gVisor's to keep; on its
        // host network runtime, or none, it isn't.
        let mut p = workspace_pod();
        p["spec"]["hostUsers"] = json!(true);
        p["spec"]["runtimeClassName"] = json!("gvisor-workspace");
        assert!(pod_problems(&p, &[default_deny()]).is_empty());
        p["spec"]["runtimeClassName"] = json!("gvisor-hostnet");
        assert_eq!(pod_problems(&p, &[default_deny()]).len(), 1);
    }

    #[test]
    fn only_a_policy_on_its_egress_that_selects_it_counts() {
        let p = workspace_pod();
        let no = "has no NetworkPolicy limiting where it goes";
        let ingress_only = json!({"spec": {"podSelector": {}, "policyTypes": ["Ingress"]}});
        assert_eq!(pod_problems(&p, &[ingress_only]), [no]);
        let other = json!({"spec": {"podSelector": {"matchLabels": {"app": "x"}}, "policyTypes": ["Egress"]}});
        assert_eq!(pod_problems(&p, &[other]), [no]);
        let by_label = json!({"spec": {"podSelector": {"matchLabels": {"uzcode.ai/workspace": "dev"}}, "egress": []}});
        assert!(pod_problems(&p, &[by_label]).is_empty());
        let by_expr = json!({"spec": {"podSelector": {"matchExpressions": [
            {"key": "uzcode.ai/workspace", "operator": "Exists"},
            {"key": "app", "operator": "NotIn", "values": ["x"]}]}, "policyTypes": ["Egress"]}});
        assert!(pod_problems(&p, &[by_expr]).is_empty());
        let not_in = json!({"spec": {"podSelector": {"matchExpressions": [
            {"key": "uzcode.ai/workspace", "operator": "In", "values": ["other"]}]}, "policyTypes": ["Egress"]}});
        assert_eq!(pod_problems(&p, &[not_in]), [no]);
    }

    #[test]
    fn node_ports_by_service() {
        let (_, services) = cluster();
        let ports = node_ports(&services);
        assert_eq!(ports.keys().copied().collect::<Vec<_>>(), [32442, 32571]);
        assert_eq!(ports[&32442], format!("{EDGE_NAMESPACE}/envoy"));
        assert_eq!(
            v4_network("10.42.3.7/24"),
            Some(Ipv4Addr::new(10, 42, 3, 0))
        );
        assert_eq!(v4_network("fd00::/64"), None);
    }
}
