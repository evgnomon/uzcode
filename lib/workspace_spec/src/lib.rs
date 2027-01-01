// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What a workspace (`uz ws`) is on the cluster, for `uz ws up` and for
//! `uzcoded`, which makes one when the console asks: the same objects and
//! the same NetworkPolicy either way.
//!
//! Each workspace is a Deployment `ws-<name>` in the `workspace` namespace
//! with one pod, its home on a volume of its own ([`claim`]), so stopping,
//! starting or a new image keeps what is in `/home`. The public keys sshd
//! takes go in a ConfigMap; a change to them restarts the pod.
//!
//! A workspace runs code nobody vouched for, as root if it likes. Its pod
//! mounts no service account token, and the namespace ([`namespace`])
//! enforces Pod Security `baseline`. Once the cluster has a `workspace`
//! zone the pods run on its nodes and nowhere else. Going out,
//! [`network_policy`] lets a workspace reach DNS, the internet and the
//! edge's public ports, and nothing of the cluster. One that drives (`uz ws
//! up --drive`) is ours, not a user's: it reaches the controllers' API too
//! ([`drive_policy`]).
//!
//! Once every node it may run on has gVisor (`uzcoded`'s `sandbox` module
//! labels them [`GVISOR_LABEL`]), the pod runs on the [`RUNTIME_CLASS`]
//! RuntimeClass (#234): what runs in it talks to gVisor's kernel, network
//! stack and all, not the node's. So a kernel bug is not enough to get out;
//! it would take one in gVisor too, then one in the few calls gVisor makes
//! to the node's kernel. Until then it runs on runc, in a user namespace
//! of its own (`hostUsers: false`), so root in there is an unprivileged
//! uid on the node, and [`without_gvisor`] names the nodes it waits for.
//!
//! On gVisor the pod runs without the user namespace: runsc can't join the
//! one containerd makes for the pod (the gofer's setns gets EINVAL, google/
//! gvisor#13303, no release fixes it yet), so the pod would never start.
//! Root in there is root of gVisor's kernel, not the node's: what it gets
//! on the node is what gVisor's Sentry may do, under its seccomp filter,
//! in an empty mount namespace. The runtime has directfs off (#242), so
//! the Sentry runs as nobody, without capabilities, in a user namespace
//! of its own; only the gofer, which opens the pod's files for it, keeps
//! host root.
//!
//! Nothing reaches a workspace over the network: ssh comes in through
//! `kubectl exec` into its sshd ([`SSHD_INETD`], `uz ws proxy`) and the
//! console's shells through `kubectl exec` too. Not `kubectl port-forward`:
//! containerd forwards into the pod's network namespace, where a workspace
//! on gVisor's network stack listens on nothing.

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const NAMESPACE: &str = "workspace";
/// The login to `registry_host` the pods pull the image with.
pub const PULL_SECRET: &str = "registry";
/// The label every workspace object carries, with the workspace's name.
pub const LABEL: &str = "uzcode.ai/workspace";
/// The annotation on the pods with the fingerprint of the keys.
const KEYS_FINGERPRINT: &str = "uzcode.ai/keys-fingerprint";
pub const SSH_PORT: u16 = 22;
/// The workspace's container in its pod.
pub const CONTAINER: &str = "workspace";
/// What `kubectl exec` runs in a workspace for one ssh connection: sshd in
/// inetd mode, speaking SSH on its stdin and stdout, with the config and
/// host keys the workspace's own sshd has. `-e` because there's no syslog
/// in there (sshd -i fails without it); ERROR so only what went wrong
/// reaches ssh's stderr.
pub const SSHD_INETD: [&str; 5] = ["/usr/sbin/sshd", "-i", "-e", "-o", "LogLevel=ERROR"];
/// The RuntimeClass a workspace runs on once its nodes have gVisor
/// ([`class_manifest`]), which a controller's `uzcoded` makes, and `uz kube
/// sync` too (`uz::kube::roles::sandbox::WORKSPACE_CLASS`):
/// gVisor with its own network stack, as the Envoys' `gvisor`, and setuid
/// binaries, which gVisor ignores by default, so `sudo` works. Not
/// `gvisor-hostnet`, which hands the host kernel's sockets to what runs in
/// the pod; nothing needs it here since ssh comes through `kubectl exec`,
/// not a port-forward.
pub const RUNTIME_CLASS: &str = "gvisor-workspace";
/// The runtime in k3s's containerd behind [`RUNTIME_CLASS`], which each
/// node's `uzcoded` adds (`uz_daemon::daemon::sandbox::WORKSPACE_HANDLER`).
pub const RUNTIME_HANDLER: &str = "runsc-workspace";
/// The label `uzcoded` puts on a node whose containerd has
/// [`RUNTIME_CLASS`]'s runtime (`uz::kube::roles::sandbox::WORKSPACE_LABEL`).
pub const GVISOR_LABEL: &str = "uzcode.ai/gvisor-workspace";
/// The zone (ADR-0001) the workspaces run in once the cluster has one:
/// its nodes are labelled [`ZONE_LABEL`]`=workspace` and tainted
/// [`ZONE_TAINT_KEY`]`=workspace:NoExecute`.
pub const ZONE: &str = "workspace";
/// The node label that says a node's zone.
pub const ZONE_LABEL: &str = "node-restriction.kubernetes.io/zone";
/// The taint of a zone's nodes, and the namespace label that lets its pods
/// tolerate it.
pub const ZONE_TAINT_KEY: &str = "uzcode.ai/zone";
/// The ingress zone, where the edge publishes its ports.
const ZONE_INGRESS: &str = "ingress";
/// The label a control-plane node carries.
const CONTROL_PLANE: &str = "node-role.kubernetes.io/control-plane";
/// Where Envoy Gateway's proxies run, the GatewayClass `uz kube sync`
/// makes, and the label the proxies carry with it.
pub const EDGE_NAMESPACE: &str = "envoy-gateway-system";
pub const EDGE_CLASS: &str = "uzcode";
pub const OWNING_CLASS: &str = "gateway.envoyproxy.io/owning-gatewayclass";
/// The name of [`network_policy`].
pub const POLICY: &str = "workspaces";
/// The label of a pod that drives (`uz ws up --drive`), `true`: what
/// [`drive_policy`] goes by.
pub const DRIVES: &str = "uzcode.ai/drives";
/// The name of [`drive_policy`].
pub const DRIVE_POLICY: &str = "drive-api";
/// The port a controller serves the Kubernetes API on.
pub const API_PORT: u16 = 6443;
/// The namespace label that has the cluster's admission policy
/// (`uzcode-sandbox`, `uz::kube::roles::sandbox::policy`) refuse every pod
/// not on a gVisor RuntimeClass there: [`SANDBOX_REQUIRED`]. Each role
/// sets it on its namespace while its pods run on gVisor (#238).
pub const SANDBOX_LABEL: &str = "uzcode.ai/sandbox";
pub const SANDBOX_REQUIRED: &str = "required";

/// The home volume's size when nothing says another.
pub const DEFAULT_SIZE: &str = "20Gi";
/// And that of one that drives, which builds all of uzcode: a full build and
/// test of it beside the toolchain, with room for the next (#277).
pub const DRIVE_SIZE: &str = "40Gi";
/// The uid of a workspace's user when there's no laptop's to copy.
pub const DEFAULT_UID: u32 = 1000;

/// Who you are in a workspace: the image's entrypoint makes this user.
#[derive(Debug, Clone, PartialEq)]
pub struct User {
    pub name: String,
    pub uid: u32,
}

/// What a workspace is made of.
#[derive(Debug, Clone)]
pub struct Spec {
    pub name: String,
    pub image: String,
    pub user: User,
    /// Whether the pods pull with [`PULL_SECRET`].
    pub pull_secret: bool,
    /// The home volume's size, e.g. `20Gi`.
    pub size: String,
    /// The storage class of the volume [default: the cluster's default].
    pub class: Option<String>,
    pub cpu: Option<String>,
    pub memory: Option<String>,
    /// Whether the cluster has a workspace [`ZONE`]: then the pod runs
    /// there and nowhere else.
    pub zoned: bool,
    /// The RuntimeClass the pod runs on, [`runtime_class`]: none is runc.
    pub runtime_class: Option<String>,
}

/// A workspace name: a DNS label once `ws-` is in front.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 50
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// A login name useradd takes, and not root.
pub fn valid_user(name: &str) -> bool {
    name.len() <= 32
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && name != "root"
}

/// The name of a workspace's Deployment, Service, ConfigMap and volume.
pub fn object(name: &str) -> String {
    format!("ws-{name}")
}

/// The namespace the workspaces live in, labelled with their zone so its
/// pods may tolerate the zone's taint (the cluster's admission policy
/// refuses that to any other namespace), and with Pod Security `baseline`
/// enforced: no host namespaces, no hostPath, no privileged mode. With
/// `runtime_class` (the workspaces run on gVisor, [`runtime_class`]) it's
/// labelled [`SANDBOX_LABEL`]`=`[`SANDBOX_REQUIRED`] too, so no pod gets
/// in there on runc.
pub fn namespace(runtime_class: Option<&str>) -> Value {
    let mut ns = json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": NAMESPACE, "labels": {
            ZONE_TAINT_KEY: ZONE,
            "pod-security.kubernetes.io/enforce": "baseline",
            "pod-security.kubernetes.io/enforce-version": "latest",
        }},
    });
    if runtime_class.is_some() {
        ns["metadata"]["labels"][SANDBOX_LABEL] = json!(SANDBOX_REQUIRED);
    }
    ns
}

/// The merge patch that brings stopped workspace `deployment` onto the
/// kernel the nodes give it now (`runtime_class`, [`runtime_class`]),
/// before it's started again; none when it's on it already, or running
/// (the patch would restart it). A workspace from before its nodes had
/// gVisor starts on gVisor then, as its namespace requires (#238): a new
/// pod keeps nothing outside `/home` either way.
pub fn start_patch(deployment: &Value, runtime_class: Option<&str>) -> Option<Value> {
    let pod = &deployment["spec"]["template"]["spec"];
    let stopped = deployment["spec"]["replicas"].as_u64() == Some(0);
    let on = pod["runtimeClassName"].as_str();
    (stopped && on != runtime_class).then(|| {
        json!({"spec": {"template": {"spec": {
            "runtimeClassName": runtime_class,
            "hostUsers": runtime_class.is_some(),
        }}}})
    })
}

/// The ports of the edge a workspace reaches: HTTP, HTTPS, and git over
/// SSH when Forgejo serves it (`forgejo_ssh_port`).
pub fn edge_ports(forgejo_ssh: Option<u16>) -> Vec<u16> {
    let mut ports = vec![80, 443];
    ports.extend(forgejo_ssh.filter(|p| *p != 0));
    ports
}

/// What the policy and the placement need to know of a node.
#[derive(Debug, Clone, Default)]
pub struct Node {
    pub name: String,
    /// Its internal and external IPs, as the kubelet reports them.
    pub addresses: Vec<String>,
    /// The addresses its pods get (`spec.podCIDRs`).
    pub pod_cidrs: Vec<String>,
    pub control_plane: bool,
    /// Its zone ([`ZONE_LABEL`]), empty for none.
    pub zone: String,
    /// Whether it carries a zone's taint ([`ZONE_TAINT_KEY`]).
    pub zone_tainted: bool,
    /// Whether its containerd has gVisor ([`GVISOR_LABEL`]).
    pub gvisor: bool,
}

/// The nodes in a `kubectl get nodes -o json` list.
pub fn nodes(list: &Value) -> Vec<Node> {
    let strings = |v: &Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str().map(String::from))
            .collect()
    };
    list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|n| Node {
            name: n["metadata"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            addresses: n["status"]["addresses"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a["address"].as_str().map(String::from))
                .collect(),
            pod_cidrs: strings(&n["spec"]["podCIDRs"]),
            control_plane: n["metadata"]["labels"].get(CONTROL_PLANE).is_some(),
            zone: n["metadata"]["labels"][ZONE_LABEL]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            zone_tainted: n["spec"]["taints"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|t| t["key"] == ZONE_TAINT_KEY),
            gvisor: n["metadata"]["labels"][GVISOR_LABEL] == "true",
        })
        .collect()
}

/// Whether the cluster has a workspace [`ZONE`].
pub fn zoned(nodes: &[Node]) -> bool {
    nodes.iter().any(|n| n.zone == ZONE)
}

/// The nodes a workspace may run on: the zone's when the cluster has one,
/// else any node no zone keeps for itself.
fn hosts(nodes: &[Node]) -> Vec<&Node> {
    if zoned(nodes) {
        nodes.iter().filter(|n| n.zone == ZONE).collect()
    } else {
        nodes.iter().filter(|n| !n.zone_tainted).collect()
    }
}

/// The nodes a workspace may run on that have no gVisor yet: while there
/// is one, workspaces stay on runc. Not only a pod's first node matters:
/// its home volume may hold it to any of them.
pub fn without_gvisor(nodes: &[Node]) -> Vec<String> {
    hosts(nodes)
        .into_iter()
        .filter(|n| !n.gvisor)
        .map(|n| n.name.clone())
        .collect()
}

/// The RuntimeClass for a workspace on `nodes`: [`RUNTIME_CLASS`] once
/// every node it may run on has gVisor, else none (runc).
pub fn runtime_class(nodes: &[Node]) -> Option<String> {
    let ready = !hosts(nodes).is_empty() && without_gvisor(nodes).is_empty();
    ready.then(|| RUNTIME_CLASS.to_string())
}

/// The [`RUNTIME_CLASS`] RuntimeClass: [`RUNTIME_HANDLER`], on the nodes
/// that have it only ([`GVISOR_LABEL`]). Without it on the cluster, the API
/// refuses every pod that names it.
pub fn class_manifest() -> Value {
    json!({
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": RUNTIME_CLASS},
        "handler": RUNTIME_HANDLER,
        "scheduling": {"nodeSelector": {GVISOR_LABEL: "true"}},
    })
}

/// The nodes the edge publishes its ports on: the ingress zone when there
/// is one, else the workers, as `envoy_gateway` places the Envoys: not on
/// a controller or a zone's tainted nodes.
pub fn edge_nodes(nodes: &[Node]) -> Vec<&Node> {
    let ingress: Vec<&Node> = nodes.iter().filter(|n| n.zone == ZONE_INGRESS).collect();
    if !ingress.is_empty() {
        return ingress;
    }
    nodes
        .iter()
        .filter(|n| !n.control_plane && !n.zone_tainted)
        .collect()
}

/// The port an Envoy listens on for a Gateway listener on `port`: Envoy
/// Gateway moves the privileged ones up by 10000, so the proxies run
/// without NET_BIND_SERVICE.
fn envoy_port(port: u16) -> u16 {
    if port < 1024 { port + 10000 } else { port }
}

/// The addresses that aren't the internet: private, shared, link-local
/// (the metadata address) and loopback, IPv4 and IPv6.
const NOT_INTERNET_V4: [&str; 6] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
];
const NOT_INTERNET_V6: [&str; 3] = ["::1/128", "fc00::/7", "fe80::/10"];

/// `addr` as a one-address CIDR, if it is an address and not a name.
fn host_cidr(addr: &str) -> Option<(bool, String)> {
    match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(a) => Some((false, format!("{a}/32"))),
        IpAddr::V6(a) => Some((true, format!("{a}/128"))),
    }
}

/// The workspaces' NetworkPolicy, default-deny both ways. Nothing comes in
/// over the pod network (`uz ws ssh` and the console's shells come
/// through `kubectl exec`, which doesn't). Going
/// out: DNS to CoreDNS, the internet but not any of `nodes`' addresses,
/// and the edge's `edge_ports`, at the Envoys and at the addresses of the
/// nodes they publish them on. So a workspace can apt, git push and pull
/// images like anything on the internet, and reaches no node, no other
/// namespace and not the metadata address.
pub fn network_policy(nodes: &[Node], edge_ports: &[u16]) -> Value {
    untrusted_policy(NAMESPACE, POLICY, nodes, edge_ports)
}

/// [`network_policy`] for the pods of any untrusted zone's `namespace`
/// (the CI jobs too), named `name`.
pub fn untrusted_policy(namespace: &str, name: &str, nodes: &[Node], edge_ports: &[u16]) -> Value {
    let mut policy = egress_policy(namespace, name, nodes, edge_ports, &[]);
    policy["spec"]["policyTypes"] = json!(["Ingress", "Egress"]);
    policy
}

/// The going-out half of [`untrusted_policy`], alone (it says nothing on
/// what comes in): DNS, the internet but the cluster and `nodes`, and the
/// edge's TCP `edge_ports` and UDP `edge_udp` at the Envoys and the edge's
/// nodes.
pub fn egress_policy(
    namespace: &str,
    name: &str,
    nodes: &[Node],
    edge_ports: &[u16],
    edge_udp: &[u16],
) -> Value {
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    for (is6, cidr) in nodes
        .iter()
        .flat_map(|n| &n.addresses)
        .filter_map(|a| host_cidr(a))
    {
        if is6 { &mut v6 } else { &mut v4 }.insert(cidr);
    }
    let dual = nodes
        .iter()
        .flat_map(|n| &n.pod_cidrs)
        .any(|c| c.contains(':'));
    let block = |cidr: &str, fixed: &[&str], nodes: &BTreeSet<String>| {
        let except: Vec<String> = fixed
            .iter()
            .map(|c| c.to_string())
            .chain(nodes.iter().cloned())
            .collect();
        json!({"ipBlock": {"cidr": cidr, "except": except}})
    };
    let mut internet = vec![block("0.0.0.0/0", &NOT_INTERNET_V4, &v4)];
    if dual {
        internet.push(block("::/0", &NOT_INTERNET_V6, &v6));
    }

    let edge_hosts: BTreeSet<String> = edge_nodes(nodes)
        .iter()
        .flat_map(|n| &n.addresses)
        .filter_map(|a| host_cidr(a))
        .filter(|(is6, _)| dual || !is6)
        .map(|(_, c)| c)
        .collect();
    let ports =
        |tcp: &mut dyn Iterator<Item = u16>, udp: &mut dyn Iterator<Item = u16>| -> Vec<Value> {
            tcp.map(|p| json!({"protocol": "TCP", "port": p}))
                .chain(udp.map(|p| json!({"protocol": "UDP", "port": p})))
                .collect()
        };

    let mut egress = vec![
        json!({
            "to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
            }],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
        }),
        json!({"to": internet}),
        // A pod reaching a node's published port is sent straight on to an
        // Envoy by kube-proxy, so the policy sees the Envoy and its port.
        json!({
            "to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": EDGE_NAMESPACE}},
                "podSelector": {"matchLabels": {OWNING_CLASS: EDGE_CLASS}},
            }],
            "ports": ports(
                &mut edge_ports.iter().map(|p| envoy_port(*p)),
                &mut edge_udp.iter().map(|p| envoy_port(*p)),
            ),
        }),
    ];
    if !edge_hosts.is_empty() {
        let to: Vec<Value> = edge_hosts
            .iter()
            .map(|c| json!({"ipBlock": {"cidr": c}}))
            .collect();
        egress.push(json!({
            "to": to,
            "ports": ports(&mut edge_ports.iter().copied(), &mut edge_udp.iter().copied()),
        }));
    }
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "podSelector": {},
            "policyTypes": ["Egress"],
            "egress": egress,
        },
    })
}

/// What the pods that drive ([`DRIVES`]) reach on top of
/// [`network_policy`]: the API on the controllers among `nodes`, and nothing
/// else of them (ADR-0001, Amendment 5). The `kubernetes` Service leads
/// there too: the policy sees the controller it's sent on to. None when no
/// controller's address is known: a rule without one would let them reach
/// that port anywhere.
pub fn drive_policy(nodes: &[Node]) -> Option<Value> {
    let controllers: BTreeSet<String> = nodes
        .iter()
        .filter(|n| n.control_plane)
        .flat_map(|n| &n.addresses)
        .filter_map(|a| host_cidr(a))
        .map(|(_, cidr)| cidr)
        .collect();
    if controllers.is_empty() {
        return None;
    }
    let to: Vec<Value> = controllers
        .iter()
        .map(|c| json!({"ipBlock": {"cidr": c}}))
        .collect();
    Some(json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": DRIVE_POLICY, "namespace": NAMESPACE},
        "spec": {
            "podSelector": {"matchLabels": {DRIVES: "true"}},
            "policyTypes": ["Egress"],
            "egress": [{"to": to, "ports": [{"protocol": "TCP", "port": API_PORT}]}],
        },
    }))
}

fn fingerprint(keys: &str) -> String {
    let hash = Sha256::digest(keys.as_bytes());
    hash[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn labels(name: &str) -> Value {
    json!({"app.kubernetes.io/name": "workspace", LABEL: name})
}

/// Everything `kubectl apply` keeps for a workspace, the volume aside,
/// which [`claim`] makes once. `keys` are the public keys sshd lets in, one
/// per line; none is fine for a workspace only the console's shells reach.
pub fn manifests(spec: &Spec, keys: &str) -> Vec<Value> {
    let obj = object(&spec.name);
    let labels = labels(&spec.name);
    let keys_map = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": obj, "namespace": NAMESPACE, "labels": labels},
        "data": {"authorized_keys": keys},
    });
    let mut requests = serde_json::Map::new();
    if let Some(cpu) = &spec.cpu {
        requests.insert("cpu".into(), json!(cpu));
    }
    if let Some(memory) = &spec.memory {
        requests.insert("memory".into(), json!(memory));
    }
    let mut pod = json!({
        // The prompt shows the workspace name, not the pod's generated one.
        "hostname": spec.name,
        "terminationGracePeriodSeconds": 10,
        // On runc, root and sudo in here are an unprivileged uid on the
        // node. On gVisor they're gVisor's, and runsc can't start a pod
        // in a user namespace yet (gvisor#13303).
        "hostUsers": spec.runtime_class.is_some(),
        // Nothing in a workspace talks to the API as the workspace.
        "automountServiceAccountToken": false,
        // Nor needs to know the cluster's Services.
        "enableServiceLinks": false,
        "containers": [{
            "name": CONTAINER,
            "image": spec.image,
            "imagePullPolicy": if spec.image.ends_with(":latest") { "Always" } else { "IfNotPresent" },
            "env": [
                {"name": "UZCODE_USER", "value": spec.user.name},
                {"name": "UZCODE_UID", "value": spec.user.uid.to_string()},
            ],
            "ports": [{"name": "ssh", "containerPort": SSH_PORT}],
            "resources": {"requests": requests},
            "readinessProbe": {"tcpSocket": {"port": SSH_PORT}, "periodSeconds": 5},
            "volumeMounts": [
                {"name": "home", "mountPath": "/home"},
                {"name": "keys", "mountPath": "/etc/uzcode", "readOnly": true},
            ],
        }],
        "volumes": [
            {"name": "home", "persistentVolumeClaim": {"claimName": obj}},
            {"name": "keys", "configMap": {"name": obj}},
        ],
    });
    if let Some(class) = &spec.runtime_class {
        pod["runtimeClassName"] = json!(class);
    }
    if spec.pull_secret {
        pod["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
    }
    if spec.zoned {
        pod["nodeSelector"] = json!({ZONE_LABEL: ZONE});
        pod["tolerations"] = json!([{
            "key": ZONE_TAINT_KEY, "operator": "Equal", "value": ZONE, "effect": "NoExecute",
        }]);
    }
    let deployment = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": obj, "namespace": NAMESPACE, "labels": labels},
        "spec": {
            "replicas": 1,
            // One volume, one pod: the old one goes before the new one starts.
            "strategy": {"type": "Recreate"},
            "selector": {"matchLabels": {LABEL: spec.name}},
            "template": {
                "metadata": {
                    "labels": labels,
                    "annotations": {KEYS_FINGERPRINT: fingerprint(keys)},
                },
                "spec": pod,
            },
        },
    });
    let service = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": obj, "namespace": NAMESPACE, "labels": labels},
        "spec": {
            "selector": {LABEL: spec.name},
            "ports": [{"name": "ssh", "port": SSH_PORT, "targetPort": "ssh"}],
        },
    });
    vec![keys_map, deployment, service]
}

/// The home volume of a workspace.
pub fn claim(spec: &Spec) -> Value {
    let mut claim = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {"name": object(&spec.name), "namespace": NAMESPACE, "labels": labels(&spec.name)},
        "spec": {
            "accessModes": ["ReadWriteOnce"],
            "resources": {"requests": {"storage": spec.size}},
        },
    });
    if let Some(class) = &spec.class {
        claim["spec"]["storageClassName"] = json!(class);
    }
    claim
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_namespace_requires_gvisor_once_the_workspaces_run_on_it() {
        let runc = namespace(None);
        assert_eq!(runc["metadata"]["labels"][ZONE_TAINT_KEY], ZONE);
        assert!(runc["metadata"]["labels"].get(SANDBOX_LABEL).is_none());
        let gvisor = namespace(Some(RUNTIME_CLASS));
        assert_eq!(gvisor["metadata"]["labels"][SANDBOX_LABEL], "required");
        assert_eq!(
            gvisor["metadata"]["labels"]["pod-security.kubernetes.io/enforce"],
            "baseline"
        );
    }

    #[test]
    fn a_stopped_workspace_starts_on_the_kernel_its_nodes_give_it() {
        let d = |replicas: u64, class: Option<&str>| {
            json!({"spec": {"replicas": replicas, "template": {"spec": {
                "runtimeClassName": class, "hostUsers": class.is_some()}}}})
        };
        let p = start_patch(&d(0, None), Some(RUNTIME_CLASS)).unwrap();
        assert_eq!(
            p["spec"]["template"]["spec"]["runtimeClassName"],
            RUNTIME_CLASS
        );
        assert_eq!(p["spec"]["template"]["spec"]["hostUsers"], true);
        // Back to runc, with its own user namespace.
        let p = start_patch(&d(0, Some(RUNTIME_CLASS)), None).unwrap();
        assert!(p["spec"]["template"]["spec"]["runtimeClassName"].is_null());
        assert_eq!(p["spec"]["template"]["spec"]["hostUsers"], false);
        // On it already, or running: nothing to do.
        assert!(start_patch(&d(0, Some(RUNTIME_CLASS)), Some(RUNTIME_CLASS)).is_none());
        assert!(start_patch(&d(1, None), Some(RUNTIME_CLASS)).is_none());
    }

    #[test]
    fn names_and_users() {
        assert!(valid_name("ada-2"));
        for bad in ["", "Ada", "-a", "a-", "a_b", &"a".repeat(51)] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert!(valid_user("_ci"));
        for bad in ["", "root", "Hamed", "1a", "a.b", &"a".repeat(33)] {
            assert!(!valid_user(bad), "{bad}");
        }
    }

    #[test]
    fn reads_the_nodes_kubectl_lists() {
        let list = json!({"items": [
            {"metadata": {"labels": {CONTROL_PLANE: "true"}},
             "spec": {"podCIDRs": ["10.42.0.0/24", "fd42::/64"]},
             "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.2"},
                                      {"type": "Hostname", "address": "cp-1"}]}},
            {"metadata": {"labels": {ZONE_LABEL: "workspace"}},
             "spec": {"taints": [{"key": ZONE_TAINT_KEY, "value": "workspace", "effect": "NoExecute"}]},
             "status": {"addresses": [{"address": "46.224.235.184"}]}},
            {"metadata": {}, "spec": {}, "status": {"addresses": [{"address": "116.203.18.39"}]}},
        ]});
        let n = nodes(&list);
        assert_eq!(n.len(), 3);
        assert!(n[0].control_plane && !n[0].zone_tainted);
        assert_eq!(n[0].addresses, ["10.0.0.2", "cp-1"]);
        assert_eq!(n[0].pod_cidrs.len(), 2);
        assert!(n[1].zone_tainted && n[1].zone == ZONE);
        assert!(zoned(&n));
        // The edge is on the plain worker: not the controller, not the zone.
        let edge = edge_nodes(&n);
        assert_eq!(edge.len(), 1);
        assert_eq!(edge[0].addresses, ["116.203.18.39"]);
        let p = network_policy(&n, &edge_ports(None));
        assert_eq!(
            p["spec"]["egress"][3]["to"],
            json!([{"ipBlock": {"cidr": "116.203.18.39/32"}}])
        );
    }

    #[test]
    fn with_no_keys_the_workspace_is_still_made() {
        let spec = Spec {
            name: "dev".into(),
            image: "git.example.com/ada/uzcode-base:latest".into(),
            user: User {
                name: "ada".into(),
                uid: DEFAULT_UID,
            },
            pull_secret: false,
            size: DEFAULT_SIZE.into(),
            class: None,
            cpu: None,
            memory: None,
            zoned: false,
            runtime_class: None,
        };
        let m = manifests(&spec, "");
        assert_eq!(m[0]["data"]["authorized_keys"], "");
        assert!(
            m[1]["spec"]["template"]["spec"]
                .get("imagePullSecrets")
                .is_none()
        );
        assert_eq!(
            claim(&spec)["spec"]["resources"]["requests"]["storage"],
            "20Gi"
        );
        // No RuntimeClass: runc, in a user namespace of its own.
        let pod = &m[1]["spec"]["template"]["spec"];
        assert!(pod.get("runtimeClassName").is_none());
        assert_eq!(pod["hostUsers"], false);
        // On gVisor, without one: runsc can't join it.
        let on_gvisor = Spec {
            runtime_class: Some(RUNTIME_CLASS.into()),
            ..spec
        };
        let m = manifests(&on_gvisor, "");
        let pod = &m[1]["spec"]["template"]["spec"];
        assert_eq!(pod["runtimeClassName"], "gvisor-workspace");
        assert_eq!(pod["hostUsers"], true);
    }

    fn node(name: &str, zone: &str, gvisor: bool) -> Node {
        Node {
            name: name.into(),
            zone: zone.into(),
            zone_tainted: !zone.is_empty() && zone != "worker",
            gvisor,
            ..Node::default()
        }
    }

    #[test]
    fn runs_on_gvisor_once_every_node_it_may_run_on_has_it() {
        // The zone's nodes are the ones that count.
        let nodes = [
            node("cp-1", "", false),
            node("ci-1", "ci", false),
            node("workspace-1", ZONE, true),
            node("workspace-2", ZONE, true),
        ];
        assert_eq!(runtime_class(&nodes).as_deref(), Some("gvisor-workspace"));
        assert!(without_gvisor(&nodes).is_empty());
        let nodes = [
            node("workspace-1", ZONE, true),
            node("workspace-2", ZONE, false),
        ];
        assert_eq!(runtime_class(&nodes), None);
        assert_eq!(without_gvisor(&nodes), ["workspace-2"]);
        // No zone: any node no zone keeps for itself.
        let nodes = [
            node("cp-1", "", true),
            node("worker-1", "worker", false),
            node("ci-1", "ci", false),
        ];
        assert_eq!(without_gvisor(&nodes), ["worker-1"]);
        assert_eq!(runtime_class(&nodes), None);
        assert_eq!(runtime_class(&[]), None);
    }

    #[test]
    fn those_that_drive_reach_the_controllers_api_only() {
        let at = |name: &str, control_plane: bool, addresses: &[&str]| Node {
            control_plane,
            addresses: addresses.iter().map(|a| a.to_string()).collect(),
            ..node(name, "", false)
        };
        let nodes = [
            at("cp-1", true, &["10.0.0.2", "2001:db8::2", "cp-1"]),
            at("cp-2", true, &["10.0.0.3"]),
            at("worker-1", false, &["10.0.0.9"]),
        ];
        let p = drive_policy(&nodes).unwrap();
        assert_eq!(p["metadata"]["namespace"], NAMESPACE);
        assert_eq!(
            p["spec"]["podSelector"],
            json!({"matchLabels": {"uzcode.ai/drives": "true"}})
        );
        // It opens nothing inwards and takes nothing back.
        assert_eq!(p["spec"]["policyTypes"], json!(["Egress"]));
        assert_eq!(
            p["spec"]["egress"],
            json!([{
                "to": [
                    {"ipBlock": {"cidr": "10.0.0.2/32"}},
                    {"ipBlock": {"cidr": "10.0.0.3/32"}},
                    {"ipBlock": {"cidr": "2001:db8::2/128"}},
                ],
                "ports": [{"protocol": "TCP", "port": 6443}],
            }])
        );
        // No controller known: no rule, rather than one to anywhere.
        assert!(drive_policy(&nodes[2..]).is_none());
    }

    #[test]
    fn the_class_only_goes_where_its_runtime_is() {
        let class = class_manifest();
        assert_eq!(class["kind"], "RuntimeClass");
        assert_eq!(class["metadata"]["name"], "gvisor-workspace");
        assert_eq!(class["handler"], "runsc-workspace");
        assert_eq!(
            class["scheduling"]["nodeSelector"],
            json!({"uzcode.ai/gvisor-workspace": "true"})
        );
    }

    #[test]
    fn reads_gvisor_off_the_nodes() {
        let list = json!({"items": [
            {"metadata": {"name": "a", "labels": {GVISOR_LABEL: "true"}}},
            {"metadata": {"name": "b", "labels": {GVISOR_LABEL: "false"}}},
            {"metadata": {"name": "c"}},
            // The edge's runtime only: from a uzcoded without sudo in there.
            {"metadata": {"name": "d", "labels": {"uzcode.ai/gvisor": "true"}}},
        ]});
        let n = nodes(&list);
        assert_eq!(n[0].name, "a");
        assert_eq!(
            n.iter().map(|n| n.gvisor).collect::<Vec<_>>(),
            [true, false, false, false]
        );
    }
}
