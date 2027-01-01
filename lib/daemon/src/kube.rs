// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Kubernetes on a host: the host as a k3s server (a controller), alone or
//! as one of an HA control plane, or as a k3s agent (a worker) that joins
//! a controller - and the settings file that says so.
//!
//! The settings are an ordinary file on the host, [`SETTINGS_PATH`],
//! written by `uz kube` (or, for a host enrolled from the console to run a
//! single-node cluster, by the callhome module from what the uzcode API
//! keeps for it, #145) and read by the daemon's kube module, which turns
//! them into k3s's own config file ([`K3S_CONFIG_PATH`]), installs k3s if
//! it isn't there and keeps it running. No file means Kubernetes is off.
//!
//! One controller is a cluster of its own (k3s with its built-in SQLite
//! datastore). An HA control plane is three or more: the first one is
//! started with `cluster-init` (embedded etcd), and every other one joins
//! it through [`Settings::server`] with the shared [`Settings::token`].
//! An existing single controller becomes the first of an HA control plane
//! the same way - k3s moves its data over to etcd when it restarts with
//! `cluster-init`.
//!
//! A worker ([`Settings::agent`]) runs pods and nothing else: it joins a
//! controller through [`Settings::server`] with the cluster's token, the
//! same way a controller joins the others.
//!
//! When the host is in the WireGuard mesh, the controllers talk to each
//! other over it: the node's address is its mesh address and pod traffic
//! between nodes rides the tunnel. Without the mesh, pod traffic is
//! encrypted by flannel's own WireGuard backend instead.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::error::{Context, Result};
use crate::net::parse_cidr;

/// Where the Kubernetes settings live on a host. Root-only: it holds the
/// cluster's join token.
pub const SETTINGS_PATH: &str = "/etc/uz/kube.toml";

/// k3s's own config file, rendered from the settings.
pub const K3S_CONFIG_PATH: &str = "/etc/rancher/k3s/config.yaml";

/// The admin kubeconfig a k3s server writes, which `uz kube connect`
/// copies to your machine.
pub const KUBECONFIG_PATH: &str = "/etc/rancher/k3s/k3s.yaml";

/// The join token a k3s server keeps, which more controllers and workers
/// need.
pub const TOKEN_PATH: &str = "/var/lib/rancher/k3s/server/token";

/// The Kubernetes API port.
pub const API_PORT: u16 = 6443;

/// The annotation a controller's daemon puts on its node: whether its API
/// takes the internet ([`API_OPEN`]) or only the nodes and the bastion
/// ([`API_LOCKED`]). `uz kube sync -C` reads it, since from a mesh member
/// 6443 goes through the bastion and a probe proves nothing.
pub const API_FROM_ANNOTATION: &str = "uzcode.ai/api-from";
pub const API_OPEN: &str = "open";
pub const API_LOCKED: &str = "locked";

/// What [`API_FROM_ANNOTATION`] says of a host with these settings: the
/// API is locked only while the host firewall is on and has a list.
pub fn api_state(settings: &Settings, firewall_on: bool) -> &'static str {
    if firewall_on && settings.api_from.is_some() {
        API_LOCKED
    } else {
        API_OPEN
    }
}

/// The annotation every node's daemon puts on its node: whether its SSH
/// takes the internet ([`API_OPEN`]) or only the bastion or the sources
/// `uz net firewall ssh-from` gave it ([`API_LOCKED`]). `uz kube sync -C`
/// reads it, since from a mesh member SSH goes through the bastion and a
/// probe proves nothing.
pub const SSH_FROM_ANNOTATION: &str = "uzcode.ai/ssh-from";

/// On a node: the Floating IPs its host answers on (its address
/// settings), comma-separated, so the autoscaler only gives the API's
/// IP to a controller that answers on it (#112).
/// `uz::kube::groups::FLOATING_IPS_ANNOTATION`, the same.
pub const FLOATING_IPS_ANNOTATION: &str = "uzcode.ai/floating-ips";
/// The uzcoded a node runs, `<version> <first 12 of its SHA-256>`, so
/// `uz kube group ls` shows it and `uz daemon install --group` knows
/// which nodes have a build (#132). `uz::kube::groups::UZCODED_ANNOTATION`,
/// the same.
pub const UZCODED_ANNOTATION: &str = "uzcode.ai/uzcoded";

/// What [`UZCODED_ANNOTATION`] says of the uzcoded running this.
pub fn uzcoded_running() -> String {
    use sha2::{Digest, Sha256};
    let sum: String = std::fs::read("/proc/self/exe")
        .map(|b| {
            Sha256::digest(&b)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        })
        .unwrap_or_default();
    format!(
        "{} {}",
        env!("UZCODE_VERSION"),
        sum.get(..12).unwrap_or("unknown")
    )
}

/// What [`SSH_FROM_ANNOTATION`] says of a host with these firewall
/// settings (`None` when they can't be read): SSH is locked only while the
/// firewall is on and lets SSH in from a list.
pub fn ssh_state(firewall: Option<&crate::firewall::Settings>) -> &'static str {
    match firewall {
        Some(f) if f.enabled && f.ssh_sources().is_some() => API_LOCKED,
        _ => API_OPEN,
    }
}

/// The interfaces pods reach the host through (the CNI bridge and
/// flannel's tunnels), which the firewall has to let in.
pub const POD_INTERFACES: [&str; 3] = ["cni0", "flannel.1", "flannel-wg"];

/// What `uz kube` asks of a host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Whether the host runs a k3s server. Off by default.
    #[serde(default)]
    pub enabled: bool,
    /// When turning it off, also uninstall k3s and remove its data.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub purge: bool,
    /// This host founds an HA control plane (embedded etcd).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cluster_init: bool,
    /// The host is a worker (a k3s agent), not a controller. It joins
    /// [`Settings::server`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub agent: bool,
    /// The API of the controller to join, e.g. `https://10.10.0.2:6443`.
    /// Empty for a single controller or the first of an HA one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    /// The secret every controller of the cluster shares.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    /// Extra names and addresses the API certificate is valid for - the
    /// ones kubectl reaches it by. The mesh address is always added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_san: Vec<String>,
    /// The addresses of the other nodes of the cluster, which the firewall
    /// lets in (etcd, kubelet and pod traffic between nodes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    /// Which of [`Settings::peers`] are controllers (empty when no other
    /// node is): they alone reach etcd. With it, the firewall lets the
    /// nodes in by port ([`inbound_rules`]); left out (`None`, a node `uz
    /// kube` set up before it kept the roles; `uz kube lock` fills it in),
    /// every peer gets in on every port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controllers: Option<Vec<String>>,
    /// Who else may reach the API on a controller, besides the other
    /// nodes ([`Settings::peers`]): addresses or CIDRs, e.g. a bastion's.
    /// Left out (`None`), the API is open to anyone; empty, only the
    /// nodes reach it. Set with `uz kube lock` / `uz kube unlock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_from: Option<Vec<String>>,
    /// The k3s version to run, e.g. `v1.31.4+k3s1`. Empty means the
    /// current stable release, installed once and then left alone.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// The cluster is set up the way ADR-0001 (docs/adr) wants it: k3s
    /// hardened along the CIS guide (restricted Pod Security by default,
    /// audit logs, Secrets encrypted at rest, seccomp by default, kernel
    /// defaults protected, no Traefik: Envoy Gateway is the edge), the controllers kept
    /// for the cluster's own pods, and the ingress zone guarded by an
    /// admission policy. Every node of a cluster has the same value, set
    /// when the cluster is founded.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hardened: bool,
    /// k3s's own Traefik is off on a controller, so Envoy Gateway (`uz
    /// kube sync`) is the edge, on a cluster founded without hardening
    /// (a hardened one never has Traefik). Set with `uz kube traefik off`,
    /// on every controller of the cluster.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_traefik: bool,
    /// The zone a worker is in ([`ZONES`]): its node is labelled
    /// [`ZONE_LABEL`]`=<zone>`, and a node of a [`TAINTED_ZONES`] zone is
    /// tainted ([`zone_taint`]) so only that zone's pods run there. Empty
    /// for none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub zone: String,
    /// Which of [`Settings::peers`] are in an untrusted zone
    /// ([`UNTRUSTED_ZONES`]: workspaces, CI): they reach the API (on a
    /// controller) and flannel, and nothing else of this node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untrusted: Vec<String>,
    /// The pod ranges (`podCIDR`) of the nodes in an untrusted zone. Their
    /// pods reach none of this host's addresses, and on their own node
    /// nothing they send goes on to another node or the cloud's metadata
    /// address ([`pod_guard_rules`]). NetworkPolicy doesn't reliably cover a
    /// pod talking to its host, so this is the host's own wall.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untrusted_pods: Vec<String>,
    /// The name the node registers under (k3s's `node-name`); the
    /// hostname when empty. A node of a group (ADR-0002) is named by
    /// whoever made its server, and its join record says so.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node_name: String,
    /// Labels the node registers with (k3s's `node-label`), as
    /// `key=value`: a group's node says its group, template, provider and
    /// location ([`GROUP_LABEL`], [`REGION_LABEL`], ...). Only what a
    /// kubelet may set on itself: nothing under kubernetes.io or k8s.io but
    /// the topology labels. Its zone ([`ZONE_LABEL`]) is the admin's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// On a controller: the API server takes ID tokens from this OpenID
    /// Connect issuer (uzcode.ai's, minted for each admin shell on the
    /// bastion, #140) and makes its [`Oidc::admins`] cluster-admins. None,
    /// the API takes no one but k3s's own certificates and tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<Oidc>,
    /// The Go soft memory limit k3s runs with (`GOMEMLIMIT`, #252): a
    /// size (`2200MiB`, `2GiB`), a share of the host's memory (`60%`), or
    /// `off`. Empty, a controller takes [`SERVER_MEMORY_SHARE`] of its
    /// memory and a worker none ([`gomemlimit`]). From the node group's
    /// `memory_limit` in groups.yaml.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub memory_limit: String,
}

/// The share of a controller's memory its k3s keeps its Go heap under
/// when [`Settings::memory_limit`] says nothing (#252): the API server
/// grows to most of a small node's memory otherwise, until the node
/// stalls and k3s loses its leases.
pub const SERVER_MEMORY_SHARE: u64 = 60;

/// The systemd drop-in that gives k3s its `GOMEMLIMIT`, for the unit at
/// `unit_path`: a drop-in, because the k3s installer rewrites the unit and
/// its `.env` file each time it runs.
pub fn memory_drop_in(unit_path: &str) -> String {
    format!("{unit_path}.d/uzcode-memory.conf")
}

/// The drop-in's body for `GOMEMLIMIT=limit`.
pub fn memory_drop_in_body(limit: &str) -> String {
    format!(
        "# Written by the uzcode daemon from memory_limit in {SETTINGS_PATH} (#252).\n\
         [Service]\nEnvironment=GOMEMLIMIT={limit}\n"
    )
}

/// The host's memory in bytes, from /proc/meminfo's text.
pub fn mem_total(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

/// What a [`Settings::memory_limit`] asks for on a host with `total`
/// bytes of memory: `None` for no limit, else the bytes.
fn memory_bytes(limit: &str, total: u64) -> Result<Option<u64>> {
    let limit = limit.trim();
    if limit == "off" {
        return Ok(None);
    }
    if let Some(share) = limit.strip_suffix('%') {
        let share: u64 = share
            .trim()
            .parse()
            .ok()
            .filter(|s| (1..=100).contains(s))
            .ok_or_else(|| err!("memory_limit {limit:?}: a share is 1% to 100%"))?;
        return Ok(Some(total / 100 * share));
    }
    let digits = limit
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(limit.len());
    let (number, unit) = limit.split_at(digits);
    let scale: u64 = match unit {
        "" | "B" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        "TiB" => 1 << 40,
        _ => bail!(
            "memory_limit {limit:?} should be a size (2200MiB, 2GiB), a share of the host's \
             memory (60%) or off"
        ),
    };
    let bytes = number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .ok_or_else(|| err!("memory_limit {limit:?} is not a size"))?;
    if bytes < 128 << 20 {
        bail!("memory_limit {limit:?} is less than k3s runs in (128MiB at the least)");
    }
    Ok(Some(bytes))
}

/// The `GOMEMLIMIT` k3s runs with under `settings` on a host with `total`
/// bytes of memory, in MiB as Go reads it (`2306MiB`); `None` for none.
pub fn gomemlimit(settings: &Settings, total: u64) -> Result<Option<String>> {
    let bytes = match settings.memory_limit.as_str() {
        "" if settings.agent => None,
        "" => Some(total / 100 * SERVER_MEMORY_SHARE),
        limit => memory_bytes(limit, total)?,
    };
    Ok(bytes.map(|b| format!("{}MiB", b >> 20)))
}

/// Who the API server takes ID tokens from ([`Settings::oidc`]), and who
/// of them is a cluster-admin. The same shape as the controllers group's
/// `oidc` in groups.yaml (`uz::kube::groups::Oidc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Oidc {
    /// An issuer outside the cluster, e.g. `https://api.uzcode.ai`, that
    /// the API server takes admin tokens from too (it reads its keys from
    /// its `/.well-known/openid-configuration`) until a token of the
    /// controllers' own signer has worked ([`crate::signer`], #152). Left
    /// out, the signer's only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    /// What a token has to be made out to (its `aud`) [default:
    /// kubernetes, what uzcode.ai's admin shells carry].
    #[serde(default = "default_client_id")]
    pub client_id: String,
    /// The accounts (the tokens' `sub`, a uzcode.ai account's id) bound
    /// to cluster-admin. A token for anyone else isn't taken at all.
    pub admins: Vec<String>,
}

/// The audience uzcode.ai's admin shell tokens carry.
pub const OIDC_CLIENT_ID: &str = "kubernetes";

fn default_client_id() -> String {
    OIDC_CLIENT_ID.into()
}

/// What the API server calls a token's account and its groups: the
/// claim with this in front, so `uzcode:<sub>` is never a name k3s or a
/// certificate uses.
pub const OIDC_PREFIX: &str = "uzcode:";

/// The API server's authentication config, which says whose tokens it
/// takes ([`Settings::oidc`]); it reads the file again when it changes.
pub const AUTHN_CONFIG_PATH: &str = "/etc/rancher/k3s/authentication.yaml";
/// The ClusterRoleBinding of the [`Oidc::admins`], which k3s applies.
pub const ADMINS_MANIFEST_PATH: &str = "/var/lib/rancher/k3s/server/manifests/uzcode-admins.yaml";
/// That binding's name.
pub const ADMINS_BINDING: &str = "uzcode-admins";

impl Oidc {
    pub fn validate(&self) -> Result<()> {
        let host = self.issuer.strip_prefix("https://").unwrap_or_default();
        let bad = host.is_empty() || self.issuer.ends_with('/') || self.issuer.contains(['?', '#']);
        if !self.issuer.is_empty() && bad {
            bail!(
                "oidc issuer {:?} should be an https:// URL without a trailing slash",
                self.issuer
            );
        }
        if self.client_id.trim().is_empty() {
            bail!("oidc needs a client_id");
        }
        if self.admins.is_empty() {
            bail!("oidc needs an admin: the uzcode.ai account (its id) that runs the cluster");
        }
        for admin in &self.admins {
            let fine = !admin.is_empty()
                && admin
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'));
            if !fine {
                bail!("oidc admin {admin:?} isn't an account id");
            }
        }
        Ok(())
    }

    /// The API server's AuthenticationConfiguration: tokens made out to
    /// the client id, for one of the admins only, named by `sub`, from the
    /// controllers' signer when it is up here (`signer`, [`crate::signer`])
    /// and from [`Oidc::issuer`] until a token of the signer's has worked.
    pub fn authentication_config(&self, signer: Option<&crate::signer::Local>) -> String {
        // CEL's strings in double quotes; an admin has none (validate).
        let admins: Vec<String> = self.admins.iter().map(|a| format!("\"{a}\"")).collect();
        let entry = |issuer: serde_json::Value, from: &str| {
            serde_json::json!({
                "issuer": issuer,
                "claimValidationRules": [{
                    "expression": format!("claims.sub in [{}]", admins.join(", ")),
                    "message": format!("only the cluster's admins log in with a token from {from}"),
                }],
                "claimMappings": {
                    "username": {"claim": "sub", "prefix": OIDC_PREFIX},
                    "groups": {"claim": "groups", "prefix": OIDC_PREFIX},
                },
            })
        };
        let mut jwt = Vec::new();
        if let Some(signer) = signer {
            jwt.push(entry(
                serde_json::json!({
                    "url": crate::signer::ISSUER,
                    "discoveryURL": crate::signer::DISCOVERY_URL,
                    "certificateAuthority": signer.ca,
                    "audiences": [self.client_id],
                }),
                "the controllers' signer",
            ));
        }
        let outside = !self.issuer.is_empty() && self.issuer != crate::signer::ISSUER;
        if outside && !signer.is_some_and(|s| s.proven) {
            jwt.push(entry(
                serde_json::json!({"url": self.issuer, "audiences": [self.client_id]}),
                &self.issuer,
            ));
        }
        let config = serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "AuthenticationConfiguration",
            "jwt": jwt,
        });
        format!(
            "# Written by the uzcode daemon from {SETTINGS_PATH} (the controllers group's oidc).\n{}",
            serde_yaml::to_string(&config).unwrap_or_default()
        )
    }

    /// Who the API server takes admin tokens from, for the journal.
    pub fn issuers(&self, signer: Option<&crate::signer::Local>) -> String {
        let config: serde_yaml::Value =
            serde_yaml::from_str(&self.authentication_config(signer)).unwrap_or_default();
        let urls: Vec<&str> = config["jwt"]
            .as_sequence()
            .map(|jwt| {
                jwt.iter()
                    .filter_map(|j| j["issuer"]["url"].as_str())
                    .collect()
            })
            .unwrap_or_default();
        if urls.is_empty() {
            "nobody".into()
        } else {
            urls.join(" and ")
        }
    }

    /// The admins, bound to cluster-admin.
    pub fn admins_manifest(&self) -> String {
        let subjects: Vec<serde_json::Value> = self
            .admins
            .iter()
            .map(|a| {
                serde_json::json!({
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "User",
                    "name": format!("{OIDC_PREFIX}{a}"),
                })
            })
            .collect();
        let binding = serde_json::json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": ADMINS_BINDING},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "cluster-admin",
            },
            "subjects": subjects,
        });
        format!(
            "# Written by the uzcode daemon from {SETTINGS_PATH} (the controllers group's oidc).\n{}",
            serde_yaml::to_string(&binding).unwrap_or_default()
        )
    }
}

/// The group a node is in, the hash of the group's template it was made
/// from, and the provider it runs on (ADR-0002; `uz::kube::groups`).
pub const GROUP_LABEL: &str = "uzcode.ai/group";
pub const TEMPLATE_LABEL: &str = "uzcode.ai/template";
pub const PROVIDER_LABEL: &str = "uzcode.ai/provider";
/// The provider location a node runs in (`fsn1`, `de-fra1`), and the
/// place within it, for placement (#105).
pub const REGION_LABEL: &str = "topology.kubernetes.io/region";
pub const TOPOLOGY_ZONE_LABEL: &str = "topology.kubernetes.io/zone";

/// Labels under these domains a kubelet may set on its own node: the
/// NodeRestriction plugin refuses any other kubernetes.io or k8s.io label,
/// and the kubelet won't start with one.
const KUBELET_LABELS: [&str; 5] = [
    "topology.kubernetes.io/region",
    "topology.kubernetes.io/zone",
    "kubernetes.io/arch",
    "kubernetes.io/os",
    "node.kubernetes.io/instance-type",
];

/// Whether a kubelet may give its own node the label `key`.
fn kubelet_may_set(key: &str) -> bool {
    let domain = key.split_once('/').map(|(d, _)| d).unwrap_or_default();
    let restricted = ["kubernetes.io", "k8s.io"]
        .iter()
        .any(|d| domain == *d || domain.ends_with(&format!(".{d}")));
    !restricted
        || KUBELET_LABELS.contains(&key)
        || domain == "kubelet.kubernetes.io"
        || domain == "node.kubernetes.io"
}

/// The label a server's join record carries ([`JoinRecord`]): the name of
/// the node it lets join. On a bootstrap token's Secret in kube-system, so
/// the record and the token are one thing, gone together.
pub const JOIN_LABEL: &str = "uzcode.ai/join";
/// The join record's annotations: the server's addresses (comma
/// separated), the zone its node goes in, and when it expires (seconds
/// since the epoch; the token's own `expiration` says the same to k3s).
pub const JOIN_ADDRESS_ANNOTATION: &str = "uzcode.ai/address";
pub const JOIN_ZONE_ANNOTATION: &str = "uzcode.ai/zone";
pub const JOIN_EXPIRES_ANNOTATION: &str = "uzcode.ai/expires";
/// On a controller's join record: `controller` ([`JoinRecord::controller`]);
/// on a new bastion's, `bastion` ([`JoinRecord::bastion`]).
pub const JOIN_ROLE_ANNOTATION: &str = "uzcode.ai/role";

/// The label k3s gives a controller's node. A kubelet can't set it on
/// itself, so it says who is a controller.
pub const CONTROL_PLANE_LABEL: &str = "node-role.kubernetes.io/control-plane";

/// A server on its way into the cluster (#91): whoever made it (`uz kube
/// group add`, the autoscaler) made a bootstrap token for it, single use
/// and short-lived, and wrote down where the server is and which zone its
/// node goes in. The controllers let it in by that address until its node
/// is there, then put the node in its zone and delete the record, which
/// is the token: nobody joins with it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinRecord {
    /// The bootstrap token's Secret, in kube-system.
    pub secret: String,
    pub node: String,
    pub addresses: Vec<String>,
    pub zone: String,
    /// Seconds since the epoch; 0 for never (a record we didn't write).
    pub expires: u64,
    /// A controller on its way in (#101): the controllers let it in on
    /// etcd's ports too, which it joins before it's a Node.
    pub controller: bool,
    /// A group's new bastion (#111): no node, it only checks in on the
    /// API, so it's let in as an untrusted zone's node is (the API and
    /// flannel), never on the rest.
    pub bastion: bool,
}

impl JoinRecord {
    pub fn expired(&self, now: u64) -> bool {
        self.expires != 0 && self.expires <= now
    }
}

/// The join records in `kubectl get secrets -n kube-system -l
/// uzcode.ai/join -o json`.
pub fn join_records(secrets: &serde_json::Value) -> Vec<JoinRecord> {
    let items = secrets["items"].as_array().cloned().unwrap_or_default();
    items
        .iter()
        .filter_map(|s| {
            let meta = &s["metadata"];
            let node = meta["labels"][JOIN_LABEL].as_str()?.to_string();
            let note = |key: &str| meta["annotations"][key].as_str().unwrap_or_default();
            Some(JoinRecord {
                secret: meta["name"].as_str()?.to_string(),
                node,
                addresses: note(JOIN_ADDRESS_ANNOTATION)
                    .split(',')
                    .map(str::trim)
                    .filter(|a| a.parse::<IpAddr>().is_ok())
                    .map(str::to_string)
                    .collect(),
                zone: note(JOIN_ZONE_ANNOTATION).to_string(),
                expires: note(JOIN_EXPIRES_ANNOTATION).parse().unwrap_or(0),
                controller: note(JOIN_ROLE_ANNOTATION) == "controller",
                bastion: note(JOIN_ROLE_ANNOTATION) == "bastion",
            })
        })
        .collect()
}

/// The ports the cluster publishes to anyone, as `"tcp:443"`, from
/// `kubectl get services -A -o json`: those of every `LoadBalancer`
/// Service, which ServiceLB answers on at the nodes' own addresses (the
/// edge's sites, mail, DNS and git over SSH, whatever its port). Sorted,
/// each once. The firewall holds every address to its limits on them
/// (#29).
pub fn published_ports(services: &serde_json::Value) -> Vec<String> {
    let mut ports: Vec<String> = services["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|svc| svc["spec"]["type"] == "LoadBalancer")
        .flat_map(|svc| svc["spec"]["ports"].as_array().cloned().unwrap_or_default())
        .filter_map(|p| {
            let port = p["port"].as_u64().filter(|p| (1..=65535).contains(p))?;
            let proto = match p["protocol"].as_str().unwrap_or("TCP") {
                "TCP" => "tcp",
                "UDP" => "udp",
                _ => return None,
            };
            Some(format!("{proto}:{port}"))
        })
        .collect();
    ports.sort();
    ports.dedup();
    ports
}

/// The cluster's nodes as the firewall sees them (#92): who to let in,
/// read from the Nodes (and, on a controller, the join records) instead of
/// a list delivered by hand, so a node that joins by itself is let in by
/// every other one, and one that's gone is let go.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Members {
    /// Every other node's addresses, and the servers on their way in.
    pub peers: Vec<String>,
    /// Which of them are controllers.
    pub controllers: Vec<String>,
    /// Which of them are in an untrusted zone ([`UNTRUSTED_ZONES`]).
    pub untrusted: Vec<String>,
    /// The pod ranges of the nodes in an untrusted zone.
    pub untrusted_pods: Vec<String>,
    /// This node is the edge, where the Envoys answer: in the ingress zone,
    /// or, while no node is, a worker in no tainted zone (as
    /// `uz::kube::cluster::edge_nodes` says). Its firewall closes the staff
    /// port ([`Staff`]).
    pub edge: bool,
}

impl Members {
    /// Whether the cluster said nothing about the other nodes.
    pub fn no_nodes(&self) -> bool {
        self.peers.is_empty()
            && self.controllers.is_empty()
            && self.untrusted.is_empty()
            && self.untrusted_pods.is_empty()
    }
}

/// The [`Members`] in `kubectl get nodes -o json` and the join records
/// `joins` (those not yet expired at `now`), leaving out the addresses of
/// the node called `own` (but not its pods, when it's untrusted). A node is untrusted when its zone label, its zone taint (which
/// it registers with, before it has the label) or its join record says an
/// untrusted zone.
pub fn members(nodes: &serde_json::Value, joins: &[JoinRecord], own: &str, now: u64) -> Members {
    let mut m = Members::default();
    let push = |list: &mut Vec<String>, item: &str| {
        if !list.iter().any(|i| i == item) {
            list.push(item.to_string());
        }
    };
    let items = nodes["items"].as_array().cloned().unwrap_or_default();
    m.edge = edge_node(&items, own);
    for node in &items {
        let name = node["metadata"]["name"].as_str().unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        // The node's own pods are guarded like any other's, but it doesn't
        // let itself in.
        let itself = name == own;
        let labels = &node["metadata"]["labels"];
        let controller = labels[CONTROL_PLANE_LABEL].as_str() == Some("true");
        let taint_zone = node["spec"]["taints"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|t| t["key"].as_str() == Some(ZONE_TAINT_KEY))
            .and_then(|t| t["value"].as_str());
        let record_zone = joins
            .iter()
            .find(|j| j.node == name)
            .map(|j| j.zone.as_str());
        let untrusted = [labels[ZONE_LABEL].as_str(), taint_zone, record_zone]
            .iter()
            .flatten()
            .any(|z| UNTRUSTED_ZONES.contains(z));
        let addresses = node["status"]["addresses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| matches!(a["type"].as_str(), Some("InternalIP" | "ExternalIP")))
            .filter_map(|a| a["address"].as_str())
            .filter(|a| a.parse::<IpAddr>().is_ok());
        for addr in addresses.filter(|_| !itself) {
            push(&mut m.peers, addr);
            if controller {
                push(&mut m.controllers, addr);
            }
            if untrusted {
                push(&mut m.untrusted, addr);
            }
        }
        if untrusted {
            let ranges = node["spec"]["podCIDRs"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(std::iter::once(&node["spec"]["podCIDR"]))
                .filter_map(|r| r.as_str())
                .filter(|r| parse_cidr(r).is_ok())
                .map(str::to_string)
                .collect::<Vec<_>>();
            for range in ranges {
                push(&mut m.untrusted_pods, &range);
            }
        }
    }
    for join in joins.iter().filter(|j| !j.expired(now) && j.node != own) {
        for addr in &join.addresses {
            push(&mut m.peers, addr);
            if join.controller {
                push(&mut m.controllers, addr);
            }
            if join.bastion || UNTRUSTED_ZONES.contains(&join.zone.as_str()) {
                push(&mut m.untrusted, addr);
            }
        }
    }
    m
}

/// Whether the node called `own` among `nodes` (`kubectl get nodes -o
/// json`'s items) is the edge ([`Members::edge`]): labelled into the
/// ingress zone; or, while no node is, no controller and in no tainted
/// zone.
fn edge_node(nodes: &[serde_json::Value], own: &str) -> bool {
    let zone =
        |n: &serde_json::Value| n["metadata"]["labels"][ZONE_LABEL].as_str() == Some(ZONE_INGRESS);
    let Some(node) = nodes.iter().find(|n| n["metadata"]["name"] == own) else {
        return false;
    };
    if nodes.iter().any(zone) {
        return zone(node);
    }
    let controller = node["metadata"]["labels"][CONTROL_PLANE_LABEL].as_str() == Some("true");
    let tainted = node["spec"]["taints"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|t| t["key"].as_str() == Some(ZONE_TAINT_KEY));
    !controller && !tainted
}

/// The namespace the edge's Envoys run in (`uz::kube::roles::envoy_gateway::NAMESPACE`).
pub const EDGE_NAMESPACE: &str = "envoy-gateway-system";

/// On the edge's `LoadBalancer` Service: the port the `staff` zone's routes
/// answer on (ADR-0001, #185), and who may reach it, as `uz kube sync -t
/// envoy_gateway` puts them there (`uz::kube::roles::envoy_gateway`, the
/// same names). The bastions' Floating IPs, space-separated.
pub const STAFF_PORT_ANNOTATION: &str = "uzcode.ai/staff-port";
pub const STAFF_SOURCES_ANNOTATION: &str = "uzcode.ai/staff-sources";

/// The annotation an edge node's daemon puts on its node: whether its
/// firewall keeps the staff port ([`Staff`]) to the bastions
/// ([`API_LOCKED`]) or not ([`API_OPEN`]). `uz kube sync -C -t isolation`
/// reads it, since from a mesh member the port goes through the bastion
/// and a probe of the Floating IPs proves nothing.
pub const STAFF_FROM_ANNOTATION: &str = "uzcode.ai/staff-from";

/// The `staff` zone's port on the edge (#187): Envoy lets only the
/// bastions through it, and the edge nodes' firewall keeps everyone else
/// from even reaching Envoy there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staff {
    pub port: u16,
    /// The addresses or CIDRs let in: the bastions' Floating IPs. Empty,
    /// nobody but the cluster.
    pub from: Vec<String>,
}

/// The [`Staff`] port the edge's Service says (`kubectl get services -A
/// -o json`): the `LoadBalancer` Service in [`EDGE_NAMESPACE`] with
/// [`STAFF_PORT_ANNOTATION`]. Nobody else's Service is believed. A source
/// that is no address or CIDR is left out. `None` when no Service says.
pub fn staff_of(services: &serde_json::Value) -> Option<Staff> {
    services["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|svc| {
            svc["metadata"]["namespace"] == EDGE_NAMESPACE && svc["spec"]["type"] == "LoadBalancer"
        })
        .find_map(|svc| {
            let notes = &svc["metadata"]["annotations"];
            let port = notes[STAFF_PORT_ANNOTATION]
                .as_str()?
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)?;
            let mut from: Vec<String> = notes[STAFF_SOURCES_ANNOTATION]
                .as_str()
                .unwrap_or_default()
                .split([' ', ','])
                .filter(|s| s.parse::<IpAddr>().is_ok() || parse_cidr(s).is_ok())
                .map(str::to_string)
                .collect();
            from.dedup();
            Some(Staff { port, from })
        })
}

/// What a controller does about a join record ([`admissions`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admit {
    /// The node is there: put it in its zone (none for an empty one) and
    /// delete the record, which is its token.
    Place {
        node: String,
        zone: String,
        secret: String,
    },
    /// Nobody joined with it in time: delete it.
    Expire { node: String, secret: String },
}

/// What to do about each join record, given the Nodes in `kubectl get
/// nodes -o json`, at `now`. A record whose node isn't there and that
/// hasn't expired waits.
pub fn admissions(records: &[JoinRecord], nodes: &serde_json::Value, now: u64) -> Vec<Admit> {
    let names: Vec<&str> = nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n["metadata"]["name"].as_str())
        .collect();
    records
        .iter()
        .filter_map(|r| {
            if names.contains(&r.node.as_str()) {
                Some(Admit::Place {
                    node: r.node.clone(),
                    zone: r.zone.clone(),
                    secret: r.secret.clone(),
                })
            } else if r.expired(now) {
                Some(Admit::Expire {
                    node: r.node.clone(),
                    secret: r.secret.clone(),
                })
            } else {
                None
            }
        })
        .collect()
}

/// Where the autoscaler runs (`uz::kube::groups::NAMESPACE`), and the
/// Secret there each controller keeps what a new controller joins with in
/// (`uz::kube::groups::CONTROLLER_JOIN`), under its node's name.
pub const AUTOSCALER_NAMESPACE: &str = "uz-autoscaler";
pub const CONTROLLER_JOIN: &str = "controller-join";
/// The Secret there each controller that calls home keeps its
/// [`Enroller`] in, under its node's name (`uz::kube::groups::CALLHOME`),
/// so the nodes made after it call home too (#139).
pub const CALLHOME: &str = "uzcode-callhome";

/// What a new node is enrolled with uzcode.ai with, as a controller that
/// calls home has it: `uz::kube::join::Enroller`, the same shape (a test on
/// each side pins it). Whoever makes the node asks the API with it for a
/// one-time token its bundle carries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enroller {
    pub endpoint: String,
    pub secret: String,
}

/// What a new controller joins with (#101), as this controller has it:
/// `uz::kube::join::ControllerJoin`, the same shape (a test on each side
/// pins it). The autoscaler makes a new controller with it, add first,
/// when one is replaced.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerJoin {
    /// The cluster's server token: a bootstrap token joins agents only.
    pub token: String,
    /// The API's allow-list as delivered here (#60): `None` for open.
    pub api_from: Option<Vec<String>>,
    /// The names the API's certificate has besides any node's own
    /// address: those every controller shares.
    pub tls_san: Vec<String>,
    pub hardened: bool,
    pub no_traefik: bool,
    /// Whose tokens the API takes ([`Settings::oidc`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<Oidc>,
}

impl ControllerJoin {
    /// What a controller with `settings` and the server `token` keeps,
    /// given `kubectl get nodes -o json`: its TLS names but the nodes'
    /// addresses (each controller's own is its own).
    pub fn of(settings: &Settings, token: &str, nodes: &serde_json::Value) -> ControllerJoin {
        let addresses: Vec<&str> = nodes["items"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|n| n["status"]["addresses"].as_array().into_iter().flatten())
            .filter_map(|a| a["address"].as_str())
            .collect();
        ControllerJoin {
            token: token.trim().to_string(),
            api_from: settings.api_from.clone(),
            tls_san: settings
                .tls_san
                .iter()
                .filter(|s| !addresses.contains(&s.as_str()))
                .cloned()
                .collect(),
            hardened: settings.hardened,
            no_traefik: settings.no_traefik,
            oidc: settings.oidc.clone(),
        }
    }
}

/// The zones a worker can be in (ADR-0001): `ingress` runs the edge
/// proxies and nothing else, `worker` the product, `workspace` the
/// workspaces (`uz ws`) and `ci` the CI jobs.
pub const ZONES: [&str; 4] = [ZONE_INGRESS, ZONE_WORKER, ZONE_WORKSPACE, ZONE_CI];
pub const ZONE_INGRESS: &str = "ingress";
pub const ZONE_WORKER: &str = "worker";
pub const ZONE_WORKSPACE: &str = "workspace";
pub const ZONE_CI: &str = "ci";

/// The zones whose nodes are tainted ([`zone_taint`]), so only pods of a
/// namespace labelled [`ZONE_TAINT_KEY`]`=<zone>` run there
/// ([`zones_policy`]).
pub const TAINTED_ZONES: [&str; 3] = [ZONE_INGRESS, ZONE_WORKSPACE, ZONE_CI];

/// The zones that run code nobody vouched for: their nodes reach the rest
/// of the cluster on the API and flannel only ([`Settings::untrusted`]).
pub const UNTRUSTED_ZONES: [&str; 2] = [ZONE_WORKSPACE, ZONE_CI];

/// What a node of `zone` is tainted with, if its zone is tainted.
/// `NoExecute`, not `NoSchedule`, so a pod bound to the node by name,
/// past the scheduler, doesn't stay either.
pub fn zone_taint(zone: &str) -> Option<String> {
    TAINTED_ZONES
        .contains(&zone)
        .then(|| format!("{ZONE_TAINT_KEY}={zone}:NoExecute"))
}

/// The node label saying which zone a node is in. A kubelet can't set a
/// `node-restriction.kubernetes.io/` label on its own node (the
/// NodeRestriction admission plugin stops it), so a compromised node
/// can't move itself into another zone: `uz kube` sets it as the admin.
pub const ZONE_LABEL: &str = "node-restriction.kubernetes.io/zone";

/// ServiceLB (k3s's `LoadBalancer`) runs only on nodes with this label
/// once any node has it, so `uz kube` gives it the ingress nodes: the
/// edge's ports answer there and nowhere else.
pub const ENABLE_LB_LABEL: &str = "svccontroller.k3s.cattle.io/enablelb";

/// The taint key of a zone's nodes, and the namespace label that lets a
/// namespace's pods tolerate it ([`zones_policy`]).
pub const ZONE_TAINT_KEY: &str = "uzcode.ai/zone";

/// What a hardened controller is tainted with, so only the cluster's own
/// pods (which tolerate it) run next to etcd.
pub const CONTROLLER_TAINT: &str = "CriticalAddonsOnly=true:NoExecute";

/// The controllers' zone (#151). Root on a controller reads every Secret
/// already (etcd and its key are on its disk), so the controllers run the
/// control plane and what reads every Secret, and nothing else: each
/// controller's daemon taints its node [`ZONE_TAINT_KEY`]`=controllers`
/// ([`controller_taint_step`]), a taint the zones' policy guards like the
/// [`TAINTED_ZONES`]' (unlike `CriticalAddonsOnly`, which any pod may
/// tolerate). Not a zone a worker can be put in.
pub const ZONE_CONTROLLERS: &str = "controllers";

/// The namespace label that lets a namespace's pods tolerate a zone besides
/// its own ([`ZONE_TAINT_KEY`]): `uzcode.ai/zone-<zone>=true`. The edge's
/// namespace is in the ingress zone and runs its controller on the
/// controllers, so one label isn't enough.
pub const ALSO_ZONE_PREFIX: &str = "uzcode.ai/zone-";

/// When a controller's daemon tainted its node (seconds since the epoch),
/// so the next controller waits for the pods it threw out to land.
pub const TAINTED_AT_ANNOTATION: &str = "uzcode.ai/tainted-at";

/// How long a controller waits after another one was tainted before it
/// taints itself: one controller's pods move at a time.
pub const CONTROLLERS_SETTLE: u64 = 300;

/// What a controller's node is tainted with ([`ZONE_CONTROLLERS`]).
pub fn controller_zone_taint() -> String {
    format!("{ZONE_TAINT_KEY}={ZONE_CONTROLLERS}:NoExecute")
}

/// What a controller's daemon does about its node's taint
/// ([`controller_taint_step`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerTaint {
    /// The node has it.
    Tainted,
    /// Not yet, for this reason.
    Wait(String),
    /// Taint it now.
    Taint,
}

/// Whether the node is tainted into the controllers' zone.
fn has_controller_taint(node: &serde_json::Value) -> bool {
    node["spec"]["taints"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|t| t["key"] == ZONE_TAINT_KEY && t["value"] == ZONE_CONTROLLERS)
}

fn node_ready(node: &serde_json::Value) -> bool {
    node["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["type"] == "Ready" && c["status"] == "True")
}

/// Whether `pod` may only run on a controller: its node selector or its
/// required node affinity asks for [`CONTROL_PLANE_LABEL`].
fn pinned_to_controllers(pod: &serde_json::Value) -> bool {
    let spec = &pod["spec"];
    if spec["nodeSelector"][CONTROL_PLANE_LABEL].is_string() {
        return true;
    }
    spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
        ["nodeSelectorTerms"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|t| t["matchExpressions"].as_array().cloned().unwrap_or_default())
        .any(|e| {
            e["key"] == CONTROL_PLANE_LABEL && matches!(e["operator"].as_str(), Some("In" | "Exists"))
        })
}

/// Whether `pod` tolerates [`controller_zone_taint`].
pub fn tolerates_controllers(pod: &serde_json::Value) -> bool {
    pod["spec"]["tolerations"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|t| {
            let key = t["key"].as_str().unwrap_or_default();
            let exists = t["operator"] == "Exists";
            let effect = t["effect"].as_str().unwrap_or_default();
            let matches = (key.is_empty() && exists)
                || (key == ZONE_TAINT_KEY && (exists || t["value"] == ZONE_CONTROLLERS));
            matches && (effect.is_empty() || effect == "NoExecute")
        })
}

/// What the controller `own` does about its taint ([`ZONE_CONTROLLERS`]),
/// given `kubectl get nodes -o json`, the pods on its node, at `now`. It
/// taints itself once:
/// - a worker without a zone's taint is Ready to take what runs here (a
///   cluster of controllers alone keeps running everything on them);
/// - every pod here that may only run on a controller tolerates the taint
///   (`uz kube sync` gives them the toleration), so none is thrown out
///   with nowhere to go;
/// - it's its turn: the first, by name, of the Ready controllers not yet
///   tainted, [`CONTROLLERS_SETTLE`] after the last one was, so one
///   controller's pods move at a time.
pub fn controller_taint_step(
    nodes: &serde_json::Value,
    own_pods: &serde_json::Value,
    own: &str,
    now: u64,
) -> ControllerTaint {
    let items = nodes["items"].as_array().cloned().unwrap_or_default();
    let name = |n: &serde_json::Value| {
        n["metadata"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    let controller = |n: &serde_json::Value| n["metadata"]["labels"][CONTROL_PLANE_LABEL] == "true";
    let Some(node) = items.iter().find(|n| name(n) == own) else {
        return ControllerTaint::Wait(format!("node {own} isn't registered yet"));
    };
    if has_controller_taint(node) {
        return ControllerTaint::Tainted;
    }
    let worker = items.iter().any(|n| {
        let blocking = n["spec"]["taints"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|t| matches!(t["effect"].as_str(), Some("NoSchedule" | "NoExecute")));
        !controller(n) && node_ready(n) && n["spec"]["unschedulable"] != true && !blocking
    });
    if !worker {
        return ControllerTaint::Wait(
            "no Ready worker without a zone's taint to take what runs on the controllers".into(),
        );
    }
    let kept: Vec<String> = own_pods["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed")))
        .filter(|p| pinned_to_controllers(p) && !tolerates_controllers(p))
        .map(|p| {
            format!(
                "{}/{}",
                p["metadata"]["namespace"].as_str().unwrap_or_default(),
                p["metadata"]["name"].as_str().unwrap_or_default()
            )
        })
        .collect();
    if !kept.is_empty() {
        return ControllerTaint::Wait(format!(
            "{} only run on the controllers and don't tolerate {} yet (`uz kube sync` gives them \
             the toleration)",
            kept.join(", "),
            controller_zone_taint()
        ));
    }
    let mut waiting: Vec<String> = items
        .iter()
        .filter(|n| controller(n) && node_ready(n) && !has_controller_taint(n))
        .map(name)
        .collect();
    waiting.sort();
    if let Some(first) = waiting.first().filter(|f| *f != own) {
        return ControllerTaint::Wait(format!("{first} is tainted first"));
    }
    let last = items
        .iter()
        .filter(|n| controller(n) && has_controller_taint(n))
        .filter_map(|n| {
            n["metadata"]["annotations"][TAINTED_AT_ANNOTATION]
                .as_str()?
                .parse::<u64>()
                .ok()
        })
        .max();
    if let Some(at) = last.filter(|at| now < at + CONTROLLERS_SETTLE) {
        return ControllerTaint::Wait(format!(
            "another controller was tainted {}s ago; its pods land first",
            now.saturating_sub(at)
        ));
    }
    ControllerTaint::Taint
}

/// The kernel settings a kubelet with `protect-kernel-defaults` insists
/// on, and where the daemon puts them.
pub const SYSCTL_PATH: &str = "/etc/sysctl.d/90-kubelet.conf";
pub const SYSCTLS: &str = "# Written by the uzcode daemon: what a hardened kubelet wants.\n\
vm.panic_on_oom=0\n\
vm.overcommit_memory=1\n\
kernel.panic=10\n\
kernel.panic_on_oops=1\n";

/// The Pod Security admission config of a hardened controller.
pub const PSA_PATH: &str = "/etc/rancher/k3s/psa.yaml";
/// The API server's audit policy on a hardened controller.
pub const AUDIT_POLICY_PATH: &str = "/etc/rancher/k3s/audit.yaml";
/// Where the API server writes its audit log.
pub const AUDIT_LOG_DIR: &str = "/var/lib/rancher/k3s/server/logs";
/// k3s's own server directory, and the manifests it applies by itself.
pub const SERVER_DIR: &str = "/var/lib/rancher/k3s/server";
pub const MANIFESTS_DIR: &str = "/var/lib/rancher/k3s/server/manifests";
/// The manifest with the zone policy and the network policies.
pub const HARDENING_MANIFEST_PATH: &str =
    "/var/lib/rancher/k3s/server/manifests/uzcode-hardening.yaml";

/// Restricted Pod Security everywhere but kube-system, where the
/// cluster's own pods run. A namespace that needs more says so with the
/// `pod-security.kubernetes.io/enforce` label.
pub const PSA: &str = "# Written by the uzcode daemon (uz kube --hardened).
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: PodSecurity
  configuration:
    apiVersion: pod-security.admission.config.k8s.io/v1
    kind: PodSecurityConfiguration
    defaults:
      enforce: restricted
      enforce-version: latest
      audit: restricted
      audit-version: latest
      warn: restricted
      warn-version: latest
    exemptions:
      usernames: []
      runtimeClasses: []
      namespaces: [kube-system]
";

/// Who did what to the cluster, without request bodies (so no Secret
/// ever lands in the log).
pub const AUDIT_POLICY: &str = "# Written by the uzcode daemon (uz kube --hardened).
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
- level: None
  nonResourceURLs: ['/healthz*', '/livez*', '/readyz*', '/version']
- level: Metadata
";

/// The name of the admission policy (and its binding) that guards the
/// zones ([`zones_policy`]).
pub const ZONES_POLICY: &str = "uzcode-zones";

/// Which tolerations a pod may have, as a CEL expression over one
/// toleration `t` of a pod in namespace `namespaceObject`: one that can't
/// match a `NoExecute` taint, or one of a key other than the zones', or
/// the zone taint of the namespace's own zone, by value: the zone its
/// `uzcode.ai/zone` label says, or one it's let into besides
/// (`uzcode.ai/zone-<zone>=true`, [`ALSO_ZONE_PREFIX`]). Never every
/// taint, nor every zone.
pub const ZONE_TOLERATION_CEL: &str =
    "has(t.effect) && t.effect != '' && t.effect != 'NoExecute' ||
has(t.key) && t.key != '' && t.key != 'uzcode.ai/zone' ||
has(t.key) && t.key == 'uzcode.ai/zone' &&
  (!has(t.operator) || t.operator == '' || t.operator == 'Equal') && has(t.value) &&
  has(namespaceObject.metadata.labels) &&
  ('uzcode.ai/zone' in namespaceObject.metadata.labels &&
    namespaceObject.metadata.labels['uzcode.ai/zone'] == t.value ||
   ('uzcode.ai/zone-' + t.value) in namespaceObject.metadata.labels &&
    namespaceObject.metadata.labels['uzcode.ai/zone-' + t.value] == 'true')";

/// The admission policy that keeps every zone ([`TAINTED_ZONES`]) to its
/// own pods: a pod tolerates a zone's taint only in a namespace labelled
/// [`ZONE_TAINT_KEY`]`=<zone>`, and no pod outside kube-system tolerates
/// every taint. Part of a hardened controller's manifest, and applied by
/// `uz kube` when it puts a node in a zone, so a cluster founded without
/// hardening is guarded as soon as it has zones.
pub fn zones_policy() -> String {
    let cel = ZONE_TOLERATION_CEL.replace('\n', "\n        ");
    format!(
        "# Written by uz kube: a pod tolerates a zone's taint ({ZONE_TAINT_KEY}=<zone>)
# only in a namespace labelled {ZONE_TAINT_KEY}=<zone> or {ALSO_ZONE_PREFIX}<zone>=true,
# and never every taint.
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: {ZONES_POLICY}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: ['']
      apiVersions: [v1]
      operations: [CREATE, UPDATE]
      resources: [pods]
  validations:
  - expression: >-
      !has(object.spec.tolerations) ||
      object.spec.tolerations.all(t,
        {cel})
    message: >-
      a pod may tolerate only the zone of its namespace (label {ZONE_TAINT_KEY}=<zone>,
      or {ALSO_ZONE_PREFIX}<zone>=true; toleration {ZONE_TAINT_KEY}=<zone> by value),
      and never every taint
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: {ZONES_POLICY}
spec:
  policyName: {ZONES_POLICY}
  validationActions: [Deny]
  matchResources:
    namespaceSelector:
      matchExpressions:
      - key: kubernetes.io/metadata.name
        operator: NotIn
        values: [kube-system]
"
    )
}

/// What a hardened controller applies to the cluster itself: the
/// admission policy that keeps each zone to its own pods
/// ([`zones_policy`]), and network policies for the namespaces k3s brings
/// (k3s enforces them but ships none).
pub fn hardening_manifest() -> String {
    format!(
        "# Written by the uzcode daemon (uz kube --hardened); k3s applies it.
{}---
{NETWORK_POLICIES}",
        zones_policy()
    )
}

/// Network policies for the namespaces k3s brings.
const NETWORK_POLICIES: &str = "apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: intra-namespace
  namespace: kube-system
spec:
  podSelector: {}
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: kube-system
spec:
  podSelector:
    matchLabels:
      k8s-app: kube-dns
  policyTypes: [Ingress]
  ingress:
  - ports:
    - {port: 53, protocol: TCP}
    - {port: 53, protocol: UDP}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-metrics-server
  namespace: kube-system
spec:
  podSelector:
    matchLabels:
      k8s-app: metrics-server
  policyTypes: [Ingress]
  ingress:
  - {}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: intra-namespace
  namespace: default
spec:
  podSelector: {}
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: default
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: intra-namespace
  namespace: kube-public
spec:
  podSelector: {}
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-public
";

/// Whether `token` is a bootstrap token (`k3s token create`), which
/// only joins a worker and expires, rather than the cluster's server
/// token, which is admin to the whole cluster. A secure token is
/// `K10<ca-hash>::<credentials>`; a bootstrap token's credentials are
/// `<6 chars>.<16 chars>`, the server token's `server:<password>`.
pub fn is_bootstrap_token(token: &str) -> bool {
    let creds = token.rsplit("::").next().unwrap_or(token);
    let ok = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    matches!(creds.split_once('.'), Some((id, secret)) if ok(id, 6) && ok(secret, 16))
}

impl Settings {
    /// Read the settings at `path`. A missing file is Kubernetes off, not
    /// an error.
    pub fn load(path: &str) -> Result<Settings> {
        let body = match std::fs::read_to_string(path) {
            Ok(body) => body,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Settings::default()),
            Err(e) => bail!("read {path}: {e}"),
        };
        Settings::parse(&body).with_ctx(|| format!("parse {path}"))
    }

    pub fn parse(body: &str) -> Result<Settings> {
        let settings: Settings = toml::from_str(body).ctx("parse kube settings")?;
        settings.validate()?;
        Ok(settings)
    }

    /// Encode the settings the way [`SETTINGS_PATH`] holds them.
    pub fn encode(&self) -> Result<String> {
        self.validate()?;
        let body = toml::to_string(self).ctx("encode kube settings")?;
        Ok(format!(
            "# Written by `uz kube`; the uzcode daemon reads it and runs k3s.\n\
             # Edit with `uz kube`, not by hand.\n\n{body}"
        ))
    }

    pub fn validate(&self) -> Result<()> {
        if self.cluster_init && !self.server.is_empty() {
            bail!("a controller either founds the cluster or joins one, not both");
        }
        if self.agent && self.cluster_init {
            bail!("a worker can't found a cluster; it joins one");
        }
        if self.agent && self.enabled && self.server.is_empty() {
            bail!("a worker needs the controller to join");
        }
        if !self.server.is_empty() && self.token.is_empty() {
            bail!("joining {} needs the cluster's token", self.server);
        }
        if !self.server.is_empty() && !self.server.starts_with("https://") {
            bail!("server {:?} must be an https:// URL", self.server);
        }
        for peer in self
            .peers
            .iter()
            .chain(self.controllers.iter().flatten())
            .chain(&self.untrusted)
        {
            if peer.parse::<IpAddr>().is_err() && parse_cidr(peer).is_err() {
                bail!("peer {peer:?} is not an IP address");
            }
        }
        for range in &self.untrusted_pods {
            if parse_cidr(range).is_err() {
                bail!("untrusted_pods {range:?} is not a CIDR");
            }
        }
        for source in self.api_from.iter().flatten() {
            if source.parse::<IpAddr>().is_err() && parse_cidr(source).is_err() {
                bail!("api_from {source:?} is not an IP address or CIDR");
            }
        }
        if !self.version.is_empty() && !self.version.starts_with('v') {
            bail!("version {:?} should look like v1.31.4+k3s1", self.version);
        }
        if !self.zone.is_empty() && !ZONES.contains(&self.zone.as_str()) {
            bail!("zone {:?} is not one of {}", self.zone, ZONES.join(", "));
        }
        if !self.zone.is_empty() && !self.agent {
            bail!("only a worker is put in a zone; the controllers are a zone of their own");
        }
        for label in &self.labels {
            let Some((key, _)) = label.split_once('=') else {
                bail!("label {label:?} should look like key=value");
            };
            if key.is_empty() || !kubelet_may_set(key) {
                bail!(
                    "label {label:?} is not one a node may set on itself (nothing under \
                     kubernetes.io or k8s.io but the topology labels); the admin sets it"
                );
            }
        }
        if self
            .node_name
            .contains(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
        {
            bail!("node_name {:?} is not a node name", self.node_name);
        }
        if let Some(oidc) = &self.oidc {
            if self.agent {
                bail!("only a controller takes OpenID Connect tokens; a worker serves no API");
            }
            oidc.validate()?;
        }
        if !self.memory_limit.is_empty() {
            memory_bytes(&self.memory_limit, 1 << 40)?;
        }
        Ok(())
    }

    /// These settings with the cluster's [`Members`] added: the nodes it
    /// has now, besides the ones `uz kube` delivered. A delivered peer
    /// that was a node (it is in `seen`, [`seen_peers`]) and isn't any more
    /// is let go: its node left, and its address may be someone else's
    /// next. Nothing changes while the node isn't one, or the cluster said
    /// nothing.
    pub fn with_members(&self, m: &Members, seen: &[String]) -> Settings {
        let mut s = self.clone();
        if !s.enabled || m.no_nodes() {
            return s;
        }
        let gone = self.gone_peers(m, seen);
        let keep = |list: &mut Vec<String>| list.retain(|p| !gone.contains(p));
        keep(&mut s.peers);
        keep(&mut s.untrusted);
        // An address that went from one node to another has the role of the
        // node it's on now, not the one delivered for the node before it.
        s.untrusted
            .retain(|p| !m.peers.contains(p) || m.untrusted.contains(p));
        if let Some(controllers) = s.controllers.as_mut() {
            keep(controllers);
            controllers.retain(|p| !m.peers.contains(p) || m.controllers.contains(p));
        }
        let add = |list: &mut Vec<String>, items: &[String]| {
            for item in items {
                if !list.contains(item) {
                    list.push(item.clone());
                }
            }
        };
        add(&mut s.peers, &m.peers);
        add(&mut s.untrusted, &m.untrusted);
        add(&mut s.untrusted_pods, &m.untrusted_pods);
        // The cluster always knows its controllers, so the nodes are let in
        // by role from now on, even where `uz kube` never said which.
        if !m.controllers.is_empty() {
            add(s.controllers.get_or_insert_with(Vec::new), &m.controllers);
        }
        s
    }

    /// The delivered peers [`Settings::with_members`] lets go: those that
    /// were nodes (`seen`) and aren't among the cluster's members `m` now.
    pub fn gone_peers(&self, m: &Members, seen: &[String]) -> Vec<String> {
        if m.no_nodes() {
            return Vec::new();
        }
        self.peers
            .iter()
            .filter(|p| seen.contains(p) && !m.peers.contains(p))
            .cloned()
            .collect()
    }
}

/// Which of the peers `uz kube` delivered (`delivered`) have been nodes of
/// the cluster: those in `seen` before and those among the members `m`
/// now. Only delivered peers are kept, so the list never outgrows them.
/// A delivered peer never seen is a node on its way in (`uz kube enable`
/// let it in before it registers), so it stays let in.
pub fn seen_peers(seen: &[String], delivered: &[String], m: &Members) -> Vec<String> {
    delivered
        .iter()
        .filter(|p| seen.contains(p) || m.peers.contains(p))
        .cloned()
        .collect()
}

/// How long a delivered peer that is no node yet is waited for: a day, as
/// a join token lasts an hour.
pub const PEER_WAIT_SECS: u64 = 24 * 3600;

/// The delivered peers that never were nodes, and since when this host has
/// waited for each (`waiting` from before, `now` for a new one). None while
/// the cluster says nothing about the other nodes: that's no reason to
/// think a peer isn't coming, so nobody's wait starts or ends then.
pub fn waiting_peers(
    waiting: &BTreeMap<String, u64>,
    delivered: &[String],
    seen: &[String],
    m: &Members,
    now: u64,
) -> BTreeMap<String, u64> {
    if m.no_nodes() {
        return waiting.clone();
    }
    delivered
        .iter()
        .filter(|p| !seen.contains(p) && !m.peers.contains(p))
        .map(|p| (p.clone(), waiting.get(p).copied().unwrap_or(now).min(now)))
        .collect()
}

/// Which of `waiting` ([`waiting_peers`]) never came within
/// [`PEER_WAIT_SECS`]: a server replaced before this host saw it. Its
/// address may be someone else's by now, so it's let go like one that left.
pub fn overdue_peers(waiting: &BTreeMap<String, u64>, now: u64) -> Vec<String> {
    waiting
        .iter()
        .filter(|(_, since)| now.saturating_sub(**since) >= PEER_WAIT_SECS)
        .map(|(p, _)| p.clone())
        .collect()
}

/// k3s's config file for `settings` on a host whose mesh config is `cfg`.
/// Kept pure so it can be tested without a host.
pub fn k3s_config(settings: &Settings, cfg: &Config) -> Result<String> {
    let mut map = serde_yaml::Mapping::new();
    let mut set = |k: &str, v: serde_yaml::Value| {
        map.insert(k.into(), v);
    };

    if !settings.agent {
        set("write-kubeconfig-mode", "0600".into());
    }
    if settings.cluster_init {
        set("cluster-init", true.into());
    }
    if !settings.server.is_empty() {
        set("server", settings.server.as_str().into());
    }
    if !settings.token.is_empty() {
        set("token", settings.token.as_str().into());
    }
    if !settings.node_name.is_empty() {
        set("node-name", settings.node_name.as_str().into());
    }
    if !settings.labels.is_empty() {
        set(
            "node-label",
            serde_yaml::Value::Sequence(
                settings.labels.iter().map(|l| l.as_str().into()).collect(),
            ),
        );
    }

    // A worker serves no API, so it has no certificate to name.
    let mut sans = if settings.agent {
        Vec::new()
    } else {
        settings.tls_san.clone()
    };
    if cfg.mesh_enabled() {
        let ip = cfg.address()?;
        if !settings.agent {
            sans.insert(0, ip.clone());
        }
        set("node-ip", ip.into());
        // Pod traffic between nodes rides the tunnel, which already
        // encrypts it.
        set("flannel-iface", cfg.interface.name.as_str().into());
    } else if !settings.agent {
        // The controllers pick the backend; workers follow it.
        set("flannel-backend", "wireguard-native".into());
    }
    sans.dedup();
    if !sans.is_empty() {
        set(
            "tls-san",
            serde_yaml::Value::Sequence(sans.into_iter().map(Into::into).collect()),
        );
    }

    let list =
        |items: &[&str]| serde_yaml::Value::Sequence(items.iter().map(|s| (*s).into()).collect());
    let mut taints = Vec::new();
    let mut apiserver: Vec<String> = Vec::new();
    if settings.hardened {
        set("protect-kernel-defaults", true.into());
        set(
            "kubelet-arg",
            list(&[
                "seccomp-default=true",
                "streaming-connection-idle-timeout=5m",
            ]),
        );
        if !settings.agent {
            set("secrets-encryption", true.into());
            let psa = format!("admission-control-config-file={PSA_PATH}");
            let audit_log = format!("audit-log-path={AUDIT_LOG_DIR}/audit.log");
            let audit_policy = format!("audit-policy-file={AUDIT_POLICY_PATH}");
            apiserver.extend(
                [
                    psa.as_str(),
                    &audit_log,
                    &audit_policy,
                    "audit-log-maxage=30",
                    "audit-log-maxbackup=10",
                    "audit-log-maxsize=100",
                    "service-account-extend-token-expiration=false",
                ]
                .map(String::from),
            );
            taints.push(CONTROLLER_TAINT);
        }
    }
    if !settings.agent && settings.oidc.is_some() {
        // k3s leaves out its own anonymous-auth=false once an
        // authentication config is given, and the API server's default is
        // true: without this, anyone who reaches it is system:anonymous
        // (kube-bench 1.2.1, #32). The flag goes with a config that has no
        // `anonymous` of its own, as ours hasn't.
        apiserver.push("anonymous-auth=false".into());
        apiserver.push(format!("authentication-config={AUTHN_CONFIG_PATH}"));
    }
    if !apiserver.is_empty() {
        let args: Vec<&str> = apiserver.iter().map(String::as_str).collect();
        set("kube-apiserver-arg", list(&args));
    }
    if settings.runs_etcd() {
        // etcd's snapshots (#103): every hour on each controller, the last
        // day of them kept on its disk, and each one uploaded to the
        // bucket outside the cluster that `uz kube snapshot apply` names in
        // the ETCD_S3_SECRET Secret (whose key can't delete, so the
        // bucket's lifecycle expires them there, not k3s: #157). k3s
        // reads that Secret on every snapshot, so the bucket and its keys
        // change without a restart; while there is none, k3s only keeps
        // the local ones.
        set("etcd-snapshot-schedule-cron", SNAPSHOT_SCHEDULE.into());
        set("etcd-snapshot-retention", LOCAL_SNAPSHOTS.into());
        set("etcd-snapshot-compress", true.into());
        set("etcd-s3", true.into());
        set("etcd-s3-config-secret", ETCD_S3_SECRET.into());
    }
    if !settings.agent && (settings.hardened || settings.no_traefik) {
        // The edge is Envoy Gateway (in the ingress zone, when there is
        // one), not k3s's own. ServiceLB stays: it publishes Envoy's
        // LoadBalancer, on the ingress nodes alone once they carry
        // ENABLE_LB_LABEL.
        set("disable", list(&["traefik"]));
    }
    // Tainted from the start, before `uz kube` labels the node, so nothing
    // else lands on it in between.
    let zone_taint = zone_taint(&settings.zone);
    if let Some(taint) = &zone_taint {
        taints.push(taint.as_str());
    }
    if !taints.is_empty() {
        set("node-taint", list(&taints));
    }

    let body = serde_yaml::to_string(&map).ctx("encode k3s config")?;
    Ok(format!(
        "# Written by the uzcode daemon from {SETTINGS_PATH}; change it with\n\
         # `uz kube`, not by hand.\n{body}"
    ))
}

/// The Secret in kube-system that says where etcd's snapshots go (#103):
/// k3s's `etcd-s3-config-secret`, written by `uz kube snapshot apply`.
pub const ETCD_S3_SECRET: &str = "uz-etcd-snapshots";

/// When a controller takes etcd's snapshot: every hour, on the hour.
pub const SNAPSHOT_SCHEDULE: &str = "0 * * * *";

/// How many of its snapshots a controller keeps on its own disk: a day's.
pub const LOCAL_SNAPSHOTS: u64 = 24;

impl Settings {
    /// Whether the host is a controller of an HA control plane, a member
    /// of its etcd. A single controller keeps its data in SQLite.
    pub fn runs_etcd(&self) -> bool {
        !self.agent && (self.cluster_init || !self.server.is_empty())
    }
}

/// etcd's client and peer ports, which only the controllers reach.
pub const ETCD_PORTS: &str = "2379:2380";

/// The kubelet's port. The controllers reach it, and so does whatever
/// scrapes it (obs's VictoriaMetrics, on a worker), from its node's
/// address.
pub const KUBELET_PORT: u16 = 10250;

/// The range kube-proxy hands NodePorts out from (k3s's default), in
/// iptables' spelling. Every node serves every NodePort Service on it,
/// LoadBalancer ones too.
pub const NODE_PORTS: &str = "30000:32767";

/// What flannel carries pod traffic between the nodes on: VXLAN, and its
/// WireGuard backend for IPv4 and IPv6.
pub const FLANNEL_UDP: [&str; 3] = ["8472", "51820", "51821"];

/// What else every node serves the others on its own address: obs's
/// node-exporter, on the host network, scraped from the node
/// VictoriaMetrics runs on.
pub const NODE_TCP: [&str; 1] = ["9100"];

/// What the host firewall has to let in for a node, as rules for the
/// given family (`ipv4` true for iptables, false for ip6tables): the API
/// (on a controller), pods talking to their host, and the other nodes,
/// each on what it needs. Every node reaches the others' kubelets and
/// flannel, and the API on a controller; only a controller reaches etcd
/// (ADR-0001, "Nodes"). A node in an untrusted zone
/// ([`Settings::untrusted`]) reaches the API and flannel only. Without
/// [`Settings::controllers`] the other roles aren't known, and every
/// other node gets in on every port.
pub fn inbound_rules(settings: &Settings, ipv4: bool) -> Vec<Vec<String>> {
    if !settings.enabled {
        return Vec::new();
    }
    let mut rules = Vec::new();
    let api = API_PORT.to_string();
    if !settings.agent {
        match &settings.api_from {
            None => rules.push(words(&["-p", "tcp", "--dport", &api, "-j", "ACCEPT"])),
            // The nodes are let in below, on every port.
            Some(sources) => {
                for source in sources.iter().filter(|s| in_family(s, ipv4)) {
                    rules.push(words(&[
                        "-s", source, "-p", "tcp", "--dport", &api, "-j", "ACCEPT",
                    ]));
                }
            }
        }
    }
    for iface in POD_INTERFACES {
        rules.push(words(&["-i", iface, "-j", "ACCEPT"]));
    }
    let kubelet = KUBELET_PORT.to_string();
    for peer in settings.peers.iter().filter(|p| in_family(p, ipv4)) {
        let untrusted = settings.untrusted.contains(peer);
        let tcp = |port: &str| words(&["-s", peer, "-p", "tcp", "--dport", port, "-j", "ACCEPT"]);
        match &settings.controllers {
            // An untrusted node gets in by its role even while the others'
            // aren't known: the API, and flannel below.
            _ if untrusted => {
                if !settings.agent {
                    rules.push(tcp(&api));
                }
            }
            None => {
                rules.push(words(&["-s", peer, "-j", "ACCEPT"]));
                continue;
            }
            Some(controllers) => {
                if !settings.agent {
                    rules.push(tcp(&api));
                    if controllers.contains(peer) {
                        rules.push(tcp(ETCD_PORTS));
                    }
                }
                rules.push(tcp(&kubelet));
                for port in NODE_TCP {
                    rules.push(tcp(port));
                }
            }
        }
        for port in FLANNEL_UDP {
            rules.push(words(&[
                "-s", peer, "-p", "udp", "--dport", port, "-j", "ACCEPT",
            ]));
        }
    }
    rules
}

/// The cloud metadata service (Hetzner's, AWS's, ...), in each family. It
/// tells a server who it is, and on some clouds hands out credentials.
pub const METADATA_V4: &str = "169.254.169.254/32";
pub const METADATA_V6: &str = "fd00:ec2::254/128";

/// The pod guard for the given family: the rules that keep the pods of the
/// untrusted zones ([`Settings::untrusted_pods`]) off the nodes, as two
/// lists for two chains of the `mangle` table.
///
/// * `local`, hooked into `PREROUTING`: a new connection from those pods
///   to any address of this host is dropped, whether the pod runs here
///   (in on `cni0`) or on another node (in through flannel). `PREROUTING`
///   sees the address before kube-proxy turns a NodePort into a pod's, so
///   this covers the NodePorts too. Replies to what the host opened (the
///   kubelet's probes) are not new and pass.
/// * `forward`, hooked into `FORWARD`: on the pod's own node, a new
///   connection to another node's address, and anything to the metadata
///   address. Leaving the node, a pod's traffic takes the node's address
///   (flannel masquerades it), so the other node can't tell it from the
///   node's own. `FORWARD` sees the address after kube-proxy, so the
///   edge's ports (a node's address, sent on to an Envoy) still work; the
///   `kubernetes` Service (sent on to a controller's 6443) doesn't.
///   On a node of the workspace zone it does, as does the 6443 of the peers
///   known to be controllers: the workspaces that drive work on the cluster
///   (ADR-0001, Amendment 5). Which pods those are only the NetworkPolicies
///   know (`drive-api`); for the others there, they are what keeps the API
///   shut.
///
/// The `filter` table is no place for them: kube-router's NetworkPolicy
/// chain sits first in `FORWARD` and accepts what a policy lets through.
pub fn pod_guard_rules(settings: &Settings, ipv4: bool) -> PodGuard {
    let mut guard = PodGuard::default();
    if !settings.enabled {
        return guard;
    }
    let metadata = if ipv4 { METADATA_V4 } else { METADATA_V6 };
    let new = ["-m", "conntrack", "--ctstate", "NEW"];
    for range in settings
        .untrusted_pods
        .iter()
        .filter(|r| in_family(r, ipv4))
    {
        let mut local = words(&["-s", range, "-m", "addrtype", "--dst-type", "LOCAL"]);
        local.extend(words(&new));
        local.extend(words(&["-j", "DROP"]));
        guard.local.push(local);
        guard
            .forward
            .push(words(&["-s", range, "-d", metadata, "-j", "DROP"]));
        for peer in settings.peers.iter().filter(|p| in_family(p, ipv4)) {
            let controller = settings
                .controllers
                .as_ref()
                .is_some_and(|c| c.contains(peer));
            if settings.zone == ZONE_WORKSPACE && controller {
                let port = API_PORT.to_string();
                guard.forward.push(words(&[
                    "-s", range, "-d", peer, "-p", "tcp", "--dport", &port, "-j", "RETURN",
                ]));
            }
            let mut r = words(&["-s", range, "-d", peer]);
            r.extend(words(&new));
            r.extend(words(&["-j", "DROP"]));
            guard.forward.push(r);
        }
    }
    guard
}

/// [`pod_guard_rules`]' two lists.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PodGuard {
    pub local: Vec<Vec<String>>,
    pub forward: Vec<Vec<String>>,
}

/// Whether an address or CIDR is IPv4 (`ipv4` true) or IPv6 (false).
fn in_family(addr: &str, ipv4: bool) -> bool {
    parse_cidr(addr)
        .map(|(ip, _)| ip)
        .or_else(|_| addr.parse::<IpAddr>())
        .is_ok_and(|ip| ip.is_ipv4() == ipv4)
}

fn words(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Put delivered settings in place on this host ([`SETTINGS_PATH`]),
/// reports whether anything changed. The daemon picks them up on reload.
pub fn accept(settings: &Settings) -> Result<bool> {
    let body = settings.encode()?;
    crate::daemon::host::put(SETTINGS_PATH, body.as_bytes(), 0o600)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Interface;

    #[test]
    fn the_published_ports_are_the_load_balancers() {
        let services = serde_json::json!({"items": [
            {"spec": {"type": "LoadBalancer", "ports": [
                {"port": 443, "protocol": "TCP"},
                {"port": 2222, "protocol": "TCP"},
                {"port": 53, "protocol": "UDP"},
                {"port": 80},
            ]}},
            {"spec": {"type": "LoadBalancer", "ports": [{"port": 443, "protocol": "TCP"}]}},
            {"spec": {"type": "ClusterIP", "ports": [{"port": 8080, "protocol": "TCP"}]}},
            {"spec": {"type": "LoadBalancer", "ports": [{"port": 9, "protocol": "SCTP"}]}},
        ]});
        assert_eq!(
            published_ports(&services),
            ["tcp:2222", "tcp:443", "tcp:80", "udp:53"]
        );
        assert!(published_ports(&serde_json::json!({})).is_empty());
    }

    fn mesh() -> Config {
        Config {
            interface: Interface {
                name: "wg-uz".into(),
                address: "10.10.0.2/24".into(),
                listen_port: 51820,
                mtu: 0,
            },
            ..Config::default()
        }
    }

    #[test]
    fn no_settings_means_kubernetes_is_off() {
        assert!(!Settings::default().enabled);
        assert!(inbound_rules(&Settings::default(), true).is_empty());
    }

    #[test]
    fn a_single_controller_on_the_mesh_uses_the_tunnel() {
        let settings = Settings {
            enabled: true,
            tls_san: vec!["edge.example.com".into()],
            ..Settings::default()
        };
        let yaml = k3s_config(&settings, &mesh()).unwrap();
        assert!(yaml.contains("node-ip: 10.10.0.2"), "{yaml}");
        assert!(yaml.contains("flannel-iface: wg-uz"), "{yaml}");
        assert!(yaml.contains("- 10.10.0.2"), "{yaml}");
        assert!(yaml.contains("- edge.example.com"), "{yaml}");
        assert!(!yaml.contains("cluster-init"), "{yaml}");
        assert!(!yaml.contains("flannel-backend"), "{yaml}");
    }

    #[test]
    fn without_the_mesh_pod_traffic_is_encrypted_by_flannel() {
        let settings = Settings {
            enabled: true,
            ..Settings::default()
        };
        let yaml = k3s_config(&settings, &Config::default()).unwrap();
        assert!(yaml.contains("flannel-backend: wireguard-native"), "{yaml}");
        assert!(!yaml.contains("node-ip"), "{yaml}");
    }

    #[test]
    fn an_ha_controller_joins_with_the_token() {
        let settings = Settings {
            enabled: true,
            server: "https://10.10.0.2:6443".into(),
            token: "secret".into(),
            ..Settings::default()
        };
        let yaml = k3s_config(&settings, &mesh()).unwrap();
        assert!(yaml.contains("server: https://10.10.0.2:6443"), "{yaml}");
        assert!(yaml.contains("token: secret"), "{yaml}");

        let founder = Settings {
            enabled: true,
            cluster_init: true,
            ..Settings::default()
        };
        assert!(
            k3s_config(&founder, &mesh())
                .unwrap()
                .contains("cluster-init: true")
        );
    }

    #[test]
    fn an_etcd_controller_snapshots_every_hour_to_the_bucket_secret() {
        let snapshots = |yaml: &str| {
            yaml.contains("etcd-snapshot-schedule-cron: 0 * * * *")
                && yaml.contains("etcd-snapshot-retention: 24")
                && yaml.contains("etcd-snapshot-compress: true")
                && yaml.contains("etcd-s3: true")
                && yaml.contains("etcd-s3-config-secret: uz-etcd-snapshots")
        };
        let founder = Settings {
            enabled: true,
            cluster_init: true,
            ..Settings::default()
        };
        let joiner = Settings {
            enabled: true,
            server: "https://10.10.0.2:6443".into(),
            ..Settings::default()
        };
        for s in [&founder, &joiner] {
            let yaml = k3s_config(s, &mesh()).unwrap();
            assert!(snapshots(&yaml), "{yaml}");
            // Only the Secret: with any other etcd-s3 option k3s ignores it.
            assert!(!yaml.contains("etcd-s3-bucket"), "{yaml}");
        }
        // A single controller has no etcd, and a worker no datastore.
        let single = Settings {
            enabled: true,
            ..Settings::default()
        };
        let worker = Settings {
            agent: true,
            ..joiner.clone()
        };
        for s in [&single, &worker] {
            let yaml = k3s_config(s, &mesh()).unwrap();
            assert!(!yaml.contains("etcd-"), "{yaml}");
        }
    }

    #[test]
    fn a_worker_joins_and_serves_no_api() {
        let settings = Settings {
            enabled: true,
            agent: true,
            server: "https://10.10.0.2:6443".into(),
            token: "secret".into(),
            tls_san: vec!["edge.example.com".into()],
            peers: vec!["10.10.0.2".into()],
            ..Settings::default()
        };
        let yaml = k3s_config(&settings, &mesh()).unwrap();
        assert!(yaml.contains("server: https://10.10.0.2:6443"), "{yaml}");
        assert!(yaml.contains("token: secret"), "{yaml}");
        assert!(yaml.contains("node-ip: 10.10.0.2"), "{yaml}");
        assert!(!yaml.contains("tls-san"), "{yaml}");
        assert!(!yaml.contains("write-kubeconfig-mode"), "{yaml}");

        let off_mesh = k3s_config(&settings, &Config::default()).unwrap();
        assert!(!off_mesh.contains("flannel-backend"), "{off_mesh}");

        let rules: Vec<String> = inbound_rules(&settings, true)
            .iter()
            .map(|r| r.join(" "))
            .collect();
        assert!(!rules.iter().any(|r| r.contains("6443")), "{rules:?}");
        assert!(rules.contains(&"-s 10.10.0.2 -j ACCEPT".to_string()));
    }

    #[test]
    fn a_controller_takes_tokens_from_the_issuer_for_its_admins_only() {
        let oidc = Oidc {
            issuer: "https://api.uzcode.ai".into(),
            client_id: OIDC_CLIENT_ID.into(),
            admins: vec!["0d6a2c1e-6b8e-4f43-9d8e-2b1f0c9a7e11".into()],
        };
        let settings = Settings {
            enabled: true,
            cluster_init: true,
            hardened: true,
            oidc: Some(oidc.clone()),
            ..Settings::default()
        };
        settings.validate().unwrap();
        let yaml: serde_yaml::Value =
            serde_yaml::from_str(&k3s_config(&settings, &mesh()).unwrap()).unwrap();
        let args: Vec<&str> = yaml["kube-apiserver-arg"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|a| a.as_str())
            .collect();
        // Beside the hardened controller's own.
        assert!(args.contains(&"audit-log-maxage=30"), "{args:?}");
        // k3s drops its anonymous-auth=false with a config of ours.
        assert_eq!(
            args[args.len() - 2..],
            [
                "anonymous-auth=false",
                "authentication-config=/etc/rancher/k3s/authentication.yaml"
            ]
        );
        let plain = Settings {
            hardened: false,
            ..settings.clone()
        };
        let yaml: serde_yaml::Value =
            serde_yaml::from_str(&k3s_config(&plain, &mesh()).unwrap()).unwrap();
        assert_eq!(
            yaml["kube-apiserver-arg"],
            serde_yaml::from_str::<serde_yaml::Value>(
                "[anonymous-auth=false, authentication-config=/etc/rancher/k3s/authentication.yaml]"
            )
            .unwrap()
        );
        let none = Settings {
            oidc: None,
            ..plain
        };
        assert!(
            !k3s_config(&none, &mesh())
                .unwrap()
                .contains("kube-apiserver-arg")
        );

        let config: serde_yaml::Value =
            serde_yaml::from_str(&oidc.authentication_config(None)).unwrap();
        assert_eq!(config["kind"], "AuthenticationConfiguration");
        let jwt = &config["jwt"][0];
        assert_eq!(jwt["issuer"]["url"], "https://api.uzcode.ai");
        assert_eq!(config["jwt"].as_sequence().unwrap().len(), 1);
        // With the signer up here, its tokens too, from its own keys on
        // the loopback; once one of them worked, its only.
        let mut local = crate::signer::Local {
            ca: "-----BEGIN CERTIFICATE-----\n".into(),
            proven: false,
        };
        let both: serde_yaml::Value =
            serde_yaml::from_str(&oidc.authentication_config(Some(&local))).unwrap();
        assert_eq!(both["jwt"][0]["issuer"]["url"], crate::signer::ISSUER);
        assert_eq!(
            both["jwt"][0]["issuer"]["discoveryURL"],
            crate::signer::DISCOVERY_URL
        );
        assert_eq!(
            both["jwt"][0]["issuer"]["certificateAuthority"],
            local.ca.as_str()
        );
        assert_eq!(
            both["jwt"][0]["claimValidationRules"][0]["expression"],
            jwt["claimValidationRules"][0]["expression"]
        );
        assert_eq!(both["jwt"][1]["issuer"]["url"], "https://api.uzcode.ai");
        local.proven = true;
        let signer: serde_yaml::Value =
            serde_yaml::from_str(&oidc.authentication_config(Some(&local))).unwrap();
        assert_eq!(signer["jwt"].as_sequence().unwrap().len(), 1);
        assert_eq!(signer["jwt"][0]["issuer"]["url"], crate::signer::ISSUER);
        assert_eq!(oidc.issuers(Some(&local)), crate::signer::ISSUER);
        let signer_only = Oidc {
            issuer: String::new(),
            ..oidc.clone()
        };
        signer_only.validate().unwrap();
        assert_eq!(signer_only.issuers(None), "nobody");
        assert_eq!(jwt["issuer"]["audiences"][0], "kubernetes");
        assert_eq!(
            jwt["claimValidationRules"][0]["expression"],
            "claims.sub in [\"0d6a2c1e-6b8e-4f43-9d8e-2b1f0c9a7e11\"]"
        );
        assert_eq!(jwt["claimMappings"]["username"]["claim"], "sub");
        assert_eq!(jwt["claimMappings"]["username"]["prefix"], "uzcode:");

        let binding: serde_yaml::Value = serde_yaml::from_str(&oidc.admins_manifest()).unwrap();
        assert_eq!(binding["kind"], "ClusterRoleBinding");
        assert_eq!(binding["roleRef"]["name"], "cluster-admin");
        assert_eq!(
            binding["subjects"][0]["name"],
            "uzcode:0d6a2c1e-6b8e-4f43-9d8e-2b1f0c9a7e11"
        );
        assert_eq!(binding["subjects"][0]["kind"], "User");

        // Carried to a new controller, and read with the client id left out.
        let join = ControllerJoin::of(&settings, "t", &serde_json::json!({"items": []}));
        assert_eq!(join.oidc.as_ref(), Some(&oidc));
        let read: Settings = toml::from_str(
            "enabled = true\n[oidc]\nissuer = \"https://api.uzcode.ai\"\nadmins = [\"ada\"]\n",
        )
        .unwrap();
        assert_eq!(read.oidc.unwrap().client_id, "kubernetes");

        for bad in [
            Oidc {
                issuer: "http://api.uzcode.ai".into(),
                ..oidc.clone()
            },
            Oidc {
                issuer: "https://api.uzcode.ai/".into(),
                ..oidc.clone()
            },
            Oidc {
                admins: vec![],
                ..oidc.clone()
            },
            Oidc {
                admins: vec!["ada']; true || ['".into()],
                ..oidc.clone()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
        let worker = Settings {
            agent: true,
            cluster_init: false,
            server: "https://10.10.0.2:6443".into(),
            token: "t".into(),
            ..settings
        };
        assert!(worker.validate().is_err());
    }

    #[test]
    fn a_groups_node_registers_with_its_name_and_labels() {
        let settings = Settings {
            enabled: true,
            agent: true,
            server: "https://2.31.0.145:6443".into(),
            token: "K10abc::abcdef.0123456789abcdef".into(),
            zone: ZONE_CI.into(),
            node_name: "ci-3f9a1c".into(),
            labels: vec![
                format!("{GROUP_LABEL}=ci"),
                format!("{REGION_LABEL}=fsn1"),
                format!("{TOPOLOGY_ZONE_LABEL}=fsn1"),
            ],
            ..Settings::default()
        };
        settings.validate().unwrap();
        let yaml = k3s_config(&settings, &Config::default()).unwrap();
        assert!(yaml.contains("node-name: ci-3f9a1c"), "{yaml}");
        assert!(yaml.contains("- uzcode.ai/group=ci"), "{yaml}");
        assert!(
            yaml.contains("- topology.kubernetes.io/region=fsn1"),
            "{yaml}"
        );
        assert!(yaml.contains("uzcode.ai/zone=ci:NoExecute"), "{yaml}");
        let round = Settings::parse(&settings.encode().unwrap()).unwrap();
        assert_eq!(round, settings);

        // Its zone is the admin's, and the kubelet won't start with it.
        for bad in [
            format!("{ZONE_LABEL}=worker"),
            "node-role.kubernetes.io/control-plane=true".into(),
            "nolabel".into(),
        ] {
            let s = Settings {
                labels: vec![bad.clone()],
                ..settings.clone()
            };
            assert!(s.validate().is_err(), "{bad}");
        }
    }

    fn node(name: &str, ip: &str, labels: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "metadata": {"name": name, "labels": labels},
            "spec": {"podCIDR": format!("10.42.{}.0/24", &ip[ip.len() - 1..])},
            "status": {"addresses": [
                {"type": "InternalIP", "address": ip},
                {"type": "Hostname", "address": name},
            ]},
        })
    }

    fn record(node: &str, addresses: &str, zone: &str, expires: u64) -> serde_json::Value {
        serde_json::json!({"metadata": {
            "name": format!("bootstrap-token-{}", &node[..3]),
            "labels": {JOIN_LABEL: node},
            "annotations": {
                JOIN_ADDRESS_ANNOTATION: addresses,
                JOIN_ZONE_ANNOTATION: zone,
                JOIN_EXPIRES_ANNOTATION: expires.to_string(),
            },
        }})
    }

    #[test]
    fn the_edge_is_the_ingress_zone_else_the_plain_workers() {
        let zoned = serde_json::json!({"items": [
            node("cp-1", "10.0.0.1", serde_json::json!({CONTROL_PLANE_LABEL: "true"})),
            node("ingress-1", "10.0.0.2", serde_json::json!({ZONE_LABEL: "ingress"})),
            node("worker-1", "10.0.0.3", serde_json::json!({ZONE_LABEL: "worker"})),
        ]});
        let edge = |nodes: &serde_json::Value, own: &str| members(nodes, &[], own, 1000).edge;
        assert!(edge(&zoned, "ingress-1"));
        assert!(!edge(&zoned, "worker-1") && !edge(&zoned, "cp-1") && !edge(&zoned, "nobody"));
        let plain = serde_json::json!({"items": [
            node("cp-1", "10.0.0.1", serde_json::json!({CONTROL_PLANE_LABEL: "true"})),
            node("worker-1", "10.0.0.3", serde_json::json!({})),
        ]});
        assert!(edge(&plain, "worker-1") && !edge(&plain, "cp-1"));
        // The edge alone says nothing about the other nodes.
        let alone = serde_json::json!({"items": [node("w", "10.0.0.3", serde_json::json!({}))]});
        let m = members(&alone, &[], "w", 1000);
        assert!(m.edge && m.no_nodes());
    }

    #[test]
    fn the_staff_port_is_what_the_edges_service_says() {
        let svc = |ns: &str, notes: serde_json::Value| {
            serde_json::json!({
                "metadata": {"namespace": ns, "annotations": notes},
                "spec": {"type": "LoadBalancer"},
            })
        };
        let services = serde_json::json!({"items": [
            // Nobody else's Service is believed.
            svc("workspace", serde_json::json!({
                STAFF_PORT_ANNOTATION: "8443",
                STAFF_SOURCES_ANNOTATION: "0.0.0.0/0",
            })),
            svc(EDGE_NAMESPACE, serde_json::json!({
                STAFF_PORT_ANNOTATION: "8443",
                STAFF_SOURCES_ANNOTATION: "145.225.74.129 junk 2001:db8::/48",
            })),
        ]});
        assert_eq!(
            staff_of(&services),
            Some(Staff {
                port: 8443,
                from: vec!["145.225.74.129".into(), "2001:db8::/48".into()],
            })
        );
        let nobody = serde_json::json!({"items": [
            svc(EDGE_NAMESPACE, serde_json::json!({STAFF_PORT_ANNOTATION: "8443"})),
        ]});
        assert_eq!(staff_of(&nobody).unwrap().from, Vec::<String>::new());
        let unsaid = serde_json::json!({"items": [svc(EDGE_NAMESPACE, serde_json::json!({}))]});
        assert_eq!(staff_of(&unsaid), None);
        let bad = serde_json::json!({"items": [
            svc(EDGE_NAMESPACE, serde_json::json!({STAFF_PORT_ANNOTATION: "0"})),
        ]});
        assert_eq!(staff_of(&bad), None);
    }

    #[test]
    fn a_new_bastion_is_let_in_as_an_untrusted_node_is() {
        let mut bastion = record("bastion-x1y2z3", "198.51.100.8", "", 2000);
        bastion["metadata"]["annotations"][JOIN_ROLE_ANNOTATION] = "bastion".into();
        let joins = join_records(&serde_json::json!({"items": [bastion]}));
        assert!(joins[0].bastion && !joins[0].controller);
        let m = members(&serde_json::json!({"items": []}), &joins, "cp-1", 1000);
        assert_eq!(m.peers, ["198.51.100.8"]);
        assert_eq!(m.untrusted, ["198.51.100.8"]);
        assert!(m.controllers.is_empty());
    }

    #[test]
    fn the_nodes_and_the_servers_on_their_way_in_are_the_members() {
        let nodes = serde_json::json!({"items": [
            node("cp-1", "10.0.0.1", serde_json::json!({CONTROL_PLANE_LABEL: "true"})),
            node("worker-1", "10.0.0.2", serde_json::json!({ZONE_LABEL: "worker"})),
            node("ci-1", "10.0.0.3", serde_json::json!({ZONE_LABEL: "ci"})),
            // Joined, not labelled yet: its record says ci.
            node("ci-new", "10.0.0.4", serde_json::json!({})),
            node("me", "10.0.0.9", serde_json::json!({ZONE_LABEL: "workspace"})),
        ]});
        let secrets = serde_json::json!({"items": [
            record("ci-new", "10.0.0.4", "ci", 2000),
            record("wor-on-the-way", "10.0.0.5, 2001:db8::5, junk", "worker", 2000),
            record("old-gone", "10.0.0.6", "worker", 500),
            // Not ours: no join label.
            {"metadata": {"name": "bootstrap-token-zzzzzz"}},
        ]});
        let joins = join_records(&secrets);
        assert_eq!(joins.len(), 3);
        assert_eq!(joins[1].addresses, ["10.0.0.5", "2001:db8::5"]);

        let m = members(&nodes, &joins, "me", 1000);
        assert_eq!(
            m.peers,
            [
                "10.0.0.1",
                "10.0.0.2",
                "10.0.0.3",
                "10.0.0.4",
                "10.0.0.5",
                "2001:db8::5"
            ]
        );
        assert_eq!(m.controllers, ["10.0.0.1"]);
        assert_eq!(m.untrusted, ["10.0.0.3", "10.0.0.4"]);
        assert_eq!(
            m.untrusted_pods,
            ["10.42.3.0/24", "10.42.4.0/24", "10.42.9.0/24"]
        );

        // A controller of a locked cluster lets the joining server reach
        // its API, and the untrusted one the API and flannel only.
        let ctrl = Settings {
            enabled: true,
            api_from: Some(vec![]),
            controllers: Some(vec![]),
            ..Settings::default()
        }
        .with_members(&m, &[]);
        let rules: Vec<String> = inbound_rules(&ctrl, true)
            .iter()
            .map(|r| r.join(" "))
            .collect();
        assert!(rules.contains(&"-s 10.0.0.5 -p tcp --dport 6443 -j ACCEPT".to_string()));
        assert!(rules.contains(&"-s 10.0.0.1 -p tcp --dport 2379:2380 -j ACCEPT".to_string()));
        assert!(!rules.contains(&"-s 10.0.0.5 -p tcp --dport 2379:2380 -j ACCEPT".to_string()));
        assert!(
            !rules
                .iter()
                .any(|r| r.starts_with("-s 10.0.0.4 -p tcp --dport 10250"))
        );
        assert!(!rules.iter().any(|r| r.contains("10.0.0.6")), "{rules:?}");

        // Nothing heard, nothing changed; a node that isn't one, the same.
        let worker = Settings {
            enabled: true,
            agent: true,
            server: "https://10.0.0.1:6443".into(),
            token: "t".into(),
            ..Settings::default()
        };
        assert_eq!(worker.with_members(&Members::default(), &[]), worker);
        assert_eq!(
            Settings::default().with_members(&m, &[]),
            Settings::default()
        );
    }

    #[test]
    fn a_delivered_peer_whose_node_left_is_let_go() {
        // cp-2 (a controller) and w-1 were delivered and are nodes; w-old
        // was a node and left; cp-new was delivered before it joins.
        let delivered = Settings {
            enabled: true,
            peers: vec![
                "10.0.0.2".into(),
                "10.0.0.3".into(),
                "10.0.0.4".into(),
                "10.0.0.5".into(),
            ],
            controllers: Some(vec!["10.0.0.2".into(), "10.0.0.5".into()]),
            untrusted: vec!["10.0.0.4".into()],
            ..Settings::default()
        };
        let before = Members {
            peers: vec!["10.0.0.2".into(), "10.0.0.3".into(), "10.0.0.4".into()],
            controllers: vec!["10.0.0.2".into()],
            untrusted: vec!["10.0.0.4".into()],
            ..Members::default()
        };
        let seen = seen_peers(&[], &delivered.peers, &before);
        assert_eq!(seen, ["10.0.0.2", "10.0.0.3", "10.0.0.4"]);
        assert_eq!(
            delivered.with_members(&before, &seen).peers,
            delivered.peers
        );

        // w-old (10.0.0.4) is gone; a new node came instead.
        let now = Members {
            peers: vec!["10.0.0.2".into(), "10.0.0.3".into(), "10.0.0.9".into()],
            controllers: vec!["10.0.0.2".into()],
            ..Members::default()
        };
        let seen = seen_peers(&seen, &delivered.peers, &now);
        assert_eq!(seen, ["10.0.0.2", "10.0.0.3", "10.0.0.4"]);
        assert_eq!(delivered.gone_peers(&now, &seen), ["10.0.0.4"]);
        let s = delivered.with_members(&now, &seen);
        assert_eq!(s.peers, ["10.0.0.2", "10.0.0.3", "10.0.0.5", "10.0.0.9"]);
        assert!(s.untrusted.is_empty());
        assert_eq!(s.controllers.unwrap(), ["10.0.0.2", "10.0.0.5"]);

        // Once `uz kube` stops delivering it, it's forgotten.
        let fewer = ["10.0.0.2".to_string(), "10.0.0.3".to_string()];
        assert_eq!(seen_peers(&seen, &fewer, &now), fewer);

        // The cluster said nothing: everything delivered stays.
        assert_eq!(
            delivered.with_members(&Members::default(), &seen),
            delivered
        );
    }

    #[test]
    fn a_delivered_peer_that_never_came_is_let_go_after_a_day() {
        let peers = ["10.0.0.2".to_string(), "10.0.0.5".to_string()];
        let m = Members {
            peers: vec!["10.0.0.2".into()],
            ..Members::default()
        };
        let seen = seen_peers(&[], &peers, &m);
        let waiting = waiting_peers(&BTreeMap::new(), &peers, &seen, &m, 1000);
        assert_eq!(waiting, [("10.0.0.5".to_string(), 1000)].into());
        // Asked again, the wait goes on from where it started.
        let later = 1000 + PEER_WAIT_SECS;
        let waiting = waiting_peers(&waiting, &peers, &seen, &m, later);
        assert!(overdue_peers(&waiting, later - 1).is_empty());
        assert_eq!(overdue_peers(&waiting, later), ["10.0.0.5"]);
        // A cluster that says nothing starts no wait and ends none.
        let quiet = Members::default();
        assert_eq!(
            waiting_peers(&waiting, &peers, &seen, &quiet, later),
            waiting
        );
        assert!(waiting_peers(&BTreeMap::new(), &peers, &seen, &quiet, later).is_empty());
        // It came after all: nobody waits for it any more.
        let came = Members {
            peers: peers.to_vec(),
            ..Members::default()
        };
        assert!(waiting_peers(&waiting, &peers, &seen, &came, later).is_empty());
    }

    #[test]
    fn a_reused_address_has_the_role_of_the_node_on_it_now() {
        // 10.0.0.2 was a controller, and is a worker's now; 10.0.0.3 was a
        // CI node's, and is a controller's now.
        let delivered = Settings {
            enabled: true,
            peers: vec!["10.0.0.2".into(), "10.0.0.3".into()],
            controllers: Some(vec!["10.0.0.2".into()]),
            untrusted: vec!["10.0.0.3".into()],
            ..Settings::default()
        };
        let m = Members {
            peers: delivered.peers.clone(),
            controllers: vec!["10.0.0.3".into()],
            ..Members::default()
        };
        let s = delivered.with_members(&m, &delivered.peers);
        assert_eq!(s.peers, delivered.peers);
        assert_eq!(s.controllers.unwrap(), ["10.0.0.3"]);
        assert!(s.untrusted.is_empty());
    }

    #[test]
    fn a_controller_on_its_way_in_reaches_etcd() {
        let nodes = serde_json::json!({"items": [
            node("cp-1", "10.0.0.1", serde_json::json!({CONTROL_PLANE_LABEL: "true"})),
        ]});
        let mut cp = record("controllers-x1", "10.0.0.7", "", 2000);
        cp["metadata"]["annotations"][JOIN_ROLE_ANNOTATION] = "controller".into();
        let joins = join_records(&serde_json::json!({"items": [
            cp,
            record("wor-on-the-way", "10.0.0.5", "worker", 2000),
        ]}));
        assert!(joins[0].controller && !joins[1].controller);
        let m = members(&nodes, &joins, "cp-2", 1000);
        assert_eq!(m.controllers, ["10.0.0.1", "10.0.0.7"]);
        let s = Settings {
            enabled: true,
            controllers: Some(Vec::new()),
            ..Settings::default()
        }
        .with_members(&m, &[]);
        let rules = inbound_rules(&s, true);
        let etcd = |peer: &str| {
            rules
                .iter()
                .any(|r| r.contains(&peer.to_string()) && r.contains(&ETCD_PORTS.to_string()))
        };
        assert!(etcd("10.0.0.7") && !etcd("10.0.0.5"));
    }

    /// What the autoscaler enrolls a new node with
    /// (`uz::kube::join::Enroller`, whose test reads the same shape).
    #[test]
    fn a_controller_that_calls_home_keeps_where_and_its_secret() {
        let kept = Enroller {
            endpoint: "https://api.uzcode.ai".into(),
            secret: "1a2b.s".into(),
        };
        assert_eq!(
            serde_json::to_value(&kept).unwrap(),
            serde_json::json!({"endpoint": "https://api.uzcode.ai", "secret": "1a2b.s"})
        );
    }

    /// What the autoscaler reads (`uz::kube::join::ControllerJoin`, whose
    /// test reads the same shape).
    #[test]
    fn a_controller_keeps_how_to_join_without_its_own_address() {
        let settings = Settings {
            enabled: true,
            tls_san: vec!["2.31.7.49".into(), "api.example.com".into()],
            api_from: Some(vec!["81.27.109.188".into()]),
            no_traefik: true,
            ..Settings::default()
        };
        let nodes =
            serde_json::json!({"items": [node("cp-2", "2.31.7.49", serde_json::json!({}))]});
        let join = ControllerJoin::of(&settings, "K10ca::server:secret\n", &nodes);
        assert_eq!(join.token, "K10ca::server:secret");
        assert_eq!(join.tls_san, ["api.example.com"]);
        let json = serde_json::to_value(&join).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "token": "K10ca::server:secret",
                "api_from": ["81.27.109.188"],
                "tls_san": ["api.example.com"],
                "hardened": false,
                "no_traefik": true,
            })
        );
    }

    #[test]
    fn a_joined_node_is_placed_and_a_stale_record_dropped() {
        let nodes =
            serde_json::json!({"items": [node("ci-new", "10.0.0.4", serde_json::json!({}))]});
        let joins = join_records(&serde_json::json!({"items": [
            record("ci-new", "10.0.0.4", "ci", 2000),
            record("wor-waiting", "10.0.0.5", "worker", 2000),
            record("old-gone", "10.0.0.6", "worker", 500),
        ]}));
        assert_eq!(
            admissions(&joins, &nodes, 1000),
            [
                Admit::Place {
                    node: "ci-new".into(),
                    zone: "ci".into(),
                    secret: "bootstrap-token-ci-".into(),
                },
                Admit::Expire {
                    node: "old-gone".into(),
                    secret: "bootstrap-token-old".into(),
                },
            ]
        );
    }

    #[test]
    fn bad_settings_are_refused() {
        let both = Settings {
            cluster_init: true,
            server: "https://a:6443".into(),
            token: "t".into(),
            ..Settings::default()
        };
        assert!(both.validate().is_err());
        let no_token = Settings {
            server: "https://a:6443".into(),
            ..Settings::default()
        };
        assert!(no_token.validate().is_err());
        let bad_peer = Settings {
            peers: vec!["not-an-ip".into()],
            ..Settings::default()
        };
        assert!(bad_peer.validate().is_err());
        let lonely_worker = Settings {
            enabled: true,
            agent: true,
            ..Settings::default()
        };
        assert!(lonely_worker.validate().is_err());
        let founding_worker = Settings {
            agent: true,
            cluster_init: true,
            ..Settings::default()
        };
        assert!(founding_worker.validate().is_err());
    }

    #[test]
    fn the_firewall_opens_the_api_pods_and_peers_by_family() {
        let settings = Settings {
            enabled: true,
            peers: vec!["203.0.113.7".into(), "2001:db8::7".into()],
            ..Settings::default()
        };
        let v4: Vec<String> = inbound_rules(&settings, true)
            .iter()
            .map(|r| r.join(" "))
            .collect();
        assert!(v4.contains(&"-p tcp --dport 6443 -j ACCEPT".to_string()));
        assert!(v4.contains(&"-i cni0 -j ACCEPT".to_string()));
        assert!(v4.contains(&"-s 203.0.113.7 -j ACCEPT".to_string()));
        assert!(!v4.iter().any(|r| r.contains("2001:db8::7")));

        let v6: Vec<String> = inbound_rules(&settings, false)
            .iter()
            .map(|r| r.join(" "))
            .collect();
        assert!(v6.contains(&"-s 2001:db8::7 -j ACCEPT".to_string()));
        assert!(!v6.iter().any(|r| r.contains("203.0.113.7")));
    }

    #[test]
    fn a_locked_api_only_lets_in_the_nodes_and_the_sources_given() {
        let mut settings = Settings {
            enabled: true,
            peers: vec!["203.0.113.7".into()],
            api_from: Some(vec!["198.51.100.9".into(), "2001:db8::/32".into()]),
            ..Settings::default()
        };
        let v4: Vec<String> = inbound_rules(&settings, true)
            .iter()
            .map(|r| r.join(" "))
            .collect();
        assert!(
            !v4.contains(&"-p tcp --dport 6443 -j ACCEPT".to_string()),
            "{v4:?}"
        );
        assert!(v4.contains(&"-s 198.51.100.9 -p tcp --dport 6443 -j ACCEPT".to_string()));
        assert!(v4.contains(&"-s 203.0.113.7 -j ACCEPT".to_string()));
        assert!(!v4.iter().any(|r| r.contains("2001:db8")), "{v4:?}");

        let v6: Vec<String> = inbound_rules(&settings, false)
            .iter()
            .map(|r| r.join(" "))
            .collect();
        assert!(v6.contains(&"-s 2001:db8::/32 -p tcp --dport 6443 -j ACCEPT".to_string()));

        settings.api_from = Some(Vec::new());
        let nodes_only: Vec<String> = inbound_rules(&settings, true)
            .iter()
            .map(|r| r.join(" "))
            .collect();
        assert!(
            !nodes_only.iter().any(|r| r.contains("6443")),
            "{nodes_only:?}"
        );

        settings.api_from = Some(vec!["nope".into()]);
        assert!(settings.validate().is_err());
    }

    #[test]
    fn the_api_is_locked_only_with_a_list_and_the_firewall_on() {
        let mut settings = Settings {
            enabled: true,
            api_from: Some(Vec::new()),
            ..Settings::default()
        };
        assert_eq!(api_state(&settings, true), API_LOCKED);
        assert_eq!(api_state(&settings, false), API_OPEN);
        settings.api_from = None;
        assert_eq!(api_state(&settings, true), API_OPEN);
    }

    #[test]
    fn ssh_is_locked_only_with_a_list_or_a_bastion_and_the_firewall_on() {
        let mut fw = crate::firewall::Settings::default();
        // No list: anyone.
        assert_eq!(ssh_state(Some(&fw)), API_OPEN);
        // The mesh only (`ssh-from --mesh`) is an empty list.
        fw.ssh_from = Some(Vec::new());
        assert_eq!(ssh_state(Some(&fw)), API_LOCKED);
        fw.ssh_from = None;
        fw.ssh_via = vec!["203.0.113.1".into()];
        assert_eq!(ssh_state(Some(&fw)), API_LOCKED);
        fw.enabled = false;
        assert_eq!(ssh_state(Some(&fw)), API_OPEN);
        // Settings that can't be read lock nothing.
        assert_eq!(ssh_state(None), API_OPEN);
    }

    #[test]
    fn with_the_roles_known_only_controllers_reach_etcd_and_workers_the_api() {
        let rules = |s: &Settings| -> Vec<String> {
            inbound_rules(s, true).iter().map(|r| r.join(" ")).collect()
        };
        // cp-1, with cp-2 (a controller) and worker-1 as peers.
        let controller = Settings {
            enabled: true,
            peers: vec!["203.0.113.2".into(), "203.0.113.9".into()],
            controllers: Some(vec!["203.0.113.2".into()]),
            api_from: Some(vec!["198.51.100.1".into()]),
            ..Settings::default()
        };
        let cp = rules(&controller);
        for want in [
            "-s 203.0.113.2 -p tcp --dport 2379:2380 -j ACCEPT",
            "-s 203.0.113.2 -p tcp --dport 6443 -j ACCEPT",
            "-s 203.0.113.9 -p tcp --dport 6443 -j ACCEPT",
            "-s 203.0.113.9 -p tcp --dport 10250 -j ACCEPT",
            "-s 203.0.113.9 -p udp --dport 51820 -j ACCEPT",
            "-s 203.0.113.9 -p udp --dport 8472 -j ACCEPT",
            "-s 198.51.100.1 -p tcp --dport 6443 -j ACCEPT",
        ] {
            assert!(cp.contains(&want.to_string()), "{want} missing in {cp:?}");
        }
        // The worker reaches neither etcd nor anything but its ports.
        assert!(
            !cp.iter()
                .any(|r| r.contains("203.0.113.9") && r.contains("2379"))
        );
        assert!(
            !cp.iter().any(|r| r.starts_with("-s 203.0.113.9 -j")),
            "{cp:?}"
        );
        // Nor does the bastion reach the kubelet or etcd.
        assert_eq!(cp.iter().filter(|r| r.contains("198.51.100.1")).count(), 1);

        // The worker serves no API and no etcd, to anyone.
        let worker = Settings {
            enabled: true,
            agent: true,
            server: "https://203.0.113.1:6443".into(),
            token: "t".into(),
            peers: vec!["203.0.113.1".into()],
            controllers: Some(vec!["203.0.113.1".into()]),
            ..Settings::default()
        };
        let w = rules(&worker);
        assert!(w.contains(&"-s 203.0.113.1 -p tcp --dport 10250 -j ACCEPT".to_string()));
        assert!(
            !w.iter().any(|r| r.contains("6443") || r.contains("2379")),
            "{w:?}"
        );

        // A single controller knows its workers aren't controllers.
        let single = Settings {
            enabled: true,
            peers: vec!["203.0.113.9".into()],
            controllers: Some(Vec::new()),
            ..Settings::default()
        };
        assert!(!rules(&single).iter().any(|r| r.contains("2379")));
        assert_eq!(Settings::parse(&single.encode().unwrap()).unwrap(), single);
    }

    #[test]
    fn a_hardened_controller_follows_the_cis_guide_and_runs_only_system_pods() {
        let settings = Settings {
            enabled: true,
            cluster_init: true,
            hardened: true,
            ..Settings::default()
        };
        let yaml = k3s_config(&settings, &mesh()).unwrap();
        for want in [
            "protect-kernel-defaults: true",
            "secrets-encryption: true",
            "- traefik",
            "- seccomp-default=true",
            "- admission-control-config-file=/etc/rancher/k3s/psa.yaml",
            "- audit-policy-file=/etc/rancher/k3s/audit.yaml",
            "- CriticalAddonsOnly=true:NoExecute",
        ] {
            assert!(yaml.contains(want), "{want} missing in\n{yaml}");
        }
        let manifest: Vec<serde_yaml::Value> =
            serde_yaml::Deserializer::from_str(&hardening_manifest())
                .map(|d| serde_yaml::Value::deserialize(d).unwrap())
                .collect();
        assert_eq!(manifest.len(), 7);
        assert_eq!(manifest[0]["kind"], "ValidatingAdmissionPolicy");
        let _: serde_yaml::Value = serde_yaml::from_str(PSA).unwrap();
        let _: serde_yaml::Value = serde_yaml::from_str(AUDIT_POLICY).unwrap();
    }

    #[test]
    fn a_hardened_ingress_worker_is_tainted_and_serves_no_api() {
        let settings = Settings {
            enabled: true,
            agent: true,
            hardened: true,
            zone: ZONE_INGRESS.into(),
            server: "https://10.10.0.2:6443".into(),
            token: "K10abc::abcdef.0123456789abcdef".into(),
            ..Settings::default()
        };
        settings.validate().unwrap();
        let yaml = k3s_config(&settings, &mesh()).unwrap();
        assert!(yaml.contains("protect-kernel-defaults: true"), "{yaml}");
        assert!(
            yaml.contains("- uzcode.ai/zone=ingress:NoExecute"),
            "{yaml}"
        );
        assert!(!yaml.contains("secrets-encryption"), "{yaml}");
        assert!(!yaml.contains("kube-apiserver-arg"), "{yaml}");
        assert!(!yaml.contains("CriticalAddonsOnly"), "{yaml}");
    }

    #[test]
    fn workspace_and_ci_workers_are_tainted_from_the_start() {
        for zone in [ZONE_WORKSPACE, ZONE_CI] {
            let settings = Settings {
                enabled: true,
                agent: true,
                zone: zone.into(),
                server: "https://10.10.0.2:6443".into(),
                token: "K10abc::abcdef.0123456789abcdef".into(),
                ..Settings::default()
            };
            settings.validate().unwrap();
            let yaml = k3s_config(&settings, &mesh()).unwrap();
            assert!(
                yaml.contains(&format!("- uzcode.ai/zone={zone}:NoExecute")),
                "{yaml}"
            );
        }
        let worker = Settings {
            enabled: true,
            agent: true,
            zone: ZONE_WORKER.into(),
            server: "https://10.10.0.2:6443".into(),
            token: "t".into(),
            ..Settings::default()
        };
        assert!(!k3s_config(&worker, &mesh()).unwrap().contains("node-taint"));
        assert_eq!(zone_taint(ZONE_WORKER), None);
    }

    #[test]
    fn untrusted_nodes_reach_the_api_and_flannel_only() {
        let rules = |s: &Settings| -> Vec<String> {
            inbound_rules(s, true).iter().map(|r| r.join(" ")).collect()
        };
        // cp-1, with worker-1 (trusted) and workspace-1 (untrusted).
        let mut controller = Settings {
            enabled: true,
            peers: vec!["203.0.113.9".into(), "203.0.113.20".into()],
            controllers: Some(Vec::new()),
            untrusted: vec!["203.0.113.20".into()],
            api_from: Some(Vec::new()),
            ..Settings::default()
        };
        controller.validate().unwrap();
        let ws: Vec<String> = rules(&controller)
            .into_iter()
            .filter(|r| r.contains("203.0.113.20"))
            .collect();
        assert_eq!(
            ws,
            [
                "-s 203.0.113.20 -p tcp --dport 6443 -j ACCEPT",
                "-s 203.0.113.20 -p udp --dport 8472 -j ACCEPT",
                "-s 203.0.113.20 -p udp --dport 51820 -j ACCEPT",
                "-s 203.0.113.20 -p udp --dport 51821 -j ACCEPT",
            ]
        );
        // The trusted worker keeps its kubelet and node-exporter.
        let cp = rules(&controller);
        assert!(cp.contains(&"-s 203.0.113.9 -p tcp --dport 10250 -j ACCEPT".to_string()));

        // Even before the roles are known, the untrusted node gets no
        // more than that.
        controller.controllers = None;
        let cp = rules(&controller);
        assert!(cp.contains(&"-s 203.0.113.9 -j ACCEPT".to_string()));
        assert!(!cp.contains(&"-s 203.0.113.20 -j ACCEPT".to_string()));
        assert!(
            !cp.iter()
                .any(|r| r.contains("203.0.113.20") && r.contains("10250"))
        );

        // A worker lets an untrusted one in on flannel alone.
        let worker = Settings {
            enabled: true,
            agent: true,
            server: "https://203.0.113.1:6443".into(),
            token: "t".into(),
            peers: vec!["203.0.113.1".into(), "203.0.113.20".into()],
            controllers: Some(vec!["203.0.113.1".into()]),
            untrusted: vec!["203.0.113.20".into()],
            ..Settings::default()
        };
        let w: Vec<String> = rules(&worker)
            .into_iter()
            .filter(|r| r.contains("203.0.113.20"))
            .collect();
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(w.iter().all(|r| r.contains("-p udp")), "{w:?}");
        assert_eq!(Settings::parse(&worker.encode().unwrap()).unwrap(), worker);

        let bad = Settings {
            untrusted: vec!["workspace-1".into()],
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn the_untrusted_zones_pods_are_kept_off_the_nodes() {
        // workspace-1, whose pods are 10.42.9.0/24, next to cp-1 and
        // worker-1; ci-1's pods are 10.42.10.0/24.
        let ws = Settings {
            enabled: true,
            agent: true,
            server: "https://203.0.113.1:6443".into(),
            token: "t".into(),
            peers: vec![
                "203.0.113.1".into(),
                "203.0.113.9".into(),
                "2001:db8::9".into(),
            ],
            untrusted_pods: vec!["10.42.9.0/24".into(), "10.42.10.0/24".into()],
            ..Settings::default()
        };
        ws.validate().unwrap();
        assert_eq!(Settings::parse(&ws.encode().unwrap()).unwrap(), ws);
        let joined =
            |rules: &[Vec<String>]| -> Vec<String> { rules.iter().map(|r| r.join(" ")).collect() };
        let guard = pod_guard_rules(&ws, true);

        // Not to any of this host's addresses: NodePorts, the kubelet, ssh.
        assert_eq!(
            joined(&guard.local),
            [
                "-s 10.42.9.0/24 -m addrtype --dst-type LOCAL -m conntrack --ctstate NEW -j DROP",
                "-s 10.42.10.0/24 -m addrtype --dst-type LOCAL -m conntrack --ctstate NEW -j DROP",
            ]
        );
        // Not on to the other nodes, nor the metadata address.
        let forward = joined(&guard.forward);
        assert_eq!(forward.len(), 6, "{forward:?}");
        for want in [
            "-s 10.42.9.0/24 -d 169.254.169.254/32 -j DROP",
            "-s 10.42.9.0/24 -d 203.0.113.1 -m conntrack --ctstate NEW -j DROP",
            "-s 10.42.9.0/24 -d 203.0.113.9 -m conntrack --ctstate NEW -j DROP",
            "-s 10.42.10.0/24 -d 203.0.113.9 -m conntrack --ctstate NEW -j DROP",
        ] {
            assert!(forward.contains(&want.to_string()), "{want}: {forward:?}");
        }

        // On a workspace node, the API of a peer known to be a controller,
        // ahead of its DROP; not a worker's, and not on a CI node.
        let zone = |zone: &str| Settings {
            zone: zone.into(),
            controllers: Some(vec!["203.0.113.1".into()]),
            untrusted_pods: vec!["10.42.9.0/24".into()],
            ..ws.clone()
        };
        assert_eq!(
            joined(&pod_guard_rules(&zone(ZONE_WORKSPACE), true).forward),
            [
                "-s 10.42.9.0/24 -d 169.254.169.254/32 -j DROP",
                "-s 10.42.9.0/24 -d 203.0.113.1 -p tcp --dport 6443 -j RETURN",
                "-s 10.42.9.0/24 -d 203.0.113.1 -m conntrack --ctstate NEW -j DROP",
                "-s 10.42.9.0/24 -d 203.0.113.9 -m conntrack --ctstate NEW -j DROP",
            ]
        );
        let no_api = |s: &Settings| {
            let rules = joined(&pod_guard_rules(s, true).forward);
            !rules.iter().any(|r| r.contains("RETURN"))
        };
        assert!(no_api(&zone(ZONE_CI)));
        let roles_unknown = Settings {
            controllers: None,
            ..zone(ZONE_WORKSPACE)
        };
        assert!(no_api(&roles_unknown));

        // An IPv4 cluster has nothing to guard in IPv6.
        assert_eq!(pod_guard_rules(&ws, false), PodGuard::default());
        let dual = Settings {
            untrusted_pods: vec!["fd42:9::/64".into()],
            ..ws.clone()
        };
        let v6 = joined(&pod_guard_rules(&dual, false).forward);
        assert_eq!(
            v6,
            [
                "-s fd42:9::/64 -d fd00:ec2::254/128 -j DROP",
                "-s fd42:9::/64 -d 2001:db8::9 -m conntrack --ctstate NEW -j DROP",
            ]
        );

        // No untrusted zone, or no k3s, no guard.
        let plain = Settings {
            untrusted_pods: Vec::new(),
            ..ws.clone()
        };
        assert_eq!(pod_guard_rules(&plain, true), PodGuard::default());
        let off = Settings {
            enabled: false,
            ..ws.clone()
        };
        assert_eq!(pod_guard_rules(&off, true), PodGuard::default());

        let bad = Settings {
            untrusted_pods: vec!["10.42.9.1".into()],
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
    }

    /// Whether the zones' admission policy lets in a pod with
    /// `tolerations` in a namespace with `labels`, evaluated as the API
    /// server does.
    fn admitted(labels: serde_json::Value, tolerations: serde_json::Value) -> bool {
        let docs: Vec<serde_yaml::Value> = serde_yaml::Deserializer::from_str(&zones_policy())
            .map(|d| serde_yaml::Value::deserialize(d).unwrap())
            .collect();
        let expression = docs[0]["spec"]["validations"][0]["expression"]
            .as_str()
            .unwrap();
        let program = cel::Program::compile(expression).unwrap();
        let mut spec = serde_json::json!({"containers": [{"name": "c"}]});
        if !tolerations.is_null() {
            spec["tolerations"] = tolerations;
        }
        let mut ctx = cel::Context::default();
        ctx.add_variable("object", serde_json::json!({"spec": spec}))
            .unwrap();
        let mut namespace = serde_json::json!({"metadata": {"name": "ns"}});
        if !labels.is_null() {
            namespace["metadata"]["labels"] = labels;
        }
        ctx.add_variable("namespaceObject", namespace).unwrap();
        match program.execute(&ctx).unwrap() {
            cel::Value::Bool(b) => b,
            other => panic!("the policy gave {other:?}"),
        }
    }

    #[test]
    fn only_a_zones_own_namespace_tolerates_its_taint() {
        use serde_json::{Value, json};
        let zone = |z: &str| json!({ZONE_TAINT_KEY: z});
        let tolerate = |z: &str| json!([{"key": ZONE_TAINT_KEY, "operator": "Equal", "value": z, "effect": "NoExecute"}]);
        for z in TAINTED_ZONES {
            // A pod from another namespace that tolerates the taint is
            // refused: one without the label, or of another zone.
            assert!(!admitted(Value::Null, tolerate(z)), "{z}");
            assert!(!admitted(json!({"app": "x"}), tolerate(z)), "{z}");
            let other = if z == ZONE_CI {
                ZONE_WORKSPACE
            } else {
                ZONE_CI
            };
            assert!(!admitted(zone(other), tolerate(z)), "{z}");
            // Its own namespace's pods get in, by value.
            assert!(admitted(zone(z), tolerate(z)), "{z}");
            // Without the effect, the value still has to match.
            assert!(admitted(
                zone(z),
                json!([{"key": ZONE_TAINT_KEY, "value": z}])
            ));
            assert!(!admitted(
                zone(other),
                json!([{"key": ZONE_TAINT_KEY, "value": z}])
            ));
        }
        // Every zone at once, or every taint, is refused everywhere.
        let every_zone = json!([{"key": ZONE_TAINT_KEY, "operator": "Exists"}]);
        assert!(!admitted(zone(ZONE_WORKSPACE), every_zone));
        let everything = json!([{"operator": "Exists"}]);
        assert!(!admitted(zone(ZONE_INGRESS), everything.clone()));
        assert!(!admitted(Value::Null, everything));
        assert!(!admitted(
            Value::Null,
            json!([{"operator": "Exists", "effect": "NoExecute"}])
        ));

        // What can't reach a zone's NoExecute taint is fine.
        assert!(admitted(Value::Null, Value::Null));
        assert!(admitted(Value::Null, json!([])));
        assert!(admitted(
            Value::Null,
            json!([{"operator": "Exists", "effect": "NoSchedule"}])
        ));
        assert!(admitted(
            Value::Null,
            json!([
                {"key": "CriticalAddonsOnly", "operator": "Exists"},
                {"key": "node.kubernetes.io/not-ready", "operator": "Exists",
                 "effect": "NoExecute", "tolerationSeconds": 300},
            ])
        ));
        // One bad toleration among good ones is enough.
        assert!(!admitted(
            zone(ZONE_WORKSPACE),
            json!([
                {"key": "CriticalAddonsOnly", "operator": "Exists"},
                {"key": ZONE_TAINT_KEY, "value": ZONE_CI, "effect": "NoExecute"},
            ])
        ));
        assert!(ZONE_TOLERATION_CEL.contains(&format!("'{ZONE_TAINT_KEY}'")));
    }

    #[test]
    fn a_namespace_let_into_the_controllers_tolerates_their_taint_too() {
        use serde_json::json;
        let tolerate = |z: &str| json!([{"key": ZONE_TAINT_KEY, "operator": "Equal", "value": z, "effect": "NoExecute"}]);
        let both = json!({ZONE_TAINT_KEY: ZONE_INGRESS, "uzcode.ai/zone-controllers": "true"});
        assert!(admitted(both.clone(), tolerate(ZONE_CONTROLLERS)));
        assert!(admitted(both.clone(), tolerate(ZONE_INGRESS)));
        assert!(!admitted(both, tolerate(ZONE_CI)));
        // Only `true` lets it in, and only into that zone.
        assert!(!admitted(
            json!({"uzcode.ai/zone-controllers": "false"}),
            tolerate(ZONE_CONTROLLERS)
        ));
        assert!(!admitted(
            json!({"uzcode.ai/zone-ci": "true"}),
            tolerate(ZONE_CONTROLLERS)
        ));
        // An app's namespace doesn't get in.
        assert!(!admitted(json!({"app": "web"}), tolerate(ZONE_CONTROLLERS)));
        assert!(!admitted(
            json!({"uzcode.ai/zone-controllers": "true"}),
            json!([{"key": ZONE_TAINT_KEY, "operator": "Exists"}])
        ));
    }

    fn cluster_nodes(nodes: serde_json::Value) -> serde_json::Value {
        serde_json::json!({"items": nodes})
    }

    fn ctl_node(
        name: &str,
        controller: bool,
        taints: serde_json::Value,
        at: Option<u64>,
    ) -> serde_json::Value {
        let mut n = serde_json::json!({
            "metadata": {"name": name, "labels": {}, "annotations": {}},
            "spec": {"taints": taints},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        });
        if controller {
            n["metadata"]["labels"][CONTROL_PLANE_LABEL] = "true".into();
        }
        if let Some(at) = at {
            n["metadata"]["annotations"][TAINTED_AT_ANNOTATION] = at.to_string().into();
        }
        n
    }

    #[test]
    fn controllers_are_tainted_one_at_a_time_once_a_worker_takes_the_apps() {
        use serde_json::json;
        let zone =
            json!([{"key": ZONE_TAINT_KEY, "value": ZONE_CONTROLLERS, "effect": "NoExecute"}]);
        let ci = json!([{"key": ZONE_TAINT_KEY, "value": ZONE_CI, "effect": "NoExecute"}]);
        let none = json!({"items": []});
        let now = 10_000;

        // Controllers alone, or with tainted workers only: nowhere for the
        // apps to go.
        let alone = cluster_nodes(json!([
            ctl_node("c1", true, json!([]), None),
            ctl_node("ci1", false, ci, None)
        ]));
        assert!(matches!(
            controller_taint_step(&alone, &none, "c1", now),
            ControllerTaint::Wait(_)
        ));

        let nodes = cluster_nodes(json!([
            ctl_node("c2", true, json!([]), None),
            ctl_node("c1", true, json!([]), None),
            ctl_node("w1", false, json!([]), None),
        ]));
        // The first by name goes first.
        assert_eq!(
            controller_taint_step(&nodes, &none, "c1", now),
            ControllerTaint::Taint
        );
        assert!(
            matches!(controller_taint_step(&nodes, &none, "c2", now), ControllerTaint::Wait(w) if w.contains("c1"))
        );

        // A pod that only runs here and doesn't tolerate it holds it back.
        let pinned = json!({"items": [{
            "metadata": {"namespace": "uz-autoscaler", "name": "uz-autoscaler-x"},
            "spec": {"nodeSelector": {CONTROL_PLANE_LABEL: "true"}},
            "status": {"phase": "Running"},
        }]});
        assert!(matches!(
            controller_taint_step(&nodes, &pinned, "c1", now),
            ControllerTaint::Wait(w) if w.contains("uz-autoscaler/uz-autoscaler-x")
        ));
        let mut tolerant = pinned.clone();
        tolerant["items"][0]["spec"]["tolerations"] = json!([{"key": ZONE_TAINT_KEY, "operator": "Equal", "value": ZONE_CONTROLLERS, "effect": "NoExecute"}]);
        assert_eq!(
            controller_taint_step(&nodes, &tolerant, "c1", now),
            ControllerTaint::Taint
        );
        // An app that can go elsewhere doesn't.
        let app =
            json!({"items": [{"metadata": {"namespace": "web", "name": "web-1"}, "spec": {}}]});
        assert_eq!(
            controller_taint_step(&nodes, &app, "c1", now),
            ControllerTaint::Taint
        );

        // The next waits for the last one's pods to land.
        let nodes = cluster_nodes(json!([
            ctl_node("c1", true, zone.clone(), Some(now - 60)),
            ctl_node("c2", true, json!([]), None),
            ctl_node("w1", false, json!([]), None),
        ]));
        assert_eq!(
            controller_taint_step(&nodes, &none, "c1", now),
            ControllerTaint::Tainted
        );
        assert!(
            matches!(controller_taint_step(&nodes, &none, "c2", now), ControllerTaint::Wait(w) if w.contains("60s"))
        );
        assert_eq!(
            controller_taint_step(&nodes, &none, "c2", now - 60 + CONTROLLERS_SETTLE),
            ControllerTaint::Taint
        );
        // A controller that isn't Ready doesn't hold the others back.
        let mut down = ctl_node("c0", true, json!([]), None);
        down["status"]["conditions"][0]["status"] = "False".into();
        let nodes = cluster_nodes(json!([
            down,
            ctl_node("c1", true, json!([]), None),
            ctl_node("w1", false, json!([]), None)
        ]));
        assert_eq!(
            controller_taint_step(&nodes, &none, "c1", now),
            ControllerTaint::Taint
        );
        assert_eq!(
            controller_zone_taint(),
            "uzcode.ai/zone=controllers:NoExecute"
        );
    }

    #[test]
    fn the_zones_policy_binds_everywhere_but_kube_system() {
        let docs: Vec<serde_yaml::Value> = serde_yaml::Deserializer::from_str(&zones_policy())
            .map(|d| serde_yaml::Value::deserialize(d).unwrap())
            .collect();
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[1]["kind"], "ValidatingAdmissionPolicyBinding");
        assert_eq!(docs[1]["spec"]["policyName"], ZONES_POLICY);
        assert_eq!(
            docs[1]["spec"]["matchResources"]["namespaceSelector"]["matchExpressions"][0]["values"]
                [0],
            "kube-system"
        );
    }

    #[test]
    fn a_plain_cluster_is_left_as_it_was() {
        let settings = Settings {
            enabled: true,
            ..Settings::default()
        };
        let yaml = k3s_config(&settings, &mesh()).unwrap();
        assert!(!yaml.contains("protect-kernel-defaults"), "{yaml}");
        assert!(!yaml.contains("node-taint"), "{yaml}");
        assert!(!yaml.contains("disable"), "{yaml}");
    }

    #[test]
    fn traefik_can_be_turned_off_on_a_plain_cluster() {
        let mut settings = Settings {
            enabled: true,
            no_traefik: true,
            ..Settings::default()
        };
        let yaml = k3s_config(&settings, &mesh()).unwrap();
        assert!(yaml.contains("disable:\n- traefik"), "{yaml}");
        assert!(!yaml.contains("protect-kernel-defaults"), "{yaml}");
        // A worker runs no addons.
        settings.agent = true;
        settings.server = "https://10.10.0.2:6443".into();
        settings.token = "t".into();
        let yaml = k3s_config(&settings, &mesh()).unwrap();
        assert!(!yaml.contains("traefik"), "{yaml}");
        assert_eq!(
            Settings::parse(&settings.encode().unwrap()).unwrap(),
            settings
        );
    }

    #[test]
    fn zones_are_for_workers_and_known_ones_only() {
        let controller = Settings {
            enabled: true,
            zone: ZONE_INGRESS.into(),
            ..Settings::default()
        };
        assert!(controller.validate().is_err());
        let unknown = Settings {
            agent: true,
            zone: "dmz".into(),
            ..Settings::default()
        };
        assert!(unknown.validate().is_err());
    }

    #[test]
    fn bootstrap_tokens_are_told_from_the_server_token() {
        assert!(is_bootstrap_token("K10abc123::abcdef.0123456789abcdef"));
        assert!(is_bootstrap_token("abcdef.0123456789abcdef"));
        assert!(!is_bootstrap_token("K10abc123::server:0123456789abcdef"));
        assert!(!is_bootstrap_token("0123456789abcdef0123456789abcdef"));
        assert!(!is_bootstrap_token(""));
    }

    #[test]
    fn settings_round_trip_through_toml() {
        let settings = Settings {
            enabled: true,
            cluster_init: true,
            token: "t".into(),
            tls_san: vec!["edge".into()],
            peers: vec!["10.10.0.3".into()],
            api_from: Some(Vec::new()),
            version: "v1.31.4+k3s1".into(),
            ..Settings::default()
        };
        assert_eq!(
            Settings::parse(&settings.encode().unwrap()).unwrap(),
            settings
        );
    }

    #[test]
    fn a_controller_keeps_its_go_heap_under_most_of_its_memory() {
        let meminfo = "MemTotal:        3934292 kB\nMemFree:          123456 kB\n";
        let total = mem_total(meminfo).unwrap();
        assert_eq!(total, 3934292 * 1024);
        let controller = Settings {
            enabled: true,
            ..Settings::default()
        };
        // 60% of a 3.8 GiB cx23.
        assert_eq!(
            gomemlimit(&controller, total).unwrap().as_deref(),
            Some("2305MiB")
        );
        let worker = Settings {
            agent: true,
            ..controller.clone()
        };
        assert_eq!(gomemlimit(&worker, total).unwrap(), None);
        let with = |limit: &str, s: &Settings| Settings {
            memory_limit: limit.into(),
            ..s.clone()
        };
        assert_eq!(
            gomemlimit(&with("2GiB", &worker), total)
                .unwrap()
                .as_deref(),
            Some("2048MiB")
        );
        assert_eq!(
            gomemlimit(&with("50%", &controller), total)
                .unwrap()
                .as_deref(),
            Some("1921MiB")
        );
        assert_eq!(gomemlimit(&with("off", &controller), total).unwrap(), None);
        for bad in ["2G", "0%", "101%", "64MiB", "lots", "-1MiB"] {
            assert!(with(bad, &controller).validate().is_err(), "{bad}");
        }
        let limited = with("2200MiB", &controller);
        assert_eq!(
            Settings::parse(&limited.encode().unwrap()).unwrap(),
            limited
        );
        assert_eq!(
            memory_drop_in("/etc/systemd/system/k3s.service"),
            "/etc/systemd/system/k3s.service.d/uzcode-memory.conf"
        );
        assert!(
            memory_drop_in_body("2305MiB").ends_with("[Service]\nEnvironment=GOMEMLIMIT=2305MiB\n")
        );
    }
}
