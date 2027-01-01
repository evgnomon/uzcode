// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Node groups (ADR-0002, #90): every node of a cluster is in a group, and a
//! group keeps itself at its size.
//!
//! The groups live in the user config first,
//! `~/.config/uzcode/kube/<context>/groups.yaml`. `uz kube group apply`
//! checks them and delivers them to the [`CONFIG`] ConfigMap in
//! [`NAMESPACE`], where the autoscaler reads them, with the providers'
//! credentials in the [`TOKENS`] Secret; `uz kube group save` takes back
//! what the cluster has. A group's nodes carry [`GROUP_LABEL`] and
//! [`TEMPLATE_LABEL`], so `uz kube group` tells which are up to date.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Where the autoscaler runs, with the groups and the providers' tokens.
pub const NAMESPACE: &str = "uz-autoscaler";
/// The ConfigMap in [`NAMESPACE`] with the groups, key [`CONFIG_KEY`].
pub const CONFIG: &str = "node-groups";
pub const CONFIG_KEY: &str = "groups.json";
/// The Secret in [`NAMESPACE`] with each provider's credentials, as JSON
/// under the provider's name (`hetzner`, `upcloud`).
pub const TOKENS: &str = "provider-tokens";
/// The Secret in [`NAMESPACE`] with what a new controller joins with
/// (#101): each controller's uzcoded keeps its own key there, the node's
/// name, holding a [`crate::kube::join::ControllerJoin`] as JSON (the
/// cluster's server token, the API's allow-list, the shared TLS names).
pub const CONTROLLER_JOIN: &str = "controller-join";
/// The Secret in [`NAMESPACE`] a new node is enrolled with uzcode.ai from
/// (#139): each controller that calls home keeps its own key there, the
/// node's name, holding a [`crate::kube::join::Enroller`] as JSON (where it
/// calls and its host secret). Whoever makes a node (the autoscaler, `uz
/// kube group add`) asks with it for a one-time token, which the node's
/// bundle carries ([`crate::kube::join::with_callhome`]).
pub const CALLHOME: &str = "uzcode-callhome";
/// The Secret in [`NAMESPACE`] with each bastion group's keys and
/// settings (#111), `<group>.toml` ([`bastion_key`]): the bundle its
/// bastion comes up with (`uz_daemon::bundle::Bundle::bastion`: its mesh
/// key and config, its firewall and its SSH host keys, from the vault).
/// `uz bastion apply` delivers it (`uz kube group apply` runs it).
pub const BASTION_KEYS: &str = "bastion-keys";
/// The ConfigMap in [`NAMESPACE`] a new bastion checks in to, once it's up,
/// under its server's name ([`CheckIn`]): the only thing it may change,
/// with its one-hour join token, whose group is [`BASTION_CHECKIN_GROUP`].
pub const BASTION_READY: &str = "bastion-ready";
pub const BASTION_CHECKIN_GROUP: &str = "system:bootstrappers:uzcode:bastion";
/// The ConfigMap in [`NAMESPACE`] where the autoscaler says how each group
/// is doing (#97), key [`STATUS_KEY`], as JSON: each group's nodes, its
/// cost and the autoscaler's recent decisions. A controller's uzcoded
/// hands it to the console.
pub const STATUS: &str = "node-groups-status";
pub const STATUS_KEY: &str = "status.json";
/// The key in [`STATUS`] where the autoscaler keeps its cluster's addresses,
/// as JSON: each one's server, and since when it left. `uz net forget`
/// reads it (`uz_daemon::forget`, which has the same names).
pub const ADDRESSES_KEY: &str = "addresses.json";

/// The data key of `group`'s bundle in [`BASTION_KEYS`].
pub fn bastion_key(group: &str) -> String {
    format!("{group}.toml")
}

/// What a new bastion says when it checks in (`uz_daemon::daemon::
/// checkin::Report`, the same shape): its tunnel's public key and sshd's
/// public host keys (`<type> <base64>`, sorted).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckIn {
    pub wireguard: String,
    pub ssh: Vec<String>,
    #[serde(default)]
    pub at: u64,
}

impl CheckIn {
    /// What a bastion that came up with the bundle `stored` (what `uz
    /// bastion apply` delivered) says: its mesh public key and the public
    /// halves of its SSH host keys.
    pub fn expected(stored: &str) -> Result<CheckIn> {
        let bundle: toml::Table = toml::from_str(stored).context("parse the stored bundle")?;
        let wireguard = bundle
            .get("mesh")
            .and_then(|m| m.get("public_key"))
            .and_then(|k| k.as_str())
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .context("the stored bundle has no mesh public key")?;
        let mut ssh: Vec<String> = bundle
            .get("ssh")
            .and_then(|s| s.get("host_keys"))
            .and_then(|k| k.as_table())
            .into_iter()
            .flatten()
            .filter(|(name, _)| name.ends_with(".pub"))
            .filter_map(|(_, key)| key.as_str())
            .map(public_key)
            .filter(|k| !k.is_empty())
            .collect();
        ssh.sort();
        if ssh.is_empty() {
            bail!("the stored bundle has no SSH host keys");
        }
        Ok(CheckIn {
            wireguard,
            ssh,
            at: 0,
        })
    }

    /// Whether a bastion that says `self` came up as `expected` says: the
    /// same tunnel key, and every host key your machines know (an image
    /// may make more of its own).
    pub fn matches(&self, expected: &CheckIn) -> bool {
        self.wireguard.trim() == expected.wireguard
            && expected
                .ssh
                .iter()
                .all(|k| self.ssh.iter().any(|s| public_key(s) == *k))
    }
}

/// A public key line as `<type> <base64>`, without its comment.
fn public_key(line: &str) -> String {
    line.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// On a node: it's to be replaced, since when (seconds since the epoch).
/// `uz kube group remove` puts it on a controller, and rotation (#102) on
/// an out-of-date one; the autoscaler then brings a new one in first.
pub const REPLACE_ANNOTATION: &str = "uzcode.ai/replace";
/// On a node: the Floating IPs its host answers on, comma-separated, as
/// its uzcoded says (`uz_daemon::kube::FLOATING_IPS_ANNOTATION`). The
/// API's IP (#112) only goes to a controller that lists it.
pub const FLOATING_IPS_ANNOTATION: &str = "uzcode.ai/floating-ips";
/// On a node: the uzcoded it runs, `<version> <first 12 of its SHA-256>`,
/// as it says itself (`uz_daemon::kube::UZCODED_ANNOTATION`, #132).
pub const UZCODED_ANNOTATION: &str = "uzcode.ai/uzcoded";
/// What every object `uz kube group` makes carries.
pub const MANAGED_BY: &str = "app.kubernetes.io/managed-by";
pub const MANAGER: &str = "uz-kube-group";

/// The group a node is in.
pub const GROUP_LABEL: &str = "uzcode.ai/group";
/// The hash of the group's template the node was made from.
pub const TEMPLATE_LABEL: &str = "uzcode.ai/template";
/// The provider a node runs on.
pub const PROVIDER_LABEL: &str = "uzcode.ai/provider";
/// The provider location a node runs in (`fsn1`, `de-fra1`).
pub const REGION_LABEL: &str = "topology.kubernetes.io/region";
/// The zone a node is in (ADR-0001), set by the controllers once it joined.
pub const ZONE_LABEL: &str = "node-restriction.kubernetes.io/zone";
/// The label k3s gives a controller's node.
pub const CONTROL_PLANE_LABEL: &str = "node-role.kubernetes.io/control-plane";

/// The finalizer the autoscaler keeps on its groups' Nodes, so a Node
/// deleted by hand (`kubectl delete node`) stays until its server is
/// powered off and deleted, and a replacement is on its way (#93).
pub const FINALIZER: &str = "uzcode.ai/autoscaler";

/// What a group's servers carry at their provider: the cluster (its
/// kube-system namespace's UID, see [`cluster_id`]), the group and the
/// template hash. The autoscaler counts a server with these and no Node
/// yet as joining, and deletes it once it's been that way too long.
pub const SERVER_CLUSTER_LABEL: &str = "uzcode-cluster";
pub const SERVER_GROUP_LABEL: &str = "uzcode-group";
pub const SERVER_TEMPLATE_LABEL: &str = "uzcode-template";

/// The key of [`CONFIG`] with the SSH public key new servers take (your
/// `~/.ssh/id_ed25519.pub`), so a provider never mails a root password.
pub const SSH_KEY: &str = "ssh_public_key";

/// The autoscaler's Lease in [`NAMESPACE`]: only its holder acts.
pub const LEASE: &str = "uz-autoscaler";

/// A cluster's id at the providers: its kube-system namespace's UID,
/// which every client of the cluster can read and which no other cluster
/// has. From `kubectl get namespace kube-system -o json`.
pub fn cluster_id(kube_system: &Value) -> Result<String> {
    kube_system["metadata"]["uid"]
        .as_str()
        .filter(|u| !u.is_empty())
        .map(str::to_string)
        .context("the kube-system namespace has no uid")
}

/// The group a node made by hand belongs to (`uz kube group adopt`): a
/// controller to the controllers' group; any other node to the group of
/// its zone that has its provider and location. `None` when no group, or
/// more than one, fits.
pub fn adoptive_group<'a>(groups: &'a Groups, labels: &Value) -> Option<&'a str> {
    let label = |key: &str| labels[key].as_str();
    let controller = label(CONTROL_PLANE_LABEL) == Some("true");
    let provider = label(PROVIDER_LABEL).or(label("provider"));
    let location = label(REGION_LABEL);
    let fits: Vec<&str> = groups
        .iter()
        .filter(|(_, g)| match g.role {
            Role::Controller => controller,
            Role::Bastion => false,
            _ => !controller && g.zone.is_some() && g.zone.as_deref() == label(ZONE_LABEL),
        })
        .filter(|(_, g)| match (provider, location) {
            (Some(p), Some(l)) => g.places().contains(&(p.to_string(), l.to_string())),
            _ => false,
        })
        .map(|(n, _)| n.as_str())
        .collect();
    match fits.as_slice() {
        [one] => Some(one),
        _ => None,
    }
}

pub const DEFAULT_IMAGE: &str = "debian-13";
pub const DEFAULT_IDLE: &str = "30m";
pub const DEFAULT_MAX_AGE: &str = "30d";
/// How long a controller may be NotReady before it's replaced.
pub const CONTROLLER_DEAD_AFTER: &str = "10m";
/// How long any other node may be NotReady before it's replaced.
pub const DEAD_AFTER: &str = "5m";

/// What a group's nodes are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Controller,
    Worker,
    Ingress,
    Bastion,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Controller => "controller",
            Role::Worker => "worker",
            Role::Ingress => "ingress",
            Role::Bastion => "bastion",
        }
    }
}

/// What a Floating IP is advertised for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    /// The edge: web A records, MX, NS and glue (#100).
    Ingress,
    /// Your machines' WireGuard peers and allow-lists (#100, #111).
    Bastion,
    /// The Kubernetes API in kubeconfigs (#112).
    Api,
    /// The address chosen traffic leaves from (#113).
    Egress,
}

impl Purpose {
    pub fn name(self) -> &'static str {
        match self {
            Purpose::Ingress => "ingress",
            Purpose::Bastion => "bastion",
            Purpose::Api => "api",
            Purpose::Egress => "egress",
        }
    }
}

/// One provider a group's nodes may come from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Offer {
    /// `hetzner` or `upcloud`.
    pub name: String,
    /// The provider's server type: `cx23`, `2xCPU-4GB`.
    pub server_type: String,
    /// The provider's own locations, to spread across: `fsn1`, `de-fra1`.
    pub locations: Vec<String>,
}

/// An address advertised outside the cluster, held by one of the group's
/// nodes. Only `for` has to be given: `uz kube group apply` makes the IP
/// at the provider and writes it, its provider and its location back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloatingIp {
    /// The address; none until `uz kube group apply` makes it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    #[serde(rename = "for")]
    pub purpose: Purpose,
    /// [default: the group's first provider]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    /// Its home location; it can go anywhere in that location's network
    /// zone (Hetzner) or zone (UpCloud) [default: the provider's first
    /// location in the group].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
    /// An egress IP's: the traffic that leaves from it (#113). Everything
    /// else leaves from the node it comes from, as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traffic: Vec<Traffic>,
}

/// Traffic that leaves the cluster from an egress Floating IP (#113):
/// what the pods it picks send to the ports and destinations it lists,
/// outside the cluster. It's routed to the node holding the IP and leaves
/// with the IP as its source (SNAT) there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Traffic {
    /// The pods' namespace [default: any].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    /// Labels the pods all have [default: any].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// TCP and UDP ports it goes to [default: any].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    /// Addresses and CIDRs it goes to [default: anywhere outside the
    /// cluster].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<String>,
}

impl Traffic {
    /// Whether a pod (as the API has it) is one this picks.
    pub fn picks(&self, pod: &Value) -> bool {
        let meta = &pod["metadata"];
        (self.namespace.is_empty() || meta["namespace"] == self.namespace.as_str())
            && self
                .labels
                .iter()
                .all(|(k, v)| meta["labels"][k] == v.as_str())
    }

    /// "mail pods to port 25", for listings.
    pub fn describe(&self) -> String {
        let mut who = match self.namespace.as_str() {
            "" => "pods".to_string(),
            ns => format!("{ns} pods"),
        };
        if !self.labels.is_empty() {
            let labels: Vec<String> = self
                .labels
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            who.push_str(&format!(" with {}", labels.join(",")));
        }
        if !self.ports.is_empty() {
            let ports: Vec<String> = self.ports.iter().map(u16::to_string).collect();
            let s = if ports.len() == 1 { "" } else { "s" };
            who.push_str(&format!(" to port{s} {}", ports.join(",")));
        }
        if !self.to.is_empty() {
            who.push_str(&format!(" at {}", self.to.join(",")));
        }
        who
    }
}

/// On the node holding an egress Floating IP (#113): the IP and, for each
/// of its [`Traffic`] rules, the pods it picks now, as JSON
/// ([`EgressEntry`]). The autoscaler keeps it where the IP is; every
/// node's uzcoded routes the picked pods' traffic to that node, which
/// sends it from the IP. The same name as `uz_daemon::egress::ANNOTATION`.
pub const EGRESS_ANNOTATION: &str = "uzcode.ai/egress";

/// One egress IP a node holds, as [`EGRESS_ANNOTATION`] lists them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressEntry {
    pub ip: String,
    #[serde(default)]
    pub traffic: Vec<EgressRule>,
}

/// One [`Traffic`] rule with the pods' addresses it picks now.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRule {
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<String>,
}

/// What an egress IP's traffic is now: each rule with the addresses of
/// the running pods (on the pod network) it picks.
pub fn egress_entry(ip: &FloatingIp, pods: &[Value]) -> EgressEntry {
    let traffic = ip
        .traffic
        .iter()
        .map(|t| {
            let mut sources: Vec<String> = pods
                .iter()
                .filter(|p| t.picks(p))
                .filter(|p| p["spec"]["hostNetwork"] != true)
                .filter(|p| !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed")))
                .filter_map(|p| p["status"]["podIP"].as_str())
                .filter(|a| a.parse::<std::net::Ipv4Addr>().is_ok())
                .map(str::to_string)
                .collect();
            sources.sort();
            sources.dedup();
            EgressRule {
                sources,
                ports: t.ports.clone(),
                to: t.to.clone(),
            }
        })
        .collect();
    EgressEntry {
        ip: ip.ip.clone(),
        traffic,
    }
}

/// The labels `uz kube group apply` puts on a Floating IP it makes, where
/// the provider takes labels (Hetzner): the cluster, the group and what
/// it's for, so one made by an apply that failed after is found again.
pub const IP_FOR_LABEL: &str = "uzcode-for";

/// A group: what its nodes are, where they come from and how many.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    pub role: Role,
    /// ADR-0001's zone (`worker`, `ci`, `workspace`, `ingress`); none for
    /// controllers and the bastion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// In order of preference.
    pub providers: Vec<Offer>,
    #[serde(default = "default_image")]
    pub image: String,
    /// A fixed size, or `min` and `max` for a group that follows the load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
    /// How long a node stays idle before it goes (`min`/`max` groups).
    #[serde(default = "default_idle")]
    pub idle: String,
    /// How long a node may be NotReady before it's replaced [default: 10m
    /// for controllers, 5m for the rest].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dead_after: Option<String>,
    /// Nodes older than this are rotated.
    #[serde(default = "default_max_age")]
    pub max_age: String,
    /// When single-pod workloads may be moved on purpose, e.g. 02:00-05:00
    /// (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotate_window: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub floating_ips: Vec<FloatingIp>,
    /// Controllers: who may reach the API besides the nodes and the
    /// bastion (#60), as for `uz kube lock --from`: addresses and CIDRs,
    /// `[0.0.0.0/0, ::/0]` for anyone. `uz kube lock` keeps it here;
    /// `lock`, `enable` and `replace` deliver it to the controllers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_from: Option<Vec<String>>,
    /// The bastion's place in the mesh (#122): its tunnel address and
    /// public key, what it passes on and its firewall. `uz net mesh` and
    /// `uz bastion` take the bastion from here, named like the group and
    /// on its Floating IP, so no inventory host is kept for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<BastionMesh>,
    /// Controllers: the API takes ID tokens for its admins (#140) from the
    /// controllers' own signer, which signs them only after a touch of one
    /// of the admins' passkeys (#152): what kubectl in an admin shell on
    /// the bastion logs in with, so no credential is kept there. Part of
    /// the template (but its passkeys), so the controllers are replaced,
    /// one at a time, when it changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<Oidc>,
    /// The Go soft memory limit its nodes' k3s runs with (`GOMEMLIMIT`,
    /// #252): a size (`2200MiB`, `2GiB`), a share of the node's memory
    /// (`60%`) or `off`. Left out, a controller keeps 60% of its memory and
    /// a worker none (`uz_daemon::kube::gomemlimit`). Part of the template
    /// when set, so the nodes are replaced, one at a time, when it changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit: Option<String>,
}

/// [`Group::oidc`] (`uz_daemon::kube::Oidc`, the same shape, and the
/// passkeys): what a token is made out to, the accounts that are
/// cluster-admins, and their passkeys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Oidc {
    /// An issuer outside the cluster (e.g. `https://api.uzcode.ai`) the
    /// API server takes admin tokens from too, until a token of the
    /// controllers' signer has worked; left out, the signer's only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub issuer: String,
    /// A token's `aud` [default: kubernetes, what uzcode.ai's admin shells
    /// carry].
    #[serde(default = "default_oidc_client_id")]
    pub client_id: String,
    /// The uzcode.ai accounts (their ids, a token's `sub`) bound to
    /// cluster-admin; nobody else's token is taken.
    pub admins: Vec<String>,
    /// The site the admins' passkeys are made and touched on [default:
    /// uzcode.ai].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    /// The admins' passkeys (#152): the controllers' signer signs a token
    /// only for a touch of one of these. `uz kube group passkeys pull`
    /// takes the ones made on uzcode.ai in, `uz kube group apply` delivers
    /// them (the kube-system Secret `uzcode-admin-passkeys`). Not part of
    /// the template: a new one replaces no controller.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<Passkey>,
}

/// The site admin passkeys are made on when `rp_id` doesn't say.
pub const PASSKEY_SITE: &str = "uzcode.ai";

/// One admin's passkey (`uz_daemon::signer::Passkey`, the same shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passkey {
    /// The credential's id, base64url.
    pub id: String,
    /// Its public key: P-256, SubjectPublicKeyInfo DER in base64url.
    pub public_key: String,
    /// The admin it logs in (one of `admins`).
    pub admin: String,
    /// What it's on.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
}

impl Oidc {
    /// The site its passkeys are made and touched on.
    pub fn site(&self) -> &str {
        self.rp_id.as_deref().unwrap_or(PASSKEY_SITE)
    }

    /// Without the passkeys: what goes in the template, and in a new
    /// controller's kube.toml (the passkeys go in a Secret).
    pub fn without_passkeys(&self) -> Oidc {
        Oidc {
            rp_id: None,
            passkeys: Vec::new(),
            ..self.clone()
        }
    }
}

fn default_oidc_client_id() -> String {
    "kubernetes".into()
}

/// [`Group::mesh`]: what `uz net mesh` keeps in an inventory host's
/// host_vars, for a bastion that has no host of its own. Its private key
/// is in the vault under the group's name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BastionMesh {
    /// Its tunnel address, e.g. 10.10.0.1.
    pub address: String,
    /// Its WireGuard public key.
    pub public_key: String,
    /// What it passes on from the tunnel, as `uzcode_gateway`
    /// (`tcp:6443:kube-controllers`, `tcp:22:kube-nodes`, ...).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateway: Vec<String>,
    /// Its firewall, as `uzcode_firewall` (`uz net firewall` keeps it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall: Option<Value>,
}

fn default_image() -> String {
    DEFAULT_IMAGE.into()
}

fn default_idle() -> String {
    DEFAULT_IDLE.into()
}

fn default_max_age() -> String {
    DEFAULT_MAX_AGE.into()
}

impl Group {
    /// How long a node of this group may be NotReady.
    pub fn dead_after(&self) -> &str {
        match (&self.dead_after, self.role) {
            (Some(d), _) => d,
            (None, Role::Controller) => CONTROLLER_DEAD_AFTER,
            (None, _) => DEAD_AFTER,
        }
    }

    /// Every `(provider, location)` the group may put a node in.
    pub fn places(&self) -> BTreeSet<(String, String)> {
        self.providers
            .iter()
            .flat_map(|o| o.locations.iter().map(|l| (o.name.clone(), l.clone())))
            .collect()
    }

    /// Where a Floating IP of the group lives: its own provider and
    /// location, else the group's first provider and that provider's first
    /// location. `None` when neither says.
    pub fn ip_home(&self, ip: &FloatingIp) -> Option<(String, String)> {
        let provider = if ip.provider.is_empty() {
            self.providers.first()?.name.clone()
        } else {
            ip.provider.clone()
        };
        let location = if ip.location.is_empty() {
            self.providers
                .iter()
                .find(|o| o.name == provider)?
                .locations
                .first()?
                .clone()
        } else {
            ip.location.clone()
        };
        Some((provider, location))
    }

    /// Every Floating IP with its provider and location filled in.
    pub fn with_ip_homes(&self) -> Group {
        let mut group = self.clone();
        for ip in &mut group.floating_ips {
            if let Some((provider, location)) = self.ip_home(ip) {
                ip.provider = provider;
                ip.location = location;
            }
        }
        group
    }

    /// Whether a node at `provider`'s `location` can hold every one of the
    /// group's Floating IPs: its own provider, in each one's network zone
    /// (Hetzner) or zone (UpCloud).
    pub fn ips_reach(&self, provider: &str, location: &str) -> bool {
        self.floating_ips.iter().all(|ip| {
            let Some((home_provider, home)) = self.ip_home(ip) else {
                return false;
            };
            home_provider == provider
                && cloud::Provider::parse(provider)
                    .is_ok_and(|p| p.network_zone(location) == p.network_zone(&home))
        })
    }

    /// Every place all of the group's Floating IPs reach, its own places
    /// or not: with a Hetzner IP, each location of its network zone. None
    /// for a group without Floating IPs.
    pub fn ip_places(&self) -> Vec<(String, String)> {
        let Some(first) = self.floating_ips.first() else {
            return Vec::new();
        };
        let Some((provider, home)) = self.ip_home(first) else {
            return Vec::new();
        };
        let Ok(p) = cloud::Provider::parse(&provider) else {
            return Vec::new();
        };
        p.zone_locations(&p.network_zone(&home))
            .into_iter()
            .filter(|l| self.ips_reach(&provider, l))
            .map(|l| (provider.clone(), l))
            .collect()
    }

    /// The fewest nodes the group has: its size, or `min`.
    pub fn floor(&self) -> u32 {
        self.size.or(self.min).unwrap_or_default()
    }

    /// `3`, or `1-4` for a group that follows the load.
    pub fn size_text(&self) -> String {
        match (self.size, self.min, self.max) {
            (Some(size), _, _) => size.to_string(),
            (None, Some(min), Some(max)) => format!("{min}-{max}"),
            _ => "?".into(),
        }
    }

    /// A short hash of what a node is made from: the image and each
    /// provider's server type and locations. A node whose
    /// [`TEMPLATE_LABEL`] differs is out of date (#102).
    pub fn template(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut template = json!({
            "image": self.image,
            "providers": self.providers,
        });
        // Only when set, so the groups without one keep their nodes.
        if let Some(oidc) = &self.oidc {
            template["oidc"] = json!(oidc.without_passkeys());
        }
        if let Some(limit) = &self.memory_limit {
            template["memory_limit"] = json!(limit);
        }
        Sha256::digest(template.to_string().as_bytes())
            .iter()
            .take(5)
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

/// The groups by name.
pub type Groups = BTreeMap<String, Group>;

/// Where the edge answers for good: the ingress groups' Floating IPs that
/// are made, which go to each replacement node (#100), so names pointing
/// at them outlive the nodes. Empty when no ingress group has one.
pub fn edge_ips(groups: &Groups) -> Vec<std::net::IpAddr> {
    ips_for(groups, Purpose::Ingress)
}

/// Where the bastions' traffic leaves from: their groups' Floating IPs,
/// which a bastion SNATs what it passes on to. So what a mesh member sends
/// through a bastion arrives from one of these: the `staff` zone takes
/// its calls from them alone (ADR-0001, #185).
pub fn bastion_ips(groups: &Groups) -> Vec<std::net::IpAddr> {
    ips_for(groups, Purpose::Bastion)
}

/// The made Floating IPs for `purpose`, sorted.
fn ips_for(groups: &Groups, purpose: Purpose) -> Vec<std::net::IpAddr> {
    let mut ips: Vec<std::net::IpAddr> = groups
        .values()
        .flat_map(|g| &g.floating_ips)
        .filter(|ip| ip.purpose == purpose)
        .filter_map(|ip| ip.ip.parse().ok())
        .collect();
    ips.sort();
    ips.dedup();
    ips
}

/// `context`'s groups in the user config; none without a groups.yaml.
fn context_groups(context: &str) -> Result<Groups> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    read_groups(&groups_path(Path::new(&home), context))
}

/// [`edge_ips`] of `context`'s groups in the user config; none without
/// a groups.yaml.
pub fn context_edge_ips(context: &str) -> Result<Vec<std::net::IpAddr>> {
    Ok(edge_ips(&context_groups(context)?))
}

/// [`bastion_ips`] of `context`'s groups in the user config; none without
/// a groups.yaml.
pub fn context_bastion_ips(context: &str) -> Result<Vec<std::net::IpAddr>> {
    Ok(bastion_ips(&context_groups(context)?))
}

/// `30s`, `10m`, `2h`, `30d` or plain seconds, as seconds.
pub fn parse_duration(text: &str) -> Result<u64> {
    let text = text.trim();
    let (digits, unit) = text.split_at(
        text.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len()),
    );
    let n: u64 = digits
        .parse()
        .with_context(|| format!("{text:?} is not a duration like 10m, 2h or 30d"))?;
    let scale = match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => bail!("{text:?} is not a duration like 10m, 2h or 30d"),
    };
    Ok(n * scale)
}

/// `HH:MM-HH:MM`.
fn check_window(text: &str) -> Result<()> {
    let time = |t: &str| -> Option<()> {
        let (h, m) = t.trim().split_once(':')?;
        (h.len() == 2 && m.len() == 2 && h.parse::<u8>().ok()? < 24 && m.parse::<u8>().ok()? < 60)
            .then_some(())
    };
    text.split_once('-')
        .and_then(|(from, to)| time(from).and(time(to)))
        .with_context(|| {
            format!("rotate_window {text:?}: want HH:MM-HH:MM (UTC), e.g. 02:00-05:00")
        })
}

/// A group name has to fit in a server and Node name with a suffix.
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 30
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if !ok {
        bail!("'{name}' can't be a group name: use up to 30 lowercase letters, digits and dashes");
    }
    Ok(())
}

fn provider(name: &str) -> Result<cloud::Provider> {
    cloud::Provider::parse(name).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Whether `limit` is a [`Group::memory_limit`] the daemon takes: `off`,
/// a share `1%` to `100%`, or a whole size in B, KiB, MiB, GiB or TiB of
/// 128MiB or more (`uz_daemon::kube::Settings::validate`, the same).
fn memory_limit_ok(limit: &str) -> bool {
    let limit = limit.trim();
    if limit == "off" {
        return true;
    }
    if let Some(share) = limit.strip_suffix('%') {
        return share
            .trim()
            .parse::<u64>()
            .is_ok_and(|s| (1..=100).contains(&s));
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
        _ => return false,
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .is_some_and(|b| b >= 128 << 20)
}

/// Whether one group makes sense on its own.
pub fn check_group(name: &str, group: &Group) -> Result<()> {
    check_name(name)?;
    let fail = |what: String| -> Result<()> { bail!("group {name}: {what}") };
    if group.providers.is_empty() {
        return fail("give it at least one provider under providers:".into());
    }
    let mut seen = BTreeSet::new();
    for offer in &group.providers {
        provider(&offer.name).with_context(|| format!("group {name}"))?;
        if !seen.insert(offer.name.as_str()) {
            return fail(format!("{} is listed twice under providers:", offer.name));
        }
        if offer.server_type.trim().is_empty() {
            return fail(format!("{} has no server_type", offer.name));
        }
        if offer.locations.is_empty() {
            return fail(format!("{} has no locations", offer.name));
        }
    }
    match (group.size, group.min, group.max) {
        (Some(0), _, _) => return fail("size has to be at least 1".into()),
        (Some(_), None, None) => {}
        (None, Some(min), Some(max)) if min <= max && max > 0 => {
            if matches!(group.role, Role::Controller | Role::Bastion | Role::Ingress) {
                return fail(format!(
                    "a {} group has a fixed size: give it size:, not min: and max:",
                    group.role.name()
                ));
            }
        }
        (None, Some(_), Some(_)) => {
            return fail("min has to be at most max, and max at least 1".into());
        }
        _ => return fail("give it either size:, or both min: and max:".into()),
    }
    for (what, text) in [
        ("idle", group.idle.as_str()),
        ("max_age", group.max_age.as_str()),
        ("dead_after", group.dead_after()),
    ] {
        parse_duration(text).with_context(|| format!("group {name}: {what}"))?;
    }
    if let Some(window) = &group.rotate_window {
        check_window(window).with_context(|| format!("group {name}"))?;
    }
    let places = group.places();
    let locations = places.len();
    match group.role {
        Role::Controller => {
            let size = group.size.unwrap_or_default();
            if size < 3 || size.is_multiple_of(2) {
                return fail(
                    "controllers keep etcd's quorum: give them an odd size of 3 or more".into(),
                );
            }
            if locations < 3 {
                return fail(format!(
                    "controllers go one per location, so losing one never takes quorum: \
                     give them at least 3 locations, not {locations}"
                ));
            }
        }
        Role::Ingress | Role::Bastion if group.size != Some(1) => {
            return fail(format!(
                "a {} group is a group of one: size: 1 (make a second group for a second copy)",
                group.role.name()
            ));
        }
        _ if group.floor() >= 2 && locations < 2 => {
            return fail(format!(
                "{} copies in one location go down together: give it at least 2 locations",
                group.floor()
            ));
        }
        _ => {}
    }
    if group.api_from.is_some() && group.role != Role::Controller {
        return fail("api_from is for the controllers' group only".into());
    }
    if let Some(oidc) = &group.oidc {
        if group.role != Role::Controller {
            return fail("oidc is for the controllers' group only".into());
        }
        let issuer = oidc.issuer.strip_prefix("https://").unwrap_or_default();
        if !oidc.issuer.is_empty() && (issuer.is_empty() || oidc.issuer.ends_with('/')) {
            return fail(format!(
                "oidc: issuer {:?} should be an https:// URL without a trailing slash",
                oidc.issuer
            ));
        }
        if oidc.client_id.trim().is_empty() {
            return fail("oidc: give it a client_id".into());
        }
        if oidc.admins.is_empty() {
            return fail("oidc: name an admin, the uzcode.ai account (its id) that runs it".into());
        }
        let fine = |a: &str| {
            !a.is_empty()
                && a.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
        };
        if let Some(bad) = oidc.admins.iter().find(|a| !fine(a)) {
            return fail(format!("oidc: admin {bad:?} isn't an account id"));
        }
        let b64url = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        };
        for p in &oidc.passkeys {
            if !b64url(&p.id) || !b64url(&p.public_key) {
                return fail(format!(
                    "oidc: passkey {:?} needs its id and public_key in base64url",
                    p.name
                ));
            }
            if !oidc.admins.contains(&p.admin) {
                return fail(format!(
                    "oidc: passkey {:?} is for {:?}, who isn't one of the admins",
                    p.name, p.admin
                ));
            }
        }
    }
    if let Some(limit) = &group.memory_limit
        && !memory_limit_ok(limit)
    {
        return fail(format!(
            "memory_limit {limit:?} should be a size (2200MiB, 2GiB), a share of the node's \
             memory (60%) or off"
        ));
    }
    if let Some(mesh) = &group.mesh {
        if group.role != Role::Bastion {
            return fail("mesh is for a bastion group only".into());
        }
        if mesh.address.parse::<std::net::Ipv4Addr>().is_err() {
            return fail(format!(
                "mesh: address {:?} is not an IPv4 address",
                mesh.address
            ));
        }
        if mesh.public_key.trim().is_empty() {
            return fail("mesh: give it the bastion's public_key".into());
        }
    }
    for source in group.api_from.iter().flatten() {
        let (addr, bits) = source.split_once('/').unwrap_or((source, ""));
        let ok = addr.parse::<std::net::IpAddr>().is_ok_and(|ip| {
            let max = if ip.is_ipv4() { 32 } else { 128 };
            bits.is_empty() || bits.parse::<u8>().is_ok_and(|b| b <= max)
        });
        if !ok {
            return fail(format!(
                "api_from {source:?} is not an IP address or CIDR (uz kube lock --from \
                 resolves host names)"
            ));
        }
    }
    for ip in &group.floating_ips {
        let allowed = match ip.purpose {
            Purpose::Api => group.role == Role::Controller,
            Purpose::Bastion => group.role == Role::Bastion,
            Purpose::Ingress => group.role == Role::Ingress,
            Purpose::Egress => group.role == Role::Worker,
        };
        if !allowed {
            return fail(format!(
                "a Floating IP for {} doesn't go on a {} group",
                ip.purpose.name(),
                group.role.name()
            ));
        }
        if !ip.ip.is_empty() && ip.ip.parse::<std::net::IpAddr>().is_err() {
            return fail(format!("Floating IP {:?} is not an IP address", ip.ip));
        }
        if !ip.traffic.is_empty() && ip.purpose != Purpose::Egress {
            return fail(format!(
                "traffic is for egress Floating IPs, not one for {}",
                ip.purpose.name()
            ));
        }
        if ip.purpose == Purpose::Egress && ip.ip.contains(':') {
            return fail(format!(
                "egress Floating IP {} is IPv6: egress is IPv4 only for now",
                ip.ip
            ));
        }
        for t in &ip.traffic {
            if t.namespace.is_empty() && t.labels.is_empty() {
                return fail(
                    "an egress IP's traffic picks pods by namespace or labels, not every pod"
                        .into(),
                );
            }
            if t.ports.contains(&0) {
                return fail("an egress IP's traffic goes to ports 1 to 65535, not 0".into());
            }
            for to in &t.to {
                let (addr, bits) = to.split_once('/').unwrap_or((to, "32"));
                if addr.parse::<std::net::Ipv4Addr>().is_err()
                    || bits.parse::<u8>().map_or(true, |b| b > 32)
                {
                    return fail(format!(
                        "egress traffic to {to:?}: an IPv4 address or CIDR, please"
                    ));
                }
            }
        }
        let shown = if ip.ip.is_empty() {
            format!("the Floating IP for {}", ip.purpose.name())
        } else {
            format!("Floating IP {}", ip.ip)
        };
        let Some((ip_provider, ip_location)) = group.ip_home(ip) else {
            return fail(format!(
                "{shown}: {} isn't one of its providers, so give it a location:",
                ip.provider
            ));
        };
        let home = provider(&ip_provider).with_context(|| format!("group {name}"))?;
        let zone = home.network_zone(&ip_location);
        for (p, location) in &places {
            if *p != ip_provider || provider(p)?.network_zone(location) != zone {
                return fail(format!(
                    "{shown} ({ip_provider} {ip_location}) can only go to {ip_provider} \
                     servers in {zone}, and {p} {location} isn't there"
                ));
            }
        }
    }
    Ok(())
}

/// Whether the groups make sense together: each on its own, one
/// controllers' group at most, no Floating IP in two places, and ingress
/// groups that don't all sit in the same places.
pub fn check_groups(groups: &Groups) -> Result<()> {
    for (name, group) in groups {
        check_group(name, group)?;
    }
    let controllers: Vec<&String> = groups
        .iter()
        .filter(|(_, g)| g.role == Role::Controller)
        .map(|(n, _)| n)
        .collect();
    if controllers.len() > 1 {
        bail!(
            "one group of controllers per cluster, not {}: {}",
            controllers.len(),
            join(&controllers)
        );
    }
    let mut ips: BTreeMap<&str, &str> = BTreeMap::new();
    for (name, group) in groups {
        for ip in group.floating_ips.iter().filter(|ip| !ip.ip.is_empty()) {
            if let Some(other) = ips.insert(ip.ip.as_str(), name.as_str()) {
                bail!("Floating IP {} is in both {other} and {name}", ip.ip);
            }
        }
    }
    let ingress: Vec<(&String, BTreeSet<(String, String)>)> = groups
        .iter()
        .filter(|(_, g)| g.role == Role::Ingress)
        .map(|(n, g)| (n, g.places()))
        .collect();
    if ingress.len() >= 2 && ingress.iter().all(|(_, p)| *p == ingress[0].1) {
        bail!(
            "the ingress groups ({}) all sit in the same places: put them in different \
             locations or providers, so one going down leaves the edge served",
            join(&ingress.iter().map(|(n, _)| *n).collect::<Vec<_>>())
        );
    }
    Ok(())
}

/// What isn't wrong but should change: an ingress or bastion group without
/// its Floating IP, whose address changes with its node, and a Floating IP
/// not made yet.
pub fn warnings(groups: &Groups) -> Vec<String> {
    let mut found = Vec::new();
    for (name, group) in groups {
        for ip in group
            .floating_ips
            .iter()
            .filter(|ip| ip.purpose == Purpose::Egress && ip.traffic.is_empty())
        {
            found.push(format!(
                "group {name}'s egress Floating IP {} has no traffic: nothing leaves from it \
                 (`uz mail configure` gives it Stalwart's port 25)",
                ip.ip
            ));
        }
        for ip in group.floating_ips.iter().filter(|ip| ip.ip.is_empty()) {
            found.push(format!(
                "group {name}'s Floating IP for {} isn't made yet: `uz kube group apply` makes it",
                ip.purpose.name()
            ));
        }
        let wanted = match group.role {
            Role::Ingress => Purpose::Ingress,
            Role::Bastion => Purpose::Bastion,
            Role::Controller => Purpose::Api,
            _ => continue,
        };
        if group.floating_ips.iter().any(|ip| ip.purpose == wanted) {
            continue;
        }
        if wanted == Purpose::Api {
            found.push(format!(
                "group {name} has no Floating IP for api: kubeconfigs point at one controller, \
                 whose address goes when it's replaced (#112)"
            ));
        } else {
            found.push(format!(
                "group {name} has no Floating IP for {}: replacing its node changes its address",
                wanted.name()
            ));
        }
    }
    found
}

/// The name a Floating IP `uz kube group apply` makes gets: the group and
/// what it's for (`ingress-a-ingress`).
pub fn ip_name(group: &str, purpose: Purpose) -> String {
    format!("{group}-{}", purpose.name())
}

/// The labels of a Floating IP `uz kube group apply` makes for `group`.
pub fn ip_labels(cluster: &str, group: &str, purpose: Purpose) -> cloud::Labels {
    cloud::Labels::from([
        (SERVER_CLUSTER_LABEL.to_string(), cluster.to_string()),
        (SERVER_GROUP_LABEL.to_string(), group.to_string()),
        (IP_FOR_LABEL.to_string(), purpose.name().to_string()),
    ])
}

/// Of a provider's Floating IPs, one an earlier apply made for `group` and
/// `purpose` (by its labels) in `location`'s network zone that no group
/// lists: what an apply that failed before writing groups.yaml left.
pub fn reusable_ip<'a>(
    have: &'a [cloud::FloatingIp],
    groups: &Groups,
    cluster: &str,
    group: &str,
    purpose: Purpose,
    location: &str,
) -> Option<&'a cloud::FloatingIp> {
    let listed: BTreeSet<&str> = groups
        .values()
        .flat_map(|g| g.floating_ips.iter().map(|ip| ip.ip.as_str()))
        .collect();
    let want = ip_labels(cluster, group, purpose);
    have.iter().find(|ip| {
        !listed.contains(ip.ip.as_str())
            && want.iter().all(|(k, v)| ip.labels.get(k) == Some(v))
            && cloud::Provider::parse(&ip.provider)
                .is_ok_and(|p| p.network_zone(location) == ip.network_zone)
    })
}

fn join(names: &[&String]) -> String {
    names
        .iter()
        .map(|n| n.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The groups' file in the user config for `context`.
pub fn groups_path(home: &Path, context: &str) -> PathBuf {
    home.join(".config/uzcode/kube")
        .join(context.replace('/', "_"))
        .join("groups.yaml")
}

#[derive(Default, Serialize, Deserialize)]
struct GroupsFile {
    #[serde(default)]
    groups: Groups,
}

/// The groups in `path`, none when it isn't there.
pub fn read_groups(path: &Path) -> Result<Groups> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Groups::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let file: GroupsFile =
        serde_yaml::from_str(&text).with_context(|| format!("reading {}", path.display()))?;
    check_groups(&file.groups).with_context(|| format!("in {}", path.display()))?;
    Ok(file.groups)
}

/// Writes `groups` to `path`.
pub fn write_groups(path: &Path, groups: &Groups) -> Result<()> {
    let body = serde_yaml::to_string(&GroupsFile {
        groups: groups.clone(),
    })?;
    let text = format!(
        "# The node groups of this cluster (ADR-0002): `uz kube group save` writes\n\
         # this file, `uz kube group apply` delivers it to the cluster.\n{body}"
    );
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("making {}", dir.display()))?;
    }
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

/// The groups in the [`CONFIG`] ConfigMap, as `kubectl get -o json` gives
/// it.
pub fn groups_from_config(config: &Value) -> Result<Groups> {
    match config["data"][CONFIG_KEY].as_str() {
        Some(text) => serde_json::from_str(text)
            .with_context(|| format!("reading the groups in {NAMESPACE}/{CONFIG}")),
        None => Ok(Groups::new()),
    }
}

/// The autoscaler's namespace, under Pod Security `restricted`, let onto
/// the controllers (#151), where it runs.
pub fn namespace() -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": NAMESPACE, "labels": {
            "pod-security.kubernetes.io/enforce": "restricted",
            "pod-security.kubernetes.io/enforce-version": "latest",
            crate::kube::roles::controllers::NAMESPACE_LABEL: "true",
        }},
    })
}

/// The ConfigMap the autoscaler reads the groups from, with the SSH
/// public key its servers take ([`SSH_KEY`]).
pub fn groups_config(groups: &Groups, ssh_public_key: Option<&str>) -> Value {
    let mut data = json!({CONFIG_KEY: serde_json::to_string_pretty(groups).unwrap_or_default()});
    if let Some(key) = ssh_public_key.map(str::trim).filter(|k| !k.is_empty()) {
        data[SSH_KEY] = json!(key);
    }
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": CONFIG, "namespace": NAMESPACE, "labels": {MANAGED_BY: MANAGER}},
        "data": data,
    })
}

/// The SSH public key in the [`CONFIG`] ConfigMap.
pub fn ssh_key_from_config(config: &Value) -> Option<String> {
    config["data"][SSH_KEY]
        .as_str()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_string)
}

/// The Secret with each provider's credentials, as the `cloud` crate takes
/// them.
pub fn tokens_secret(credentials: &BTreeMap<String, Value>) -> Value {
    let data: BTreeMap<&String, String> = credentials
        .iter()
        .map(|(provider, creds)| {
            use base64::Engine;
            (
                provider,
                base64::engine::general_purpose::STANDARD.encode(creds.to_string()),
            )
        })
        .collect();
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": {"name": TOKENS, "namespace": NAMESPACE, "labels": {MANAGED_BY: MANAGER}},
        "data": data,
    })
}

/// The kube-system Secret the controllers' token signer reads the admins'
/// passkeys from (`uz_daemon::signer::PASSKEYS_SECRET`, #152).
pub const PASSKEYS_SECRET: &str = "uzcode-admin-passkeys";
pub const PASSKEYS_KEY: &str = "passkeys.json";

/// The controllers group's `oidc`, if it has one.
pub fn controllers_oidc(groups: &Groups) -> Option<&Oidc> {
    groups
        .values()
        .find(|g| g.role == Role::Controller)
        .and_then(|g| g.oidc.as_ref())
}

/// The Secret with the admins' passkeys, as the controllers' signer takes
/// them (`uz_daemon::signer::Passkeys`): none is a Secret too, so a
/// passkey taken out of the config goes from the cluster.
pub fn passkeys_secret(oidc: &Oidc) -> Value {
    use base64::Engine;
    let passkeys = json!({"rp_id": oidc.site(), "passkeys": oidc.passkeys});
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": {
            "name": PASSKEYS_SECRET,
            "namespace": "kube-system",
            "labels": {MANAGED_BY: MANAGER},
        },
        "data": {
            PASSKEYS_KEY: base64::engine::general_purpose::STANDARD.encode(passkeys.to_string()),
        },
    })
}

/// The providers the groups use.
pub fn providers_used(groups: &Groups) -> BTreeSet<String> {
    groups
        .values()
        .flat_map(|g| g.providers.iter().map(|o| o.name.clone()))
        .collect()
}

/// A node as `uz kube group` lists it.
#[derive(Debug, Clone, PartialEq)]
pub struct GroupNode {
    pub name: String,
    pub group: Option<String>,
    pub provider: Option<String>,
    pub location: Option<String>,
    pub ready: bool,
    /// Seconds since the Node was made.
    pub age: Option<u64>,
    pub template: Option<String>,
    /// Marked to be replaced ([`REPLACE_ANNOTATION`]): rotating.
    pub rotating: bool,
    /// The uzcoded it runs ([`UZCODED_ANNOTATION`]); `None` from one too
    /// old to say.
    pub uzcoded: Option<String>,
}

/// The nodes in `kubectl get nodes -o json`, at `now` (seconds since the
/// epoch).
pub fn parse_group_nodes(nodes: &Value, now: i64) -> Vec<GroupNode> {
    nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|node| {
            let label = |key: &str| node["metadata"]["labels"][key].as_str().map(str::to_string);
            let ready = node["status"]["conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| c["type"] == "Ready" && c["status"] == "True");
            let age = node["metadata"]["creationTimestamp"]
                .as_str()
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                .map(|t| (now - t.timestamp()).max(0) as u64);
            GroupNode {
                name: node["metadata"]["name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                group: label(GROUP_LABEL),
                // Nodes made by hand have the CSI driver's older label.
                provider: label(PROVIDER_LABEL).or_else(|| label("provider")),
                location: label(REGION_LABEL),
                ready,
                age,
                template: label(TEMPLATE_LABEL),
                rotating: node["metadata"]["annotations"][REPLACE_ANNOTATION].is_string(),
                uzcoded: node["metadata"]["annotations"][UZCODED_ANNOTATION]
                    .as_str()
                    .map(str::to_string),
            }
        })
        .collect()
}

/// `3d`, `5h`, `12m` or `40s`.
pub fn age_text(seconds: u64) -> String {
    match seconds {
        s if s >= 86400 => format!("{}d", s / 86400),
        s if s >= 3600 => format!("{}h", s / 3600),
        s if s >= 60 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// Why a node of `group` is out of date, if it is: made from another
/// template, or older than `max_age` (#102). A node made by hand carries
/// no template and is never out of date by itself: it's rotated only when
/// marked (`uz kube group rotate`), since moving it may change what the
/// world outside knows (#96).
pub fn out_of_date(group: &Group, node: &GroupNode) -> Option<String> {
    stale(group, node.template.as_deref()?, node.age?)
}

/// Why a node made from `template`, `age` seconds old, is out of date in
/// `group`, if it is: the autoscaler rotates it (#102).
pub fn stale(group: &Group, template: &str, age: u64) -> Option<String> {
    if template != group.template() {
        return Some(format!(
            "made from template {template}, the group's is {}",
            group.template()
        ));
    }
    let max_age = parse_duration(&group.max_age).ok()?;
    (age > max_age).then(|| format!("{} old, past max_age {}", age_text(age), group.max_age))
}

/// Whether `now` (seconds since the epoch) is in a `rotate_window`
/// (`HH:MM-HH:MM`, UTC); one that ends before it starts goes past
/// midnight. No window, or one that can't be read: any time.
pub fn in_window(window: Option<&str>, now: i64) -> bool {
    let Some(window) = window else {
        return true;
    };
    let minutes = |t: &str| -> Option<i64> {
        let (h, m) = t.trim().split_once(':')?;
        Some(h.parse::<i64>().ok()? * 60 + m.parse::<i64>().ok()?)
    };
    let Some((from, to)) = window
        .split_once('-')
        .and_then(|(a, b)| Some((minutes(a)?, minutes(b)?)))
    else {
        return true;
    };
    let at = now.rem_euclid(86400) / 60;
    if from <= to {
        (from..to).contains(&at)
    } else {
        at >= from || at < to
    }
}

/// The lines of `uz kube group`: each group with its nodes, then the nodes
/// in no group.
pub fn report(groups: &Groups, nodes: &[GroupNode]) -> Vec<String> {
    report_with(groups, nodes, &BTreeMap::new(), &BTreeMap::new())
}

/// A volume bound to a place, which a pod of a group uses (#105).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundVolume {
    /// The PV, or `namespace/claim` for a claim not bound yet.
    pub volume: String,
    /// `namespace/name` of the pod.
    pub pod: String,
}

/// One place a group is in or may go to, with what's bound to it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceStatus {
    pub provider: String,
    pub location: String,
    /// The group's live nodes there.
    pub nodes: u32,
    /// The volumes of the group's pods a node there reaches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<BoundVolume>,
}

/// Where a group is and what's bound there, as the autoscaler sees it each
/// round (#105): in the status ConfigMap ([`STATUS`]), for `uz kube group`
/// and the console.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placement {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub places: Vec<PlaceStatus>,
    /// Volumes of the group's pods no place of the group reaches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreached: Vec<BoundVolume>,
    /// Why a node the group needs can't be placed now.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unplaced: Vec<String>,
}

/// Each group's [`Placement`] in the status ConfigMap's JSON, by name.
pub fn placements(status: &Value) -> BTreeMap<String, Placement> {
    status["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|g| {
            let name = g["name"].as_str()?.to_string();
            Some((name, serde_json::from_value(g.clone()).ok()?))
        })
        .collect()
}

fn volumes_text(volumes: &[BoundVolume]) -> String {
    volumes
        .iter()
        .map(|v| format!("{} ({})", v.volume, v.pod))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The lines under group `name` for its places: each with its nodes and
/// what's bound there, a place holding volumes with no node of the group
/// said, then the volumes no place reaches and why a node can't be placed.
fn placement_lines(name: &str, placement: &Placement) -> Vec<String> {
    let mut lines = Vec::new();
    for p in &placement.places {
        let mut line = format!("  at {}:{}: {} node(s)", p.provider, p.location, p.nodes);
        if !p.volumes.is_empty() {
            line.push_str(&format!(", holds {}", volumes_text(&p.volumes)));
            if p.nodes == 0 {
                line.push_str(&format!(
                    "; no node of {name} is there, so their pods wait for one"
                ));
            }
        }
        lines.push(line);
    }
    if !placement.unreached.is_empty() {
        lines.push(format!(
            "  no place of {name} reaches {}",
            volumes_text(&placement.unreached)
        ));
    }
    for why in &placement.unplaced {
        lines.push(format!("  can't place a node: {why}"));
    }
    lines
}

/// A bastion group's server at its provider (#122): the bastion is no
/// Node, so `uz kube group ls` asks the provider.
#[derive(Debug, Clone, PartialEq)]
pub struct BastionServer {
    pub name: String,
    pub provider: String,
    pub location: String,
    /// The provider's word for it: `running`, `started`, `off`, ...
    pub status: String,
    /// Seconds since the provider made it.
    pub age: Option<u64>,
    pub template: Option<String>,
    /// The group's Floating IPs on it: the one holding them is the bastion.
    pub holds: Vec<String>,
}

/// The servers of bastion group `group_name` of cluster `cluster` among
/// `servers`, with the Floating IPs of `ips` each holds, at `now`
/// (seconds since the epoch).
pub fn bastion_servers(
    group_name: &str,
    cluster: &str,
    servers: &[cloud::Server],
    ips: &[cloud::FloatingIp],
    now: i64,
) -> Vec<BastionServer> {
    servers
        .iter()
        .filter(|s| {
            !cluster.is_empty()
                && s.labels.get(SERVER_CLUSTER_LABEL).map(String::as_str) == Some(cluster)
                && s.labels.get(SERVER_GROUP_LABEL).map(String::as_str) == Some(group_name)
        })
        .map(|s| BastionServer {
            name: s.name.clone(),
            provider: s.provider.clone(),
            location: s.location.clone(),
            status: s.status.clone(),
            age: s
                .created
                .as_deref()
                .and_then(created_epoch)
                .map(|t| (now - t).max(0) as u64),
            template: s.labels.get(SERVER_TEMPLATE_LABEL).cloned(),
            holds: ips
                .iter()
                .filter(|ip| ip.server.as_deref() == Some(s.id.as_str()))
                .map(|ip| ip.ip.clone())
                .collect(),
        })
        .collect()
}

/// When a provider says a server was made, as seconds since the epoch:
/// Hetzner spells it RFC 3339, UpCloud as the seconds themselves.
pub fn created_epoch(created: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(created)
        .map(|t| t.timestamp())
        .ok()
        .or_else(|| created.trim().parse().ok())
}

/// [`report`], with the servers of the bastion groups and the autoscaler's
/// [`Placement`] of each group, by group name.
pub fn report_with(
    groups: &Groups,
    nodes: &[GroupNode],
    bastions: &BTreeMap<String, Result<Vec<BastionServer>, String>>,
    placements: &BTreeMap<String, Placement>,
) -> Vec<String> {
    let mut lines = Vec::new();
    for (name, group) in groups {
        if group.role == Role::Bastion {
            lines.extend(bastion_report(name, group, bastions.get(name)));
            continue;
        }
        let members: Vec<&GroupNode> = nodes
            .iter()
            .filter(|n| n.group.as_deref() == Some(name))
            .collect();
        let places: Vec<String> = group
            .places()
            .iter()
            .map(|(p, l)| format!("{p}:{l}"))
            .collect();
        let ips: Vec<String> = group
            .floating_ips
            .iter()
            .map(|ip| match ip.ip.as_str() {
                "" => format!("not made yet ({})", ip.purpose.name()),
                addr => format!("{addr} ({})", ip.purpose.name()),
            })
            .collect();
        let mut head = format!(
            "{name}: {}{}, size {}, {} node(s), template {}, in {}",
            group.role.name(),
            group
                .zone
                .as_deref()
                .map(|z| format!(" in zone {z}"))
                .unwrap_or_default(),
            group.size_text(),
            members.len(),
            group.template(),
            places.join(" ")
        );
        if !ips.is_empty() {
            head.push_str(&format!(", Floating IPs {}", ips.join(" ")));
        }
        lines.push(head);
        for node in members {
            lines.push(format!(
                "  {:20} {:8} {:9} {:10} {:>5}  uzcoded {:32}  {}",
                node.name,
                if node.ready { "Ready" } else { "NotReady" },
                node.provider.as_deref().unwrap_or("-"),
                node.location.as_deref().unwrap_or("-"),
                node.age.map(age_text).unwrap_or_else(|| "-".into()),
                node.uzcoded.as_deref().unwrap_or("?"),
                if node.rotating {
                    "rotating: a new node comes first".to_string()
                } else if let Some(why) = out_of_date(group, node) {
                    format!("out of date ({why})")
                } else if node.template.is_none() {
                    "made by hand (rotated by `uz kube group rotate`)".into()
                } else {
                    "up to date".into()
                },
            ));
        }
        if let Some(placement) = placements.get(name) {
            lines.extend(placement_lines(name, placement));
        }
    }
    let loose: Vec<&str> = nodes
        .iter()
        .filter(|n| n.group.as_ref().is_none_or(|g| !groups.contains_key(g)))
        .map(|n| n.name.as_str())
        .collect();
    if !loose.is_empty() {
        lines.push(format!("in no group: {}", loose.join(", ")));
    }
    lines
}

/// The lines of bastion group `name`: its head, then each of its servers
/// at the provider, the one holding its Floating IP the bastion.
fn bastion_report(
    name: &str,
    group: &Group,
    servers: Option<&Result<Vec<BastionServer>, String>>,
) -> Vec<String> {
    let places: Vec<String> = group
        .places()
        .iter()
        .map(|(p, l)| format!("{p}:{l}"))
        .collect();
    let ips: Vec<String> = group
        .floating_ips
        .iter()
        .map(|ip| match ip.ip.as_str() {
            "" => format!("not made yet ({})", ip.purpose.name()),
            addr => format!("{addr} ({})", ip.purpose.name()),
        })
        .collect();
    let count = match servers {
        Some(Ok(list)) => format!("{} server(s)", list.len()),
        _ => "server(s) unknown".into(),
    };
    let mut head = format!(
        "{name}: bastion, size {}, {count}, template {}, in {}",
        group.size_text(),
        group.template(),
        places.join(" ")
    );
    if !ips.is_empty() {
        head.push_str(&format!(", Floating IPs {}", ips.join(" ")));
    }
    let mut lines = vec![head];
    match servers {
        None => {}
        Some(Err(e)) => lines.push(format!("  can't list its servers: {e}")),
        Some(Ok(list)) => {
            for s in list {
                let state = if s.holds.is_empty() {
                    "coming up or going: holds no Floating IP".to_string()
                } else {
                    let why = s
                        .template
                        .as_deref()
                        .zip(s.age)
                        .and_then(|(t, age)| stale(group, t, age));
                    match why {
                        Some(why) => {
                            format!("the bastion on {}, out of date ({why})", s.holds.join(" "))
                        }
                        None => format!("the bastion on {}, up to date", s.holds.join(" ")),
                    }
                };
                lines.push(format!(
                    "  {:20} {:8} {:9} {:10} {:>5}  {}",
                    s.name,
                    s.status,
                    s.provider,
                    s.location,
                    s.age.map(age_text).unwrap_or_else(|| "-".into()),
                    state
                ));
            }
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(name: &str, locations: &[&str]) -> Offer {
        Offer {
            name: name.into(),
            server_type: "cx23".into(),
            locations: locations.iter().map(|l| l.to_string()).collect(),
        }
    }

    fn group(role: Role, size: u32, offers: Vec<Offer>) -> Group {
        Group {
            role,
            zone: None,
            providers: offers,
            image: DEFAULT_IMAGE.into(),
            size: Some(size),
            min: None,
            max: None,
            idle: DEFAULT_IDLE.into(),
            dead_after: None,
            max_age: DEFAULT_MAX_AGE.into(),
            rotate_window: None,
            floating_ips: vec![],
            api_from: None,
            mesh: None,
            oidc: None,
            memory_limit: None,
        }
    }

    fn ip(addr: &str, purpose: Purpose, provider: &str, location: &str) -> FloatingIp {
        FloatingIp {
            ip: addr.into(),
            purpose,
            provider: provider.into(),
            location: location.into(),
            traffic: Vec::new(),
        }
    }

    fn err(name: &str, g: &Group) -> String {
        format!("{:#}", check_group(name, g).unwrap_err())
    }

    #[test]
    fn nodes_made_by_hand_go_in_the_group_of_their_zone_and_place() {
        let mut workers = group(Role::Worker, 2, vec![offer("hetzner", &["nbg1", "fsn1"])]);
        workers.zone = Some("worker".into());
        let mut ingress_a = group(Role::Ingress, 1, vec![offer("hetzner", &["nbg1"])]);
        ingress_a.zone = Some("ingress".into());
        let mut ingress_b = group(Role::Ingress, 1, vec![offer("hetzner", &["fsn1"])]);
        ingress_b.zone = Some("ingress".into());
        let controllers = group(
            Role::Controller,
            3,
            vec![offer("hetzner", &["fsn1", "nbg1", "hel1"])],
        );
        let groups: Groups = [
            ("workers".to_string(), workers),
            ("ingress-a".to_string(), ingress_a),
            ("ingress-b".to_string(), ingress_b),
            ("controllers".to_string(), controllers),
        ]
        .into();
        let node = |zone: &str, location: &str| json!({ZONE_LABEL: zone, "provider": "hetzner", REGION_LABEL: location});
        assert_eq!(
            adoptive_group(&groups, &node("worker", "fsn1")),
            Some("workers")
        );
        assert_eq!(
            adoptive_group(&groups, &node("ingress", "nbg1")),
            Some("ingress-a")
        );
        assert_eq!(
            adoptive_group(&groups, &node("ingress", "fsn1")),
            Some("ingress-b")
        );
        assert_eq!(adoptive_group(&groups, &node("ci", "fsn1")), None);
        assert_eq!(adoptive_group(&groups, &node("worker", "hel1")), None);
        let cp = json!({CONTROL_PLANE_LABEL: "true", "provider": "hetzner", REGION_LABEL: "hel1"});
        assert_eq!(adoptive_group(&groups, &cp), Some("controllers"));
        let config = groups_config(&groups, Some("ssh-ed25519 AAAA me\n"));
        assert_eq!(
            ssh_key_from_config(&config).as_deref(),
            Some("ssh-ed25519 AAAA me")
        );
        assert_eq!(groups_from_config(&config).unwrap(), groups);
        assert!(ssh_key_from_config(&groups_config(&groups, None)).is_none());
    }

    #[test]
    fn controllers_go_one_per_location() {
        let ok = group(
            Role::Controller,
            3,
            vec![offer("hetzner", &["fsn1", "nbg1", "hel1"])],
        );
        check_group("controllers", &ok).unwrap();
        assert_eq!(ok.dead_after(), "10m");
        let two = group(
            Role::Controller,
            3,
            vec![offer("hetzner", &["fsn1", "nbg1"])],
        );
        assert!(err("controllers", &two).contains("at least 3 locations"));
        let even = group(
            Role::Controller,
            4,
            vec![offer("hetzner", &["fsn1", "nbg1", "hel1"])],
        );
        assert!(err("controllers", &even).contains("odd size"));
        // Spread across providers counts too.
        let mixed = group(
            Role::Controller,
            3,
            vec![
                offer("hetzner", &["fsn1", "nbg1"]),
                offer("upcloud", &["de-fra1"]),
            ],
        );
        check_group("controllers", &mixed).unwrap();
    }

    #[test]
    fn two_copies_need_two_locations() {
        let mut workers = group(Role::Worker, 2, vec![offer("hetzner", &["nbg1"])]);
        assert!(err("workers", &workers).contains("at least 2 locations"));
        workers.providers[0].locations.push("fsn1".into());
        check_group("workers", &workers).unwrap();
        assert_eq!(workers.dead_after(), "5m");
        let one = group(Role::Worker, 1, vec![offer("hetzner", &["nbg1"])]);
        check_group("ws", &one).unwrap();
    }

    #[test]
    fn sizes_are_fixed_or_follow_the_load() {
        let mut ci = group(Role::Worker, 1, vec![offer("hetzner", &["nbg1", "fsn1"])]);
        ci.size = None;
        assert!(err("ci", &ci).contains("either size:"));
        ci.min = Some(3);
        ci.max = Some(1);
        assert!(err("ci", &ci).contains("at most max"));
        ci.min = Some(0);
        ci.max = Some(4);
        check_group("ci", &ci).unwrap();
        assert_eq!(ci.size_text(), "0-4");
        let mut bastion = group(Role::Bastion, 1, vec![offer("upcloud", &["dk-cph1"])]);
        bastion.size = None;
        bastion.min = Some(1);
        bastion.max = Some(2);
        assert!(err("bastion", &bastion).contains("fixed size"));
    }

    #[test]
    fn floating_ips_must_reach_every_location() {
        let mut ingress = group(Role::Ingress, 1, vec![offer("hetzner", &["fsn1", "nbg1"])]);
        let alone = Groups::from([("ingress-a".to_string(), ingress.clone())]);
        check_groups(&alone).unwrap();
        assert!(warnings(&alone)[0].contains("no Floating IP for ingress"));
        ingress
            .floating_ips
            .push(ip("1.2.3.4", Purpose::Ingress, "hetzner", "fsn1"));
        check_group("ingress-a", &ingress).unwrap();
        assert!(warnings(&Groups::from([("ingress-a".to_string(), ingress.clone())])).is_empty());
        ingress.providers[0].locations.push("ash".into());
        assert!(err("ingress-a", &ingress).contains("hetzner ash isn't there"));
        let mut up = group(Role::Bastion, 1, vec![offer("upcloud", &["dk-cph1"])]);
        up.floating_ips
            .push(ip("5.6.7.8", Purpose::Bastion, "upcloud", "dk-cph1"));
        check_group("bastion", &up).unwrap();
        up.providers.push(offer("hetzner", &["fsn1"]));
        assert!(err("bastion", &up).contains("can only go to upcloud servers"));
    }

    #[test]
    fn the_edge_answers_on_the_ingress_ips_that_are_made() {
        let mut a = group(Role::Ingress, 1, vec![offer("hetzner", &["fsn1"])]);
        a.floating_ips
            .push(ip("91.98.103.115", Purpose::Ingress, "hetzner", "fsn1"));
        let mut b = group(Role::Ingress, 1, vec![offer("hetzner", &["nbg1"])]);
        b.floating_ips
            .push(ip("", Purpose::Ingress, "hetzner", "nbg1"));
        let mut workers = group(Role::Worker, 1, vec![offer("hetzner", &["nbg1"])]);
        workers
            .floating_ips
            .push(ip("167.233.183.152", Purpose::Egress, "hetzner", "nbg1"));
        let mut groups = Groups::from([
            ("ingress-a".to_string(), a),
            ("ingress-b".to_string(), b),
            ("workers".to_string(), workers),
        ]);
        assert_eq!(
            edge_ips(&groups),
            ["91.98.103.115".parse::<std::net::IpAddr>().unwrap()]
        );
        groups.remove("ingress-a");
        assert!(edge_ips(&groups).is_empty());
    }

    #[test]
    fn a_floating_ip_needs_only_what_its_for() {
        let yaml = "groups:\n  ingress-a:\n    role: ingress\n    zone: ingress\n    providers:\n      \
                    - name: hetzner\n        server_type: cx23\n        locations: [fsn1]\n    size: 1\n    \
                    floating_ips:\n      - for: ingress\n";
        let file: GroupsFile = serde_yaml::from_str(yaml).unwrap();
        check_groups(&file.groups).unwrap();
        let g = &file.groups["ingress-a"];
        assert!(warnings(&file.groups)[0].contains("isn't made yet"));
        assert_eq!(
            g.ip_home(&g.floating_ips[0]),
            Some(("hetzner".into(), "fsn1".into()))
        );
        let filled = g.with_ip_homes();
        assert_eq!(filled.floating_ips[0].location, "fsn1");
        // What apply writes back reads the same.
        let mut made = filled.clone();
        made.floating_ips[0].ip = "203.0.113.7".into();
        let text = serde_yaml::to_string(&made).unwrap();
        assert!(text.contains("ip: 203.0.113.7"), "{text}");
        assert_eq!(serde_yaml::from_str::<Group>(&text).unwrap(), made);
        made.floating_ips[0].ip = "nope".into();
        assert!(err("ingress-a", &made).contains("not an IP address"));
    }

    #[test]
    fn a_group_with_floating_ips_reaches_its_network_zone() {
        let mut ingress = group(Role::Ingress, 1, vec![offer("hetzner", &["fsn1"])]);
        assert!(ingress.ip_places().is_empty());
        assert!(ingress.ips_reach("upcloud", "de-fra1"), "no IP, anywhere");
        ingress
            .floating_ips
            .push(ip("1.2.3.4", Purpose::Ingress, "hetzner", "fsn1"));
        assert!(ingress.ips_reach("hetzner", "nbg1"));
        assert!(!ingress.ips_reach("hetzner", "ash"));
        assert!(!ingress.ips_reach("upcloud", "de-fra1"));
        let places: Vec<String> = ingress.ip_places().iter().map(|(_, l)| l.clone()).collect();
        assert_eq!(places, ["fsn1", "hel1", "nbg1"]);
        let mut up = group(Role::Bastion, 1, vec![offer("upcloud", &["dk-cph1"])]);
        up.floating_ips
            .push(ip("5.6.7.8", Purpose::Bastion, "upcloud", "dk-cph1"));
        assert_eq!(up.ip_places(), [("upcloud".into(), "dk-cph1".into())]);
    }

    #[test]
    fn an_ip_an_earlier_apply_made_is_found_again() {
        let groups = Groups::new();
        let labels = ip_labels("uid-1", "ingress-a", Purpose::Ingress);
        let made = cloud::FloatingIp {
            provider: "hetzner".into(),
            id: "7".into(),
            name: ip_name("ingress-a", Purpose::Ingress),
            ip: "203.0.113.7".into(),
            location: "fsn1".into(),
            network_zone: "eu-central".into(),
            labels,
            ..Default::default()
        };
        let have = [made.clone()];
        let find = |groups: &Groups, location: &str| {
            reusable_ip(
                &have,
                groups,
                "uid-1",
                "ingress-a",
                Purpose::Ingress,
                location,
            )
            .map(|ip| ip.ip.clone())
        };
        assert_eq!(find(&groups, "nbg1").as_deref(), Some("203.0.113.7"));
        assert_eq!(find(&groups, "ash"), None, "another network zone");
        assert_eq!(
            reusable_ip(
                &have,
                &groups,
                "uid-2",
                "ingress-a",
                Purpose::Ingress,
                "fsn1"
            ),
            None,
            "another cluster's"
        );
        let mut a = group(Role::Ingress, 1, vec![offer("hetzner", &["fsn1"])]);
        a.floating_ips
            .push(ip("203.0.113.7", Purpose::Ingress, "hetzner", "fsn1"));
        let listed = Groups::from([("ingress-a".to_string(), a)]);
        assert_eq!(find(&listed, "fsn1"), None, "listed already");
    }

    #[test]
    fn floating_ips_go_on_their_role() {
        let mut workers = group(Role::Worker, 2, vec![offer("hetzner", &["fsn1", "nbg1"])]);
        workers
            .floating_ips
            .push(ip("1.2.3.4", Purpose::Egress, "hetzner", "fsn1"));
        check_group("workers", &workers).unwrap();
        workers.floating_ips[0].purpose = Purpose::Api;
        assert!(err("workers", &workers).contains("for api doesn't go on a worker group"));
        workers.floating_ips.clear();
        workers.api_from = Some(vec!["home.example.net".into()]);
        assert!(err("workers", &workers).contains("api_from"));
    }

    #[test]
    fn api_from_holds_addresses() {
        let places = &["fsn1", "nbg1", "hel1"];
        let mut controllers = group(Role::Controller, 3, vec![offer("hetzner", places)]);
        controllers.api_from = Some(vec![
            "198.51.100.9".into(),
            "0.0.0.0/0".into(),
            "::/0".into(),
        ]);
        check_group("controllers", &controllers).unwrap();
        for bad in ["home.example.net", "10.0.0.0/33", "2001:db8::/129"] {
            controllers.api_from = Some(vec![bad.into()]);
            assert!(err("controllers", &controllers).contains("not an IP address or CIDR"));
        }
    }

    #[test]
    fn ingress_groups_sit_apart() {
        let mut a = group(Role::Ingress, 1, vec![offer("hetzner", &["fsn1"])]);
        a.floating_ips
            .push(ip("1.1.1.1", Purpose::Ingress, "hetzner", "fsn1"));
        let mut b = a.clone();
        b.floating_ips[0].ip = "2.2.2.2".into();
        let mut groups = Groups::from([("ingress-a".into(), a), ("ingress-b".into(), b.clone())]);
        assert!(format!("{:#}", check_groups(&groups).unwrap_err()).contains("same places"));
        b.providers[0].locations = vec!["nbg1".into()];
        groups.insert("ingress-b".into(), b.clone());
        check_groups(&groups).unwrap();
        b.floating_ips[0].ip = "1.1.1.1".into();
        groups.insert("ingress-b".into(), b);
        assert!(format!("{:#}", check_groups(&groups).unwrap_err()).contains("in both ingress-a"));
    }

    #[test]
    fn durations_and_windows() {
        assert_eq!(parse_duration("30d").unwrap(), 30 * 86400);
        assert_eq!(parse_duration("10m").unwrap(), 600);
        assert!(parse_duration("10w").is_err());
        check_window("02:00-05:00").unwrap();
        assert!(check_window("2-5").is_err());
        assert!(check_window("25:00-05:00").is_err());
    }

    #[test]
    fn the_file_round_trips_through_the_cluster() {
        let dir = tempfile::tempdir().unwrap();
        let path = groups_path(dir.path(), "core");
        assert!(path.ends_with(".config/uzcode/kube/core/groups.yaml"));
        let mut workers = group(Role::Worker, 2, vec![offer("hetzner", &["fsn1", "nbg1"])]);
        workers.zone = Some("worker".into());
        let groups = Groups::from([("workers".to_string(), workers)]);
        write_groups(&path, &groups).unwrap();
        let read = read_groups(&path).unwrap();
        assert_eq!(read, groups);
        let config = groups_config(&read, None);
        assert_eq!(groups_from_config(&config).unwrap(), groups);
        // save after apply changes nothing.
        let first = std::fs::read_to_string(&path).unwrap();
        write_groups(&path, &groups_from_config(&config).unwrap()).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first);
        assert_eq!(
            read_groups(&dir.path().join("none.yaml")).unwrap(),
            Groups::new()
        );
    }

    #[test]
    fn defaults_fill_in() {
        let yaml = "groups:\n  ws:\n    role: worker\n    zone: workspace\n    providers:\n      \
                    - name: hetzner\n        server_type: cx23\n        locations: [nbg1]\n    size: 1\n";
        let file: GroupsFile = serde_yaml::from_str(yaml).unwrap();
        let ws = &file.groups["ws"];
        assert_eq!(ws.image, "debian-13");
        assert_eq!(ws.idle, "30m");
        assert_eq!(ws.max_age, "30d");
        check_groups(&file.groups).unwrap();
    }

    #[test]
    fn templates_change_with_what_nodes_are_made_from() {
        let a = group(Role::Worker, 1, vec![offer("hetzner", &["fsn1"])]);
        let mut b = a.clone();
        assert_eq!(a.template(), b.template());
        assert_eq!(a.template().len(), 10);
        b.size = Some(3);
        assert_eq!(a.template(), b.template(), "the size isn't the template");
        b.image = "debian-14".into();
        assert_ne!(a.template(), b.template());
    }

    #[test]
    fn the_controllers_oidc_is_their_template_and_theirs_only() {
        let mut controllers = group(
            Role::Controller,
            3,
            vec![offer("hetzner", &["nbg1", "fsn1", "hel1"])],
        );
        let before = controllers.template();
        // A template without oidc hashes as it did before there was one.
        assert_eq!(before, {
            use sha2::{Digest, Sha256};
            let t = json!({"image": controllers.image, "providers": controllers.providers});
            Sha256::digest(t.to_string().as_bytes())
                .iter()
                .take(5)
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        });
        let oidc: Oidc = serde_yaml::from_str(
            "issuer: https://api.uzcode.ai\nadmins: [0d6a2c1e-6b8e-4f43-9d8e-2b1f0c9a7e11]\n",
        )
        .unwrap();
        assert_eq!(oidc.client_id, "kubernetes");
        controllers.oidc = Some(oidc.clone());
        assert_ne!(
            controllers.template(),
            before,
            "turning it on replaces them"
        );
        assert!(check_group("controllers", &controllers).is_ok());
        // Its passkeys aren't: a new one replaces no controller (#152).
        let turned_on = controllers.template();
        let mut keyed = controllers.clone();
        keyed.oidc.as_mut().unwrap().passkeys = vec![Passkey {
            id: "aWQ".into(),
            public_key: "a2V5".into(),
            admin: "0d6a2c1e-6b8e-4f43-9d8e-2b1f0c9a7e11".into(),
            name: "laptop".into(),
        }];
        assert_eq!(keyed.template(), turned_on);
        assert!(check_group("controllers", &keyed).is_ok());
        let secret = passkeys_secret(keyed.oidc.as_ref().unwrap());
        assert_eq!(secret["metadata"]["namespace"], "kube-system");
        let said: Value = {
            use base64::Engine;
            let raw = secret["data"][PASSKEYS_KEY].as_str().unwrap();
            serde_json::from_slice(
                &base64::engine::general_purpose::STANDARD
                    .decode(raw)
                    .unwrap(),
            )
            .unwrap()
        };
        assert_eq!(said["rp_id"], PASSKEY_SITE);
        assert_eq!(
            said["passkeys"][0]["admin"],
            "0d6a2c1e-6b8e-4f43-9d8e-2b1f0c9a7e11"
        );
        let mut stranger = keyed.clone();
        stranger.oidc.as_mut().unwrap().passkeys[0].admin = "bob".into();
        assert!(err("controllers", &stranger).contains("isn't one of the admins"));
        // The signer's alone needs no issuer.
        let mut signer_only = controllers.clone();
        signer_only.oidc.as_mut().unwrap().issuer = String::new();
        assert!(check_group("controllers", &signer_only).is_ok());
        let mut bad = controllers.clone();
        bad.oidc.as_mut().unwrap().admins = vec!["ada\", true]".into()];
        assert!(err("controllers", &bad).contains("oidc"));
        let mut workers = group(Role::Worker, 1, vec![offer("hetzner", &["fsn1"])]);
        workers.oidc = Some(oidc);
        assert!(err("workers", &workers).contains("oidc"));
    }

    #[test]
    fn a_memory_limit_is_part_of_the_template_once_set() {
        let mut controllers = group(
            Role::Controller,
            3,
            vec![offer("hetzner", &["nbg1", "fsn1", "hel1"])],
        );
        let before = controllers.template();
        for fine in ["60%", "2200MiB", "2GiB", "off"] {
            controllers.memory_limit = Some(fine.into());
            assert!(check_group("controllers", &controllers).is_ok(), "{fine}");
            assert_ne!(controllers.template(), before, "{fine} replaces them");
        }
        for bad in ["2G", "0%", "101%", "64MiB", "lots"] {
            controllers.memory_limit = Some(bad.into());
            assert!(
                err("controllers", &controllers).contains("memory_limit"),
                "{bad}"
            );
        }
        controllers.memory_limit = None;
        assert_eq!(controllers.template(), before);
    }

    #[test]
    fn nodes_are_listed_by_group() {
        let workers = group(Role::Worker, 1, vec![offer("hetzner", &["fsn1"])]);
        let template = workers.template();
        let nodes = json!({"items": [
            {"metadata": {"name": "workers-a1", "creationTimestamp": "2026-12-01T00:00:00Z",
              "labels": {GROUP_LABEL: "workers", TEMPLATE_LABEL: template,
                         PROVIDER_LABEL: "hetzner", REGION_LABEL: "fsn1"},
              "annotations": {UZCODED_ANNOTATION: "0.4.8-3-gabc1234 1dcb14f25916"}},
             "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
            {"metadata": {"name": "workers-b2", "creationTimestamp": "2026-12-18T00:00:00Z",
              "labels": {GROUP_LABEL: "workers", TEMPLATE_LABEL: "0000000000"}},
             "status": {"conditions": [{"type": "Ready", "status": "False"}]}},
            {"metadata": {"name": "cp-1", "creationTimestamp": "2026-11-01T00:00:00Z", "labels": {}},
             "status": {}},
        ]});
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-19T00:00:00Z")
            .unwrap()
            .timestamp();
        let parsed = parse_group_nodes(&nodes, now);
        assert_eq!(parsed[0].age, Some(18 * 86400));
        assert!(parsed[0].ready && !parsed[1].ready);
        let groups = Groups::from([("workers".to_string(), workers)]);
        let lines = report(&groups, &parsed);
        assert!(
            lines[0].starts_with("workers: worker, size 1, 2 node(s)"),
            "{lines:?}"
        );
        assert!(lines[1].contains("workers-a1") && lines[1].ends_with("up to date"));
        assert!(
            lines[1].contains("uzcoded 0.4.8-3-gabc1234 1dcb14f25916"),
            "{lines:?}"
        );
        assert!(lines[2].contains("uzcoded ?"), "{lines:?}");
        assert!(
            lines[2].contains("NotReady")
                && lines[2].contains("out of date (made from template 0000000000"),
            "{lines:?}"
        );
        assert_eq!(lines[3], "in no group: cp-1");
    }

    #[test]
    fn out_of_date_by_template_or_age_never_by_hand() {
        let mut workers = group(Role::Worker, 1, vec![offer("hetzner", &["fsn1"])]);
        let t = workers.template();
        assert_eq!(stale(&workers, &t, 29 * 86400), None);
        assert_eq!(
            stale(&workers, &t, 31 * 86400).as_deref(),
            Some("31d old, past max_age 30d")
        );
        workers.image = "debian-14".into();
        assert!(
            stale(&workers, &t, 60)
                .unwrap()
                .starts_with("made from template")
        );
        let by_hand = GroupNode {
            name: "worker-1".into(),
            group: Some("workers".into()),
            provider: None,
            location: None,
            ready: true,
            age: Some(90 * 86400),
            template: None,
            rotating: false,
            uzcoded: None,
        };
        assert_eq!(out_of_date(&workers, &by_hand), None);
    }

    #[test]
    fn rotate_windows_in_utc_past_midnight_too() {
        let at = |h: i64, m: i64| 1_800_000_000 / 86400 * 86400 + h * 3600 + m * 60;
        assert!(in_window(None, at(12, 0)));
        assert!(in_window(Some("02:00-05:00"), at(2, 0)));
        assert!(in_window(Some("02:00-05:00"), at(4, 59)));
        assert!(!in_window(Some("02:00-05:00"), at(5, 0)));
        assert!(in_window(Some("23:00-01:30"), at(23, 30)));
        assert!(in_window(Some("23:00-01:30"), at(1, 0)));
        assert!(!in_window(Some("23:00-01:30"), at(12, 0)));
    }

    #[test]
    fn tokens_go_in_a_secret_as_json() {
        let secret = tokens_secret(&BTreeMap::from([(
            "hetzner".to_string(),
            json!({"apiKey": "x"}),
        )]));
        assert_eq!(secret["metadata"]["name"], TOKENS);
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD
            .decode(secret["data"]["hetzner"].as_str().unwrap())
            .unwrap();
        assert_eq!(String::from_utf8(data).unwrap(), r#"{"apiKey":"x"}"#);
    }

    #[test]
    fn a_bastion_checks_in_with_the_keys_it_was_given() {
        let stored = "host = \"bastion\"\n[mesh]\nprivate_key = \"priv\"\npublic_key = \
                      \"wgpub=\"\nconfig = \"\"\n[ssh.host_keys]\nssh_host_ed25519_key = \"x\"\n\
                      \"ssh_host_ed25519_key.pub\" = \"ssh-ed25519 AAAA root@bastion\\n\"\n";
        let want = CheckIn::expected(stored).unwrap();
        assert_eq!(want.wireguard, "wgpub=");
        assert_eq!(want.ssh, ["ssh-ed25519 AAAA"]);
        let said = CheckIn {
            wireguard: "wgpub=".into(),
            ssh: vec!["ecdsa-sha2-nistp256 BBBB".into(), "ssh-ed25519 AAAA".into()],
            at: 5,
        };
        assert!(said.matches(&want));
        let other_key = CheckIn {
            wireguard: "other=".into(),
            ..said.clone()
        };
        assert!(!other_key.matches(&want));
        let fresh_host_keys = CheckIn {
            ssh: vec!["ssh-ed25519 CCCC".into()],
            ..said
        };
        assert!(!fresh_host_keys.matches(&want));
        assert!(CheckIn::expected("host = \"bastion\"\n").is_err());
    }

    #[test]
    fn created_reads_both_providers() {
        assert_eq!(created_epoch("1797776623"), Some(1797776623));
        assert_eq!(created_epoch("1970-01-01T00:01:00+00:00"), Some(60));
        assert_eq!(created_epoch("yesterday"), None);
    }

    #[test]
    fn a_bastion_group_lists_its_servers() {
        let mut bastion = group(Role::Bastion, 1, vec![offer("upcloud", &["dk-cph1"])]);
        bastion.floating_ips = vec![FloatingIp {
            ip: "198.51.100.7".into(),
            purpose: Purpose::Bastion,
            provider: "upcloud".into(),
            location: "dk-cph1".into(),
            traffic: vec![],
        }];
        let server = |name: &str, id: &str, group: &str| cloud::Server {
            provider: "upcloud".into(),
            id: id.into(),
            name: name.into(),
            status: "started".into(),
            location: "dk-cph1".into(),
            labels: [
                (SERVER_CLUSTER_LABEL.to_string(), "c1".to_string()),
                (SERVER_GROUP_LABEL.to_string(), group.to_string()),
                (SERVER_TEMPLATE_LABEL.to_string(), bastion.template()),
            ]
            .into_iter()
            .collect(),
            created: Some("1000".into()),
            ..serde_json::from_value(json!({
                "provider": "", "id": "", "name": "", "status": "", "server_type": "",
                "city": "", "location": "", "public_ip4": null, "public_ip6": null
            }))
            .unwrap()
        };
        let servers = [
            server("bastion-a", "1", "bastion"),
            server("bastion-b", "2", "bastion"),
            server("ci-a", "3", "ci"),
        ];
        let ips: Vec<cloud::FloatingIp> =
            vec![serde_json::from_value(json!({
            "provider": "upcloud", "id": "198.51.100.7", "name": "", "ip": "198.51.100.7",
            "family": "ipv4", "server": "2", "location": "dk-cph1", "network_zone": "dk-cph1"
        }))
        .unwrap()];
        let found = bastion_servers("bastion", "c1", &servers, &ips, 1600);
        assert_eq!(found.len(), 2);
        assert_eq!(found[1].holds, ["198.51.100.7"]);
        assert_eq!(found[0].age, Some(600));
        let groups: Groups = [("bastion".to_string(), bastion)].into_iter().collect();
        let lines = report_with(
            &groups,
            &[],
            &[("bastion".to_string(), Ok(found))].into_iter().collect(),
            &BTreeMap::new(),
        );
        assert!(lines[0].contains("2 server(s)"), "{lines:?}");
        assert!(lines[1].contains("holds no Floating IP"), "{lines:?}");
        assert!(
            lines[2].contains("the bastion on 198.51.100.7, up to date"),
            "{lines:?}"
        );
    }

    #[test]
    fn each_place_shows_what_is_bound_there_and_a_gap() {
        let g = group(Role::Worker, 2, vec![offer("hetzner", &["nbg1", "fsn1"])]);
        let groups: Groups = [("workers".to_string(), g)].into_iter().collect();
        let status = json!({"groups": [{
            "name": "workers", "role": "worker", "hourly": 0.0, "month_cost": 0.0, "nodes": [],
            "places": [
                {"provider": "hetzner", "location": "nbg1", "nodes": 2,
                 "volumes": [{"volume": "pvc-1", "pod": "forgejo/forgejo-0"}]},
                {"provider": "hetzner", "location": "fsn1", "nodes": 0,
                 "volumes": [{"volume": "pvc-2", "pod": "db/pg-0"}]},
            ],
            "unreached": [{"volume": "pvc-3", "pod": "db/pg-1"}],
            "unplaced": ["no place for another"],
        }]});
        let lines = report_with(&groups, &[], &BTreeMap::new(), &placements(&status));
        let text = lines.join("\n");
        assert!(
            text.contains("at hetzner:nbg1: 2 node(s), holds pvc-1 (forgejo/forgejo-0)"),
            "{text}"
        );
        assert!(
            text.contains("at hetzner:fsn1: 0 node(s), holds pvc-2 (db/pg-0); no node of workers"),
            "{text}"
        );
        assert!(
            text.contains("no place of workers reaches pvc-3 (db/pg-1)"),
            "{text}"
        );
        assert!(
            text.contains("can't place a node: no place for another"),
            "{text}"
        );
    }
}
