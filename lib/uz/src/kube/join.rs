// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! A new server joins the cluster on first boot (ADR-0002, #91): its
//! cloud-init user-data installs uzcoded and hands it a join bundle, and
//! the daemon's modules set the host up from there. Nothing is delivered
//! to the host afterwards, and no other host is touched.
//!
//! Whoever makes the server (`uz kube group add`, later the autoscaler)
//! does three things:
//!
//! 1. makes a join record: a bootstrap token's Secret in kube-system,
//!    labelled [`JOIN_LABEL`] with the node's name and annotated with its
//!    zone and when it expires. The token joins one agent, for an hour;
//! 2. makes the server with [`user_data`], which carries the bundle
//!    ([`bundle`]): the token, a live controller, the node's name, zone,
//!    group, template, provider and location, and its group's Floating
//!    IPs;
//! 3. writes the server's addresses on the record. The controllers let a
//!    record's addresses through their firewall until its node is there,
//!    then put the node in its zone and delete the record (the token), so
//!    nobody joins with it again (`uz_daemon::kube::admissions`). From
//!    then on every host lets the node in because it's a Node.
//!
//! A controller (#101, made by the autoscaler alone) joins the same way,
//! as a k3s server: its bundle carries the cluster's server token, the
//! API's allow-list and TLS names instead ([`ControllerJoin`], which the
//! live controllers keep), and its record says `controller`, so the
//! controllers let it in on etcd's ports too.
//!
//! A node of a cluster that calls home to uzcode.ai calls home too (#139):
//! whoever makes it asks the uzcode API for a one-time enrollment token
//! with what a controller keeps in [`crate::kube::groups::CALLHOME`]
//! ([`enroll`]), and its bundle carries it ([`with_callhome`]), so it shows
//! up in the console with nothing run by hand.
//!
//! The bundle is the daemon's (`uz_daemon::bundle::Bundle`, a TOML file);
//! uz can't link the daemon (it isn't pure Rust), so its shape is written
//! down here again, and a test on each side pins it.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use crate::kube::groups::{
    GROUP_LABEL, Group, Offer, PROVIDER_LABEL, Purpose, REGION_LABEL, REPLACE_ANNOTATION, Role,
    SERVER_CLUSTER_LABEL, SERVER_GROUP_LABEL, SERVER_TEMPLATE_LABEL, TEMPLATE_LABEL,
};
use crate::kube::roles::hcloud_csi;

/// The join record's label and annotations (`uz_daemon::kube::JOIN_*`).
pub const JOIN_LABEL: &str = "uzcode.ai/join";
pub const JOIN_ADDRESS_ANNOTATION: &str = "uzcode.ai/address";
pub const JOIN_ZONE_ANNOTATION: &str = "uzcode.ai/zone";
pub const JOIN_EXPIRES_ANNOTATION: &str = "uzcode.ai/expires";
/// On a controller's record: `controller`, so the controllers let it in on
/// etcd's ports too while it joins (#101).
pub const JOIN_ROLE_ANNOTATION: &str = "uzcode.ai/role";
pub const ROLE_CONTROLLER: &str = "controller";
/// On a bastion's record (#111): it isn't a node, and only checks in on
/// the API, so the controllers let it reach the API alone.
pub const ROLE_BASTION: &str = "bastion";
/// Where the node is within its region, for placement (#105).
pub const TOPOLOGY_ZONE_LABEL: &str = "topology.kubernetes.io/zone";

/// How long a join token lasts. A server boots and joins in minutes; one
/// that hasn't in an hour is stuck, and its record goes.
pub const TOKEN_TTL_SECS: u64 = 3600;

/// The group k3s's agents join with (what `k3s token create` gives a
/// token): the supervisor lets it fetch an agent's config, nothing more.
pub const NODE_TOKEN_GROUP: &str = "system:bootstrappers:k3s:default-node-token";

/// The label k3s gives a controller's node, and the taint of a hardened
/// one.
const CONTROL_PLANE_LABEL: &str = "node-role.kubernetes.io/control-plane";
const CONTROLLER_TAINT_KEY: &str = "CriticalAddonsOnly";

/// The API port of the controllers.
const API_PORT: u16 = 6443;

/// The ConfigMap, in [`crate::kube::groups::NAMESPACE`], naming the
/// uzcoded build of the cluster's own that new nodes install instead of a
/// release (#132): `uz daemon publish` writes it
/// (`uz_daemon::publish::CONFIG`), and takes it out to go back to
/// releases. Its `version`, `base` (the URL `uzcoded-ARCH` is under) and
/// `SHA256SUMS`.
pub const PUBLISHED: &str = "uzcoded";

/// A bootstrap token: `<id>.<secret>`, 6 and 16 of `[a-z0-9]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub id: String,
    pub secret: String,
}

impl Token {
    pub fn new() -> Result<Token> {
        Ok(Token {
            id: random_text(6)?,
            secret: random_text(16)?,
        })
    }

    /// The token as a k3s agent takes it: `K10<hash of the cluster's
    /// CA>::<id>.<secret>`, so the agent trusts only that CA.
    pub fn k3s(&self, ca_hash: &str) -> String {
        format!("K10{ca_hash}::{}.{}", self.id, self.secret)
    }

    pub fn secret_name(&self) -> String {
        format!("bootstrap-token-{}", self.id)
    }
}

/// `n` random characters of `[a-z0-9]`.
pub fn random_text(n: usize) -> Result<String> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = vec![0u8; n];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    // 252 is the largest multiple of 36 below 256; a byte above it would
    // make the first letters likelier, so it's drawn again.
    let mut out = String::with_capacity(n);
    for b in bytes {
        let mut b = b;
        while b >= 252 {
            let mut one = [0u8; 1];
            getrandom::fill(&mut one).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
            b = one[0];
        }
        out.push(ALPHABET[(b % 36) as usize] as char);
    }
    Ok(out)
}

/// The hash a k3s token pins: SHA-256 of what the supervisor serves at
/// `/cacerts`, in hex.
pub fn ca_hash(cacerts: &[u8]) -> String {
    Sha256::digest(cacerts)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What a joining node needs to know of its cluster, from `kubectl get
/// nodes -o json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    /// A Ready controller's API, which the agent joins through; k3s then
    /// learns the others by itself.
    pub server: String,
    /// The controllers' addresses, which the new node lets in.
    pub controllers: Vec<String>,
    /// The oldest k3s the controllers run: an agent may not be newer.
    pub version: String,
    /// Whether the cluster is hardened (its controllers are tainted for
    /// system pods only): its nodes are too.
    pub hardened: bool,
}

/// Taints that say a node is gone, whatever its Ready condition says yet.
const DEAD_TAINTS: [&str; 2] = [
    "node.kubernetes.io/out-of-service",
    "node.kubernetes.io/unreachable",
];

/// The [`Cluster`] in `kubectl get nodes -o json`.
pub fn cluster(nodes: &Value) -> Result<Cluster> {
    let items = nodes["items"].as_array().cloned().unwrap_or_default();
    let controllers: Vec<&Value> = items
        .iter()
        .filter(|n| n["metadata"]["labels"][CONTROL_PLANE_LABEL].as_str() == Some("true"))
        .collect();
    if controllers.is_empty() {
        bail!("the cluster has no controllers to join");
    }
    let address = |n: &Value, ipv4: bool| -> Option<String> {
        n["status"]["addresses"]
            .as_array()?
            .iter()
            .filter(|a| matches!(a["type"].as_str(), Some("InternalIP" | "ExternalIP")))
            .filter_map(|a| a["address"].as_str())
            .find(|a| a.contains('.') == ipv4)
            .map(str::to_string)
    };
    // A controller that just died says Ready for up to a minute; the
    // taint the autoscaler (out-of-service) or the node lifecycle
    // controller (unreachable) puts on it says so sooner. A new controller
    // joining through a dead one never joins (#98).
    let ready = |n: &Value| {
        let dead = n["metadata"]["deletionTimestamp"].is_string()
            || n["spec"]["taints"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|t| DEAD_TAINTS.contains(&t["key"].as_str().unwrap_or_default()));
        !dead
            && n["status"]["conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| c["type"] == "Ready" && c["status"] == "True")
    };
    let mut all = Vec::new();
    for n in &controllers {
        for ipv4 in [true, false] {
            all.extend(address(n, ipv4));
        }
    }
    // Through one that stays: a controller marked for replacement goes
    // soon, so it's only joined through when no other is Ready.
    let replacing = |n: &&&Value| n["metadata"]["annotations"][REPLACE_ANNOTATION].is_string();
    let first = controllers
        .iter()
        .filter(|n| ready(n))
        .filter(|n| !replacing(n))
        .chain(controllers.iter().filter(|n| ready(n) && replacing(n)))
        .find_map(|n| address(n, true).or_else(|| address(n, false)))
        .context("no controller is Ready to join through")?;
    let host = if first.contains(':') {
        format!("[{first}]")
    } else {
        first
    };
    let version = controllers
        .iter()
        .filter_map(|n| n["status"]["nodeInfo"]["kubeletVersion"].as_str())
        .min_by_key(|v| version_key(v))
        .unwrap_or_default()
        .to_string();
    let hardened = controllers.iter().any(|n| {
        n["spec"]["taints"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|t| t["key"] == CONTROLLER_TAINT_KEY)
    });
    Ok(Cluster {
        server: format!("https://{host}:{API_PORT}"),
        controllers: all,
        version,
        hardened,
    })
}

/// `v1.36.5+k3s1` as numbers to order by.
pub(crate) fn version_key(v: &str) -> Vec<u64> {
    v.trim_start_matches('v')
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|p| p.parse().ok())
        .collect()
}

/// Where a group's new node goes: the given provider and location, or the
/// group's first provider and the location of it with the fewest of the
/// group's nodes now (`nodes_in` counts them), the first one on a tie.
pub fn place<'a>(
    group: &'a Group,
    provider: Option<&str>,
    location: Option<&str>,
    nodes_in: impl Fn(&str, &str) -> usize,
) -> Result<(&'a Offer, String)> {
    let offer = match provider {
        Some(p) => group
            .providers
            .iter()
            .find(|o| o.name == p)
            .with_context(|| format!("the group has no provider {p}"))?,
        None => group
            .providers
            .first()
            .context("the group has no providers")?,
    };
    let location = match location {
        Some(l) if offer.locations.iter().any(|o| o == l) => l.to_string(),
        Some(l) => bail!(
            "the group's {} servers go in {}, not {l}",
            offer.name,
            offer.locations.join(", ")
        ),
        None => offer
            .locations
            .iter()
            .min_by_key(|l| nodes_in(&offer.name, l))
            .context("the group's provider has no locations")?
            .clone(),
    };
    Ok((offer, location))
}

/// One new node of a group, as its bundle and record describe it.
#[derive(Debug, Clone)]
pub struct Node<'a> {
    pub name: String,
    pub group_name: &'a str,
    pub group: &'a Group,
    pub provider: &'a str,
    pub location: &'a str,
}

impl Node<'_> {
    /// The zone it goes in; empty for none.
    pub fn zone(&self) -> &str {
        self.group.zone.as_deref().unwrap_or_default()
    }

    /// The labels it registers with: its group's, and the provider and
    /// location labels `uz kube sync` gives a node made by hand (the
    /// Hetzner CSI driver's node pods go where `provider=hetzner` is).
    pub fn labels(&self) -> Vec<String> {
        let mut labels = vec![
            format!("{GROUP_LABEL}={}", self.group_name),
            format!("{TEMPLATE_LABEL}={}", self.group.template()),
            format!("{PROVIDER_LABEL}={}", self.provider),
            format!("{REGION_LABEL}={}", self.location),
            format!("{TOPOLOGY_ZONE_LABEL}={}", self.location),
            format!("{}={}", hcloud_csi::PROVIDER_KEY, self.provider),
        ];
        if self.provider == hcloud_csi::PROVIDER {
            labels.push(format!("{}={}", hcloud_csi::LOCATION_LABEL, self.location));
        }
        labels
    }

    /// The group's Floating IPs it can hold: its own provider's, in its
    /// location's network zone (Hetzner) or zone (UpCloud).
    pub fn floating_ips(&self) -> Vec<String> {
        let Ok(provider) = cloud::Provider::parse(self.provider) else {
            return Vec::new();
        };
        let here = provider.network_zone(self.location);
        self.group
            .floating_ips
            .iter()
            .filter(|f| !f.ip.is_empty())
            // An egress IP is only ever a source the holder SNATs to (#113):
            // on every node's interface, flannel could take it for the
            // node's own address.
            .filter(|f| f.purpose != Purpose::Egress)
            .filter(|f| {
                self.group
                    .ip_home(f)
                    .is_some_and(|(p, l)| p == self.provider && provider.network_zone(&l) == here)
            })
            .map(|f| f.ip.clone())
            .collect()
    }
}

/// A group's role as a node joins by hand (`uz kube group add`): workers
/// and ingress join as agents; a controller joins etcd, one at a time,
/// which the autoscaler does (#101); the bastion is no node, and the
/// autoscaler replaces it add first (#111).
pub fn joins_as_agent(group_name: &str, group: &Group) -> Result<()> {
    match group.role {
        Role::Worker | Role::Ingress => Ok(()),
        Role::Controller => bail!(
            "{group_name} is a controllers' group: a controller joins etcd one at a time, \
             which the autoscaler does; `uz kube group remove CONTROLLER` has it replace one"
        ),
        Role::Bastion => bail!(
            "{group_name} is the bastion's group: it isn't a node, and the autoscaler brings a \
             new bastion up with its keys from the vault, add first (#111)"
        ),
    }
}

/// What a new controller joins with, which every controller's uzcoded
/// keeps in [`crate::kube::groups::CONTROLLER_JOIN`] under its node's name
/// (`uz_daemon::kube::ControllerJoin`, the same shape, pinned by a test on
/// each side): the cluster's server token (a bootstrap token joins agents
/// only), the API's allow-list as delivered (#60, the bastions in it),
/// the names the API's certificate has besides the controllers' own
/// addresses, and how the cluster was founded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct ControllerJoin {
    pub token: String,
    #[serde(default)]
    pub api_from: Option<Vec<String>>,
    #[serde(default)]
    pub tls_san: Vec<String>,
    #[serde(default)]
    pub hardened: bool,
    #[serde(default)]
    pub no_traefik: bool,
    /// Whose tokens the API takes (#140): the group's, whatever the live
    /// controllers keep, so a change rolls out with the new ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<crate::kube::groups::Oidc>,
}

impl ControllerJoin {
    /// What a new controller of `group` joins with, from what the live
    /// controllers keep (`entries`, by node name; `from` the ones to read,
    /// the first first): the first one's token, allow-list and founding,
    /// and every one's TLS names with the group's `api` Floating IPs
    /// (#112), so kubeconfigs pointing at them trust the new one too.
    pub fn of(
        group: &Group,
        entries: &BTreeMap<String, ControllerJoin>,
        from: &[&str],
    ) -> Result<ControllerJoin> {
        let mut chosen = from.iter().filter_map(|n| entries.get(*n));
        let first = chosen
            .next()
            .filter(|j| !j.token.is_empty())
            .with_context(|| {
                format!(
                    "none of the controllers ({}) keeps how to join in {}; their uzcoded does, \
                     once it's a release that knows how (#101)",
                    from.join(", "),
                    crate::kube::groups::CONTROLLER_JOIN
                )
            })?;
        let mut join = first.clone();
        join.oidc = group
            .oidc
            .as_ref()
            .map(crate::kube::groups::Oidc::without_passkeys);
        for other in chosen {
            for san in &other.tls_san {
                if !join.tls_san.contains(san) {
                    join.tls_san.push(san.clone());
                }
            }
        }
        for ip in group
            .floating_ips
            .iter()
            .filter(|f| f.purpose == Purpose::Api && !f.ip.is_empty())
        {
            if !join.tls_san.contains(&ip.ip) {
                join.tls_san.push(ip.ip.clone());
            }
            // In a closed allow-list too (#60): the one holding it
            // reaches itself from it.
            if let Some(from) = join.api_from.as_mut()
                && !from.contains(&ip.ip)
            {
                from.push(ip.ip.clone());
            }
        }
        Ok(join)
    }
}

/// The daemon's bundle (`uz_daemon::bundle::Bundle`), the parts a joining
/// node gets.
#[derive(Serialize)]
struct Bundle<'a> {
    host: &'a str,
    kube: Kube<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<Address>,
}

/// `uz_daemon::kube::Settings`.
#[derive(Serialize)]
struct Kube<'a> {
    enabled: bool,
    agent: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    cluster_init: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    server: &'a str,
    token: &'a str,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    tls_san: &'a [String],
    #[serde(skip_serializing_if = "str::is_empty")]
    version: &'a str,
    peers: &'a [String],
    controllers: &'a [String],
    /// Left out, the API is open to anyone.
    #[serde(skip_serializing_if = "Option::is_none")]
    api_from: Option<&'a [String]>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    hardened: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    no_traefik: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    zone: &'a str,
    node_name: &'a str,
    labels: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oidc: Option<&'a crate::kube::groups::Oidc>,
    /// The group's `memory_limit` (#252); left out, the daemon's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_limit: Option<&'a str>,
}

/// `uz_daemon::address::Settings`.
#[derive(Serialize)]
struct Address {
    floating_ips: Vec<String>,
}

/// The join bundle of `node`, joining `cluster` as an agent with the k3s
/// `token` (a bootstrap token).
pub fn bundle(node: &Node, cluster: &Cluster, token: &str) -> Result<String> {
    encode(node, cluster, token, None)
}

/// The join bundle of a new controller `node`: a k3s server joining
/// `cluster`'s etcd with what the live controllers keep (`join`).
pub fn controller_bundle(node: &Node, cluster: &Cluster, join: &ControllerJoin) -> Result<String> {
    if join.token.is_empty() {
        bail!("a controller joins with the cluster's server token, and there is none");
    }
    encode(node, cluster, &join.token, Some(join))
}

/// The bundle of a controller `node` that joins none: the first one of a
/// cluster, on the etcd it has, which `uz kube restore` put there from a
/// snapshot (#126), or on a new one. The token and the API's allow-list
/// are `join`'s, and it runs the k3s `version`.
pub fn founding_bundle(node: &Node, version: &str, join: &ControllerJoin) -> Result<String> {
    if version.is_empty() {
        bail!("the k3s version the cluster ran isn't known");
    }
    let alone = Cluster {
        server: String::new(),
        controllers: Vec::new(),
        version: version.to_string(),
        hardened: join.hardened,
    };
    controller_bundle(node, &alone, join)
}

fn encode(
    node: &Node,
    cluster: &Cluster,
    token: &str,
    controller: Option<&ControllerJoin>,
) -> Result<String> {
    let floating_ips = node.floating_ips();
    let bundle = Bundle {
        host: &node.name,
        kube: Kube {
            enabled: true,
            agent: controller.is_none(),
            cluster_init: cluster.server.is_empty(),
            server: &cluster.server,
            token,
            tls_san: controller.map(|c| c.tls_san.as_slice()).unwrap_or_default(),
            version: &cluster.version,
            peers: &cluster.controllers,
            controllers: &cluster.controllers,
            api_from: controller.and_then(|c| c.api_from.as_deref()),
            hardened: cluster.hardened || controller.is_some_and(|c| c.hardened),
            no_traefik: controller.is_some_and(|c| c.no_traefik),
            // A controller is in no zone: the controllers are one of their own.
            zone: if controller.is_some() {
                ""
            } else {
                node.zone()
            },
            node_name: &node.name,
            labels: node.labels(),
            oidc: controller.and_then(|c| c.oidc.as_ref()),
            memory_limit: node.group.memory_limit.as_deref(),
        },
        address: (!floating_ips.is_empty()).then_some(Address { floating_ips }),
    };
    toml::to_string(&bundle).context("encode the join bundle")
}

/// What a controller that calls home keeps in
/// [`crate::kube::groups::CALLHOME`] under its node's name
/// (`uz_daemon::kube::Enroller`, the same shape): the uzcode API it calls
/// and its host secret, which may ask for a token for one more host.
#[derive(Debug, Clone, Default, PartialEq, Serialize, serde::Deserialize)]
pub struct Enroller {
    pub endpoint: String,
    pub secret: String,
}

/// A bundle's `callhome` section (`uz_daemon::callhome::Settings`): where
/// to call and the one-time token to register with. The name is left out,
/// so the host is listed under its hostname.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CallHome {
    pub endpoint: String,
    pub token: String,
}

/// The enrollers a controller keeps in a Secret's data, by node name;
/// a key that doesn't read is left out.
pub fn enrollers(data: impl IntoIterator<Item = (String, Vec<u8>)>) -> BTreeMap<String, Enroller> {
    data.into_iter()
        .filter_map(|(name, value)| Some((name, serde_json::from_slice(&value).ok()?)))
        .filter(|(_, e): &(String, Enroller)| !e.endpoint.is_empty() && !e.secret.is_empty())
        .collect()
}

/// A one-time enrollment token for a new node, asked for with the
/// controllers' `enrollers` (the ones named in `first` before the rest,
/// as a gone controller's secret no longer works); why not, when no
/// controller calls home or none was let in.
pub async fn enroll(enrollers: &BTreeMap<String, Enroller>, first: &[&str]) -> Result<CallHome> {
    if enrollers.is_empty() {
        bail!(
            "no controller of the cluster calls home (`uz daemon register` one of them, and the \
             nodes made after it do too)"
        );
    }
    let _ = rustls_graviola::default_provider().install_default();
    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let mut order: Vec<(&String, &Enroller)> = enrollers.iter().collect();
    order.sort_by_key(|(name, _)| !first.contains(&name.as_str()));
    let mut failed = Vec::new();
    for (name, enroller) in order {
        let url = format!(
            "{}/hosts/enrollments",
            enroller.endpoint.trim_end_matches('/')
        );
        let answer = match client
            .post(&url)
            .bearer_auth(&enroller.secret)
            .json(&json!({}))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                failed.push(format!("{name}: {e}"));
                continue;
            }
        };
        let status = answer.status();
        let body = answer.json::<Value>().await.unwrap_or(Value::Null);
        if !status.is_success() {
            failed.push(format!("{name}: {}", refusal(&url, status, &body)));
            continue;
        }
        let token = body["token"]
            .as_str()
            .filter(|t| !t.is_empty())
            .map(str::to_string);
        match token {
            Some(token) => {
                return Ok(CallHome {
                    endpoint: enroller.endpoint.clone(),
                    token,
                });
            }
            None => failed.push(format!("{name}: {url} gave no token")),
        }
    }
    bail!("no enrollment token: {}", failed.join("; "))
}

/// Why the API turned an enrollment down: for a 403, the permission it
/// names as missing.
fn refusal(url: &str, status: reqwest::StatusCode, body: &Value) -> String {
    let detail = body["detail"].as_str().unwrap_or_default();
    match body["missing"].as_str() {
        Some(missing) if status == reqwest::StatusCode::FORBIDDEN => {
            format!("{url}: 403, the permission {missing} is missing: {detail}")
        }
        _ => format!("{url}: {status} {detail}").trim_end().to_string(),
    }
}

/// `bundle` with `callhome` as its `callhome` section, to register with
/// uzcode.ai once it's up; as it is without one.
pub fn with_callhome(bundle: &str, callhome: Option<&CallHome>) -> Result<String> {
    let Some(callhome) = callhome else {
        return Ok(bundle.to_string());
    };
    let mut table: toml::Table = toml::from_str(bundle).context("read the bundle")?;
    table.insert("callhome".into(), toml::Value::try_from(callhome)?);
    toml::to_string(&table).context("encode the bundle")
}

/// Where a new bastion checks in once it's up (`uz_daemon::daemon::
/// checkin::Settings`, the same shape).
#[derive(Serialize)]
struct CheckInAt<'a> {
    server: &'a str,
    token: String,
    ca: &'a str,
    name: &'a str,
    namespace: &'a str,
    configmap: &'a str,
    expires: u64,
}

/// The bundle a new bastion `node` comes up with (#111): [`bastion_alone`],
/// and where it checks in once it's up: `cluster`'s API, trusting
/// its CA (`cacerts`) only, with `token` (its record's) until `now` +
/// [`TOKEN_TTL_SECS`].
pub fn bastion_bundle(
    stored: &str,
    node: &Node,
    cluster: &Cluster,
    token: &Token,
    cacerts: &str,
    now: u64,
) -> Result<String> {
    let mut bundle = alone(stored, node)?;
    let checkin = CheckInAt {
        server: &cluster.server,
        token: format!("{}.{}", token.id, token.secret),
        ca: cacerts,
        name: &node.name,
        namespace: crate::kube::groups::NAMESPACE,
        configmap: crate::kube::groups::BASTION_READY,
        expires: now + TOKEN_TTL_SECS,
    };
    bundle.insert("checkin".into(), toml::Value::try_from(checkin)?);
    toml::to_string(&bundle).context("encode the bastion's bundle")
}

/// The bundle of a new bastion `node` that checks in nowhere (#127, `uz
/// bastion replace`): what the vault has for its group (`stored`, `uz
/// bastion bundle`: its mesh key and config, its firewall and SSH host
/// keys), its name, and the group's Floating IPs it can hold.
pub fn bastion_alone(stored: &str, node: &Node) -> Result<String> {
    toml::to_string(&alone(stored, node)?).context("encode the bastion's bundle")
}

fn alone(stored: &str, node: &Node) -> Result<toml::Table> {
    let mut bundle: toml::Table = toml::from_str(stored)
        .with_context(|| format!("the stored bundle of {}", node.group_name))?;
    for section in ["mesh", "ssh"] {
        if !bundle.contains_key(section) {
            bail!(
                "the stored bundle of {} has no {section} section; `uz bastion apply` delivers \
                 the whole of it",
                node.group_name
            );
        }
    }
    bundle.remove("kube");
    bundle.remove("checkin");
    bundle.insert("host".into(), toml::Value::String(node.name.clone()));
    let floating_ips = node.floating_ips();
    match floating_ips.is_empty() {
        true => bundle.remove("address"),
        false => bundle.insert(
            "address".into(),
            toml::Value::try_from(Address { floating_ips })?,
        ),
    };
    Ok(bundle)
}

/// The join record of `node` (the bootstrap token's Secret), made at
/// `now` (seconds since the epoch) by `made_by` (`uz kube group add`, the
/// autoscaler). The server's addresses come later
/// ([`JOIN_ADDRESS_ANNOTATION`], [`with_addresses`]), once the provider
/// has given them.
pub fn record(token: &Token, node: &Node, now: u64, made_by: &str) -> Value {
    let expires = now + TOKEN_TTL_SECS;
    let mut record = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "bootstrap.kubernetes.io/token",
        "metadata": {
            "name": token.secret_name(),
            "namespace": "kube-system",
            "labels": {JOIN_LABEL: node.name, GROUP_LABEL: node.group_name},
            "annotations": {
                JOIN_ZONE_ANNOTATION: node.zone(),
                JOIN_EXPIRES_ANNOTATION: expires.to_string(),
            },
        },
        "stringData": {
            "description": format!("{made_by}: {} joins {}", node.name, node.group_name),
            "token-id": token.id,
            "token-secret": token.secret,
            "expiration": rfc3339(expires),
            "usage-bootstrap-authentication": "true",
            "usage-bootstrap-signing": "true",
            "auth-extra-groups": NODE_TOKEN_GROUP,
        },
    });
    match node.group.role {
        Role::Controller => {
            // It joins with the server token, not this one; the record
            // lets it through the controllers' firewall, etcd's ports
            // included.
            record["metadata"]["annotations"][JOIN_ROLE_ANNOTATION] = json!(ROLE_CONTROLLER);
        }
        Role::Bastion => {
            // No node: the token only lets it check in (#111), and the
            // record lets it reach the API to.
            record["metadata"]["annotations"][JOIN_ROLE_ANNOTATION] = json!(ROLE_BASTION);
            record["stringData"]["auth-extra-groups"] =
                json!(crate::kube::groups::BASTION_CHECKIN_GROUP);
            record["stringData"]["usage-bootstrap-signing"] = json!("false");
        }
        Role::Worker | Role::Ingress => {}
    }
    record
}

/// The record with the server's `addresses` on it, which the controllers
/// let through their firewall until its node is there.
pub fn with_addresses(mut record: Value, addresses: &[String]) -> Value {
    if !addresses.is_empty() {
        record["metadata"]["annotations"][JOIN_ADDRESS_ANNOTATION] = json!(addresses.join(","));
    }
    record
}

/// The addresses a new server joins from, as its provider gives them:
/// Hetzner gives the IPv6 /64, and the server takes its `::1`.
pub fn server_addresses(server: &cloud::Server) -> Vec<String> {
    server
        .public_ip4
        .iter()
        .chain(&server.public_ip6)
        .map(|a| a.split('/').next().unwrap_or(a).to_string())
        .map(|a| {
            if a.ends_with("::") {
                format!("{a}1")
            } else {
                a
            }
        })
        .filter(|a| a.parse::<std::net::IpAddr>().is_ok())
        .collect()
}

/// The labels a node's server carries at its provider, in the cluster
/// `cluster_id` ([`crate::kube::groups::cluster_id`]).
pub fn server_labels(cluster_id: &str, node: &Node) -> cloud::Labels {
    [
        (SERVER_CLUSTER_LABEL.to_string(), cluster_id.to_string()),
        (SERVER_GROUP_LABEL.to_string(), node.group_name.to_string()),
        (SERVER_TEMPLATE_LABEL.to_string(), node.group.template()),
    ]
    .into()
}

/// Seconds since the epoch as RFC 3339, in UTC.
fn rfc3339(secs: u64) -> String {
    chrono::DateTime::from_timestamp(secs as i64, 0)
        .unwrap_or_default()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// A build of uzcoded new nodes install: a release, or one `uz daemon
/// publish` gave the cluster (#132). Its tag or version, the URL its
/// `uzcoded-ARCH` are under, other URLs holding the same files (tried in
/// turn when `base` doesn't answer), and the SHA-256 of each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub base: String,
    /// Where else the same files are, off the cluster: the forge `base`
    /// is on may run in the very cluster a node is being made for, on the
    /// node that just died (#98).
    pub mirrors: Vec<String>,
    pub sums: BTreeMap<String, String>,
}

impl Release {
    /// The `uzcoded-ARCH` sums in the SHA256SUMS of the release `tag`,
    /// whose files are under `base`.
    pub fn parse(tag: &str, base: &str, sums: &str) -> Result<Release> {
        let sums: BTreeMap<String, String> = sums
            .lines()
            .filter_map(|l| {
                let (sum, file) = l.split_once(char::is_whitespace)?;
                let arch = file
                    .trim_start_matches([' ', '*'])
                    .strip_prefix("uzcoded-")?;
                (!arch.contains('.')).then(|| (arch.to_string(), sum.to_string()))
            })
            .collect();
        if sums.is_empty() {
            bail!("the {tag} release has no uzcoded-ARCH in its SHA256SUMS");
        }
        Ok(Release {
            tag: tag.to_string(),
            base: base.trim_end_matches('/').to_string(),
            mirrors: Vec::new(),
            sums,
        })
    }

    /// The build the [`PUBLISHED`] ConfigMap `config` names, if it names
    /// one.
    pub fn published(config: &Value) -> Result<Option<Release>> {
        let data = &config["data"];
        let (Some(version), Some(base), Some(sums)) = (
            data["version"].as_str(),
            data["base"].as_str(),
            data["SHA256SUMS"].as_str(),
        ) else {
            return Ok(None);
        };
        if !base.starts_with("https://") {
            bail!("the cluster's uzcoded build {version} isn't on https: {base}");
        }
        let mut release = Release::parse(version, base, sums)
            .with_context(|| format!("the cluster's uzcoded build {version}"))?;
        for mirror in data["mirrors"]
            .as_str()
            .unwrap_or_default()
            .split_whitespace()
        {
            if !mirror.starts_with("https://") {
                bail!("a mirror of the cluster's uzcoded build {version} isn't on https: {mirror}");
            }
            release
                .mirrors
                .push(mirror.trim_end_matches('/').to_string());
        }
        Ok(Some(release))
    }

    /// The release `tag` (`v0.4.5`), or this uz's own, or the latest, of
    /// `uzcode_repo` ([`crate::endpoints`]).
    pub async fn fetch(tag: Option<&str>) -> Result<Release> {
        let repo = crate::endpoints::get()?.repo;
        let _ = rustls_graviola::default_provider().install_default();
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(60))
            .build()?;
        let tag = match tag.or(option_env!("VERSION").filter(|v| !v.is_empty())) {
            Some(t) if t.starts_with('v') => t.to_string(),
            Some(t) => format!("v{t}"),
            None => {
                let url = repo.latest();
                let latest: Value = client
                    .get(&url)
                    .send()
                    .await
                    .and_then(|r| r.error_for_status())
                    .with_context(|| format!("asking {url} for the latest release"))?
                    .json()
                    .await?;
                latest["tag_name"]
                    .as_str()
                    .with_context(|| format!("{url} names no tag"))?
                    .to_string()
            }
        };
        let base = format!("{}/download/{tag}", repo.releases());
        let url = format!("{base}/SHA256SUMS");
        let sums = client
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .with_context(|| format!("downloading {url}"))?
            .text()
            .await?;
        Release::parse(&tag, &base, &sums)
    }
}

/// The user-data a new server boots with: a shell script (cloud-init runs
/// it once, on Hetzner and UpCloud alike) that downloads uzcoded for its
/// arch from `release` (or the cluster's own build), checks it against the sum pinned here, installs
/// it and hands it the bundle. The bundle holds the join token, so it's
/// root-only and deleted once uzcoded took it in.
pub fn user_data(bundle: &str, release: &Release) -> String {
    let sums: String = release
        .sums
        .iter()
        .map(|(arch, sum)| format!("  {arch}) sum={sum} ;;\n"))
        .collect();
    format!(
        r#"#!/bin/sh
# A node of a uzcode cluster (ADR-0002): uzcoded joins it on first boot.
# Made by `uz kube group add` or the autoscaler.
set -eu
umask 077
mkdir -p /etc/uz
cat > /etc/uz/join.toml <<'UZ_BUNDLE'
{bundle}UZ_BUNDLE
arch=$(uname -m)
case "$arch" in
{sums}  *) echo "uzcoded: no build for $arch" >&2; exit 1 ;;
esac
command -v curl >/dev/null || {{ apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq curl; }}
for try in 1 2 3 4 5 6 7 8 9 10; do
  for base in {bases}; do
    curl -fsSL --retry 2 -o /tmp/uzcoded "$base/uzcoded-$arch" &&
      echo "$sum  /tmp/uzcoded" | sha256sum -c - && break 2
  done
  sleep 5
done
echo "$sum  /tmp/uzcoded" | sha256sum -c -
chmod 755 /tmp/uzcoded
/tmp/uzcoded setup
rm -f /tmp/uzcoded
/usr/local/bin/uzcoded join /etc/uz/join.toml
rm -f /etc/uz/join.toml
"#,
        bases = std::iter::once(&release.base)
            .chain(&release.mirrors)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::groups::FloatingIp;

    #[test]
    fn a_refused_enrollment_names_the_missing_permission() {
        let url = "https://api.uzcode.ai/hosts/enrollments";
        let body = json!({"detail": "This needs hosts.enroll.", "missing": "hosts.enroll"});
        let why = refusal(url, reqwest::StatusCode::FORBIDDEN, &body);
        assert!(
            why.contains("the permission hosts.enroll is missing"),
            "{why}"
        );
        let why = refusal(url, reqwest::StatusCode::BAD_GATEWAY, &Value::Null);
        assert_eq!(why, format!("{url}: 502 Bad Gateway"));
    }

    fn group() -> Group {
        serde_yaml::from_str(
            "role: worker
zone: ci
providers:
- name: hetzner
  server_type: cx23
  locations: [nbg1, fsn1]
- name: upcloud
  server_type: 2xCPU-4GB
  locations: [de-fra1]
min: 1
max: 3
",
        )
        .unwrap()
    }

    fn nodes() -> Value {
        let node = |name: &str, ip: &str, version: &str, ready: &str, controller: bool| {
            let mut labels = json!({});
            if controller {
                labels[CONTROL_PLANE_LABEL] = json!("true");
            }
            json!({
                "metadata": {"name": name, "labels": labels},
                "spec": {"taints": if controller {
                    json!([{"key": "CriticalAddonsOnly", "value": "true", "effect": "NoExecute"}])
                } else { json!([]) }},
                "status": {
                    "addresses": [{"type": "InternalIP", "address": ip}, {"type": "Hostname", "address": name}],
                    "conditions": [{"type": "Ready", "status": ready}],
                    "nodeInfo": {"kubeletVersion": version},
                },
            })
        };
        json!({"items": [
            node("cp-1", "2.31.0.145", "v1.36.5+k3s1", "False", true),
            node("cp-2", "2.31.7.49", "v1.36.10+k3s1", "True", true),
            node("worker-1", "116.203.18.39", "v1.37.2+k3s1", "True", false),
        ]})
    }

    #[test]
    fn a_node_joins_through_a_ready_controller_at_the_oldest_release() {
        let c = cluster(&nodes()).unwrap();
        assert_eq!(c.server, "https://2.31.7.49:6443");
        assert_eq!(c.controllers, ["2.31.0.145", "2.31.7.49"]);
        assert_eq!(c.version, "v1.36.5+k3s1");
        assert!(c.hardened);
        assert!(cluster(&json!({"items": []})).is_err());
    }

    #[test]
    fn a_new_node_goes_where_its_group_has_the_fewest() {
        let g = group();
        let (offer, loc) = place(&g, None, None, |_, l| if l == "nbg1" { 2 } else { 1 }).unwrap();
        assert_eq!((offer.name.as_str(), loc.as_str()), ("hetzner", "fsn1"));
        let (offer, loc) = place(&g, Some("upcloud"), None, |_, _| 0).unwrap();
        assert_eq!((offer.name.as_str(), loc.as_str()), ("upcloud", "de-fra1"));
        assert!(place(&g, Some("upcloud"), Some("fsn1"), |_, _| 0).is_err());
        assert!(place(&g, Some("aws"), None, |_, _| 0).is_err());
    }

    #[test]
    fn the_bundle_is_what_the_daemon_reads() {
        let mut g = group();
        g.floating_ips = vec![
            FloatingIp {
                ip: "203.0.113.7".into(),
                purpose: crate::kube::groups::Purpose::Ingress,
                provider: "hetzner".into(),
                location: "nbg1".into(),
                traffic: Vec::new(),
            },
            FloatingIp {
                ip: "203.0.113.8".into(),
                purpose: crate::kube::groups::Purpose::Ingress,
                provider: "upcloud".into(),
                location: "de-fra1".into(),
                traffic: Vec::new(),
            },
            // Only ever a source the holder SNATs to, never on the
            // interface (#113).
            FloatingIp {
                ip: "203.0.113.9".into(),
                purpose: crate::kube::groups::Purpose::Egress,
                provider: "hetzner".into(),
                location: "nbg1".into(),
                traffic: Vec::new(),
            },
        ];
        let node = Node {
            name: "ci-3f9a1c".into(),
            group_name: "ci",
            group: &g,
            provider: "hetzner",
            location: "fsn1",
        };
        let c = cluster(&nodes()).unwrap();
        let text = bundle(&node, &c, "K10abc::abcdef.0123456789abcdef").unwrap();
        // The shape uz_daemon::bundle::Bundle reads (its test parses the
        // same text).
        let parsed: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(parsed["host"].as_str(), Some("ci-3f9a1c"));
        let kube = &parsed["kube"];
        assert_eq!(kube["agent"].as_bool(), Some(true));
        assert_eq!(kube["server"].as_str(), Some("https://2.31.7.49:6443"));
        assert_eq!(kube["zone"].as_str(), Some("ci"));
        assert_eq!(kube["node_name"].as_str(), Some("ci-3f9a1c"));
        assert_eq!(kube["hardened"].as_bool(), Some(true));
        let labels: Vec<&str> = kube["labels"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|l| l.as_str())
            .collect();
        assert!(labels.contains(&"uzcode.ai/group=ci"));
        assert!(labels.contains(&"uzcode.ai/provider=hetzner"));
        assert!(labels.contains(&"topology.kubernetes.io/region=fsn1"));
        assert!(labels.contains(&"provider=hetzner"));
        assert!(labels.contains(&"hetzner-location=fsn1"));
        assert!(labels.contains(&format!("uzcode.ai/template={}", g.template()).as_str()));
        // nbg1's IP reaches fsn1 (one network zone); UpCloud's doesn't, and
        // the egress IP stays off.
        assert_eq!(
            parsed["address"]["floating_ips"],
            toml::Value::Array(vec!["203.0.113.7".into()])
        );
    }

    /// A node of a cluster that calls home registers with its one-time
    /// token (`uz_daemon::callhome::Settings` reads the section), under its
    /// hostname; without one its bundle is as it was.
    #[test]
    fn a_bundle_carries_the_token_to_call_home_with() {
        let g = group();
        let node = Node {
            name: "ci-3f9a1c".into(),
            group_name: "ci",
            group: &g,
            provider: "hetzner",
            location: "fsn1",
        };
        let text = bundle(&node, &cluster(&nodes()).unwrap(), "K10::a.b").unwrap();
        assert_eq!(with_callhome(&text, None).unwrap(), text);
        let call = CallHome {
            endpoint: "https://api.uzcode.ai".into(),
            token: "1a2b.t".into(),
        };
        let parsed: toml::Value =
            toml::from_str(&with_callhome(&text, Some(&call)).unwrap()).unwrap();
        assert_eq!(
            parsed["callhome"]["endpoint"].as_str(),
            Some("https://api.uzcode.ai")
        );
        assert_eq!(parsed["callhome"]["token"].as_str(), Some("1a2b.t"));
        assert!(parsed["callhome"].get("name").is_none());
        assert_eq!(parsed["kube"]["node_name"].as_str(), Some("ci-3f9a1c"));
        // What a controller keeps (`uz_daemon::kube::Enroller`, whose test
        // writes the same).
        let kept: Enroller = serde_json::from_value(
            json!({"endpoint": "https://api.uzcode.ai", "secret": "1a2b.s"}),
        )
        .unwrap();
        assert_eq!(kept.secret, "1a2b.s");
        let all = enrollers([
            (
                "cp-1".to_string(),
                br#"{"endpoint":"https://a","secret":"s"}"#.to_vec(),
            ),
            ("cp-2".to_string(), b"not json".to_vec()),
            (
                "cp-3".to_string(),
                br#"{"endpoint":"https://a","secret":""}"#.to_vec(),
            ),
        ]);
        assert_eq!(all.keys().collect::<Vec<_>>(), ["cp-1"]);
    }

    #[tokio::test]
    async fn no_controller_calling_home_is_no_token() {
        assert!(enroll(&BTreeMap::new(), &[]).await.is_err());
    }

    fn controllers() -> Group {
        serde_yaml::from_str(
            "role: controller
providers:
- name: hetzner
  server_type: cx23
  locations: [nbg1, fsn1, hel1]
size: 3
floating_ips:
- {ip: 203.0.113.9, for: api, provider: hetzner, location: nbg1}
",
        )
        .unwrap()
    }

    #[test]
    fn a_node_joins_through_a_controller_that_stays() {
        let mut n = nodes();
        n["items"][0]["status"]["conditions"][0]["status"] = json!("True");
        n["items"][0]["metadata"]["annotations"] = json!({REPLACE_ANNOTATION: "1"});
        n["items"][1]["metadata"]["annotations"] = json!({REPLACE_ANNOTATION: "1"});
        // Both marked: either is better than none.
        assert_eq!(cluster(&n).unwrap().server, "https://2.31.0.145:6443");
        n["items"][1]["metadata"]["annotations"] = json!({});
        assert_eq!(cluster(&n).unwrap().server, "https://2.31.7.49:6443");
        n["items"][0]["metadata"]["annotations"] = json!({});
        assert_eq!(cluster(&n).unwrap().server, "https://2.31.0.145:6443");
        // Dead, though its Ready condition doesn't say so yet.
        n["items"][0]["spec"]["taints"] =
            json!([{"key": "node.kubernetes.io/out-of-service", "effect": "NoExecute"}]);
        assert_eq!(cluster(&n).unwrap().server, "https://2.31.7.49:6443");
        n["items"][0]["spec"]["taints"] = json!([]);
        n["items"][0]["metadata"]["deletionTimestamp"] = json!("2026-12-21T06:41:39Z");
        assert_eq!(cluster(&n).unwrap().server, "https://2.31.7.49:6443");
    }

    #[test]
    fn a_controller_joins_etcd_with_what_the_live_ones_keep() {
        let g = controllers();
        let entries: BTreeMap<String, ControllerJoin> = [
            (
                "cp-1".to_string(),
                ControllerJoin {
                    token: "K10ca::server:secret".into(),
                    api_from: Some(vec!["81.27.109.188".into()]),
                    tls_san: vec!["api.example.com".into()],
                    hardened: false,
                    no_traefik: true,
                    oidc: None,
                },
            ),
            (
                "cp-3".to_string(),
                ControllerJoin {
                    token: "K10ca::server:secret".into(),
                    tls_san: vec!["kube.example.com".into()],
                    ..ControllerJoin::default()
                },
            ),
        ]
        .into();
        assert!(ControllerJoin::of(&g, &entries, &["cp-2"]).is_err());
        // What uzcoded keeps (`uz_daemon::kube::ControllerJoin`, whose test
        // writes the same).
        let kept: ControllerJoin = serde_json::from_value(json!({
            "token": "K10ca::server:secret",
            "api_from": ["81.27.109.188"],
            "tls_san": ["api.example.com"],
            "hardened": false,
            "no_traefik": true,
        }))
        .unwrap();
        assert_eq!(kept, entries["cp-1"]);
        let join = ControllerJoin::of(&g, &entries, &["cp-2", "cp-1", "cp-3"]).unwrap();
        assert_eq!(
            join.api_from,
            Some(vec!["81.27.109.188".to_string(), "203.0.113.9".to_string()])
        );
        assert_eq!(
            join.tls_san,
            ["api.example.com", "kube.example.com", "203.0.113.9"]
        );
        let node = Node {
            name: "controllers-x1y2z3".into(),
            group_name: "controllers",
            group: &g,
            provider: "hetzner",
            location: "fsn1",
        };
        let c = cluster(&nodes()).unwrap();
        let text = controller_bundle(&node, &c, &join).unwrap();
        let parsed: toml::Value = toml::from_str(&text).unwrap();
        let kube = &parsed["kube"];
        assert_eq!(kube["agent"].as_bool(), Some(false));
        assert_eq!(kube["token"].as_str(), Some("K10ca::server:secret"));
        assert_eq!(kube["server"].as_str(), Some("https://2.31.7.49:6443"));
        assert_eq!(kube["api_from"].as_array().unwrap().len(), 2);
        assert_eq!(kube["tls_san"].as_array().unwrap().len(), 3);
        assert_eq!(kube["no_traefik"].as_bool(), Some(true));
        assert!(kube.get("zone").is_none());
        assert!(kube.get("oidc").is_none());
        assert!(kube.get("memory_limit").is_none());
        // The group's memory limit goes to the new node, as kube.toml has it.
        let mut limited = g.clone();
        limited.memory_limit = Some("2GiB".into());
        let node_limited = Node {
            group: &limited,
            ..node.clone()
        };
        let parsed: toml::Value =
            toml::from_str(&controller_bundle(&node_limited, &c, &join).unwrap()).unwrap();
        assert_eq!(parsed["kube"]["memory_limit"].as_str(), Some("2GiB"));
        // The group's oidc goes to the new controller, as kube.toml has it.
        let mut with = g.clone();
        with.oidc = Some(crate::kube::groups::Oidc {
            issuer: "https://api.uzcode.ai".into(),
            client_id: "kubernetes".into(),
            admins: vec!["ada".into()],
            rp_id: None,
            passkeys: vec![crate::kube::groups::Passkey {
                id: "aWQ".into(),
                public_key: "a2V5".into(),
                admin: "ada".into(),
                name: "laptop".into(),
            }],
        });
        let join_oidc = ControllerJoin::of(&with, &entries, &["cp-1"]).unwrap();
        let node_oidc = Node {
            group: &with,
            ..node.clone()
        };
        let parsed: toml::Value =
            toml::from_str(&controller_bundle(&node_oidc, &c, &join_oidc).unwrap()).unwrap();
        assert_eq!(
            parsed["kube"]["oidc"]["issuer"].as_str(),
            Some("https://api.uzcode.ai")
        );
        assert_eq!(
            parsed["kube"]["oidc"]["client_id"].as_str(),
            Some("kubernetes")
        );
        assert_eq!(parsed["kube"]["oidc"]["admins"][0].as_str(), Some("ada"));
        // Its passkeys go in a Secret, not kube.toml (#152).
        assert!(parsed["kube"]["oidc"].get("passkeys").is_none());
        // The API's IP is the group's, and reaches fsn1.
        assert_eq!(
            parsed["address"]["floating_ips"][0].as_str(),
            Some("203.0.113.9")
        );
        assert!(parsed["kube"].get("cluster_init").is_none());
        // The first controller of a cluster joins none, and keeps the
        // allow-list and the names (#126).
        let parsed: toml::Value =
            toml::from_str(&founding_bundle(&node, "v1.36.5+k3s1", &join).unwrap()).unwrap();
        let kube = &parsed["kube"];
        assert_eq!(kube["cluster_init"].as_bool(), Some(true));
        assert!(kube.get("server").is_none());
        assert_eq!(kube["version"].as_str(), Some("v1.36.5+k3s1"));
        assert_eq!(kube["token"].as_str(), Some("K10ca::server:secret"));
        assert_eq!(kube["api_from"].as_array().unwrap().len(), 2);
        assert_eq!(kube["tls_san"].as_array().unwrap().len(), 3);
        assert!(founding_bundle(&node, "", &join).is_err());
        // Open: the allow-list is left out.
        let open = ControllerJoin {
            api_from: None,
            ..join.clone()
        };
        let text = controller_bundle(&node, &c, &open).unwrap();
        assert!(!text.contains("api_from"), "{text}");
        assert!(
            controller_bundle(&node, &c, &ControllerJoin::default()).is_err(),
            "no token, no join"
        );
        // Its record says it's a controller.
        let token = Token::new().unwrap();
        let r = record(&token, &node, 1_800_000_000, "uz-autoscaler");
        assert_eq!(
            r["metadata"]["annotations"][JOIN_ROLE_ANNOTATION],
            ROLE_CONTROLLER
        );
        assert!(joins_as_agent("controllers", &g).is_err());
    }

    /// A new bastion (#111): what `uz bastion apply` stored, its name, its
    /// Floating IP and where it checks in (`uz_daemon::bundle`'s test reads
    /// the same shape).
    #[test]
    fn a_bastion_comes_up_with_its_stored_keys_and_checks_in() {
        let g: Group = serde_yaml::from_str(
            "role: bastion
providers:
- name: upcloud
  server_type: 1xCPU-1GB
  locations: [dk-cph1]
size: 1
floating_ips:
- {ip: 198.51.100.7, for: bastion, provider: upcloud, location: dk-cph1}
",
        )
        .unwrap();
        let node = Node {
            name: "bastion-x1y2z3".into(),
            group_name: "bastion",
            group: &g,
            provider: "upcloud",
            location: "dk-cph1",
        };
        let stored = r#"host = "bastion"

[mesh]
private_key = "priv"
public_key = "pub"
config = "gateway = []"

[firewall]
enabled = true

[ssh.host_keys]
ssh_host_ed25519_key = "PRIVATE"
"ssh_host_ed25519_key.pub" = "ssh-ed25519 AAAA"
"#;
        let c = cluster(&nodes()).unwrap();
        let token = Token {
            id: "abcdef".into(),
            secret: "0123456789abcdef".into(),
        };
        let text = bastion_bundle(stored, &node, &c, &token, "PEM", 1_800_000_000).unwrap();
        let parsed: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(parsed["host"].as_str(), Some("bastion-x1y2z3"));
        assert_eq!(parsed["mesh"]["private_key"].as_str(), Some("priv"));
        assert_eq!(
            parsed["ssh"]["host_keys"]["ssh_host_ed25519_key.pub"].as_str(),
            Some("ssh-ed25519 AAAA")
        );
        assert_eq!(
            parsed["address"]["floating_ips"][0].as_str(),
            Some("198.51.100.7")
        );
        let checkin = &parsed["checkin"];
        assert_eq!(checkin["server"].as_str(), Some("https://2.31.7.49:6443"));
        assert_eq!(checkin["token"].as_str(), Some("abcdef.0123456789abcdef"));
        assert_eq!(checkin["ca"].as_str(), Some("PEM"));
        assert_eq!(checkin["configmap"].as_str(), Some("bastion-ready"));
        assert_eq!(checkin["namespace"].as_str(), Some("uz-autoscaler"));
        assert_eq!(
            checkin["expires"].as_integer(),
            Some(1_800_000_000 + TOKEN_TTL_SECS as i64)
        );
        assert!(parsed.get("kube").is_none());
        // Without the cluster (#127) it's the same one, checking in nowhere.
        let mut alone: toml::Table =
            toml::from_str(&bastion_alone(stored, &node).unwrap()).unwrap();
        assert!(alone.get("checkin").is_none());
        alone.insert("checkin".into(), checkin.clone());
        assert_eq!(toml::Value::Table(alone), parsed);
        // Nothing to come up with, no bastion.
        assert!(bastion_bundle("host = \"bastion\"\n", &node, &c, &token, "PEM", 0).is_err());
        // Its record lets it check in, and nothing else.
        let r = record(&token, &node, 1_800_000_000, "uz-autoscaler");
        assert_eq!(
            r["metadata"]["annotations"][JOIN_ROLE_ANNOTATION],
            ROLE_BASTION
        );
        assert_eq!(
            r["stringData"]["auth-extra-groups"],
            crate::kube::groups::BASTION_CHECKIN_GROUP
        );
        assert!(joins_as_agent("bastion", &g).is_err());
    }

    #[test]
    fn the_record_is_a_one_hour_agent_token() {
        let g = group();
        let node = Node {
            name: "ci-3f9a1c".into(),
            group_name: "ci",
            group: &g,
            provider: "hetzner",
            location: "fsn1",
        };
        let token = Token {
            id: "abcdef".into(),
            secret: "0123456789abcdef".into(),
        };
        let r = record(&token, &node, 1_800_000_000, "uz kube group add");
        assert_eq!(r["metadata"]["name"], "bootstrap-token-abcdef");
        assert_eq!(r["metadata"]["labels"][JOIN_LABEL], "ci-3f9a1c");
        assert_eq!(r["metadata"]["annotations"][JOIN_ZONE_ANNOTATION], "ci");
        assert_eq!(
            r["metadata"]["annotations"][JOIN_EXPIRES_ANNOTATION],
            "1800003600"
        );
        assert_eq!(r["stringData"]["expiration"], "2027-01-15T09:00:00Z");
        assert_eq!(r["stringData"]["auth-extra-groups"], NODE_TOKEN_GROUP);
        assert_eq!(token.k3s("ff"), "K10ff::abcdef.0123456789abcdef");
    }

    #[test]
    fn tokens_are_random_lowercase_and_digits() {
        let t = Token::new().unwrap();
        assert_eq!(t.id.len(), 6);
        assert_eq!(t.secret.len(), 16);
        let ok = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        };
        assert!(ok(&t.id) && ok(&t.secret));
        assert_ne!(Token::new().unwrap(), t);
    }

    #[test]
    fn the_user_data_pins_uzcoded_and_hands_it_the_bundle() {
        let release = Release::parse(
            "v0.4.5",
            "https://git.example.com/ada/uzcode/releases/download/v0.4.5",
            "aa  uzcoded-x86_64\nbb  uzcoded-aarch64\ncc  uzcoded_0.4.5_amd64.deb\ndd  uz-x86_64-linux.tar.gz\n",
        )
        .unwrap();
        assert_eq!(release.sums.len(), 2);
        let script = user_data("host = \"x\"\n", &release);
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains("host = \"x\"\nUZ_BUNDLE\n"));
        assert!(script.contains("  x86_64) sum=aa ;;"));
        assert!(script.contains("  aarch64) sum=bb ;;"));
        assert!(script.contains(
            "  for base in https://git.example.com/ada/uzcode/releases/download/v0.4.5; do\n"
        ));
        assert!(script.contains("\"$base/uzcoded-$arch\""));
        assert!(script.contains("uzcoded join /etc/uz/join.toml"));
        assert!(Release::parse("v1", "https://a", "aa  uz.deb\n").is_err());
    }

    #[test]
    fn a_published_build_comes_from_where_it_was_put() {
        let config = json!({"data": {
            "version": "0.4.8-3-gabc-1dcb14f25916",
            "base": "https://git.example/api/packages/o/generic/uzcoded/0.4.8-3-gabc-1dcb14f25916/",
            "SHA256SUMS": "1dcb  uzcoded-x86_64\n",
        }});
        let release = Release::published(&config).unwrap().unwrap();
        assert_eq!(release.tag, "0.4.8-3-gabc-1dcb14f25916");
        let script = user_data("host = \"x\"\n", &release);
        assert!(script.contains(
            "  for base in https://git.example/api/packages/o/generic/uzcoded/0.4.8-3-gabc-1dcb14f25916; do\n"
        ));
        assert!(script.contains("  x86_64) sum=1dcb ;;"));
        assert_eq!(Release::published(&json!({})).unwrap(), None);
        let mut http = config.clone();
        http["data"]["base"] = json!("http://git.example/x");
        assert!(Release::published(&http).is_err());

        // Off the cluster too: tried in turn when the forge doesn't answer.
        let mut mirrored = config.clone();
        mirrored["data"]["mirrors"] = json!("https://github.example/r/download/uzcoded-0.4.8/\n");
        let release = Release::published(&mirrored).unwrap().unwrap();
        assert_eq!(
            release.mirrors,
            ["https://github.example/r/download/uzcoded-0.4.8"]
        );
        let script = user_data("host = \"x\"\n", &release);
        assert!(script.contains(
            "  for base in https://git.example/api/packages/o/generic/uzcoded/0.4.8-3-gabc-1dcb14f25916 https://github.example/r/download/uzcoded-0.4.8; do\n"
        ));
        mirrored["data"]["mirrors"] = json!("http://github.example/x");
        assert!(Release::published(&mirrored).is_err());
    }
}
