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
//! The bundle is the daemon's (`uz_daemon::bundle::Bundle`, a TOML file);
//! uz can't link the daemon (it isn't pure Rust), so its shape is written
//! down here again, and a test on each side pins it.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use crate::kube::groups::{
    GROUP_LABEL, Group, Offer, PROVIDER_LABEL, REGION_LABEL, Role, SERVER_CLUSTER_LABEL,
    SERVER_GROUP_LABEL, SERVER_TEMPLATE_LABEL, TEMPLATE_LABEL,
};
use crate::kube::roles::hcloud_csi;

/// The join record's label and annotations (`uz_daemon::kube::JOIN_*`).
pub const JOIN_LABEL: &str = "uzcode.ai/join";
pub const JOIN_ADDRESS_ANNOTATION: &str = "uzcode.ai/address";
pub const JOIN_ZONE_ANNOTATION: &str = "uzcode.ai/zone";
pub const JOIN_EXPIRES_ANNOTATION: &str = "uzcode.ai/expires";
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

/// Where uzcoded's releases are, and what a host downloads.
pub const RELEASES: &str = "https://git.clusterlean.com/uzcode/uzcode/releases";
const API: &str = "https://git.clusterlean.com/api/v1/repos/uzcode/uzcode";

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
    let ready = |n: &Value| {
        n["status"]["conditions"]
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
    let first = controllers
        .iter()
        .filter(|n| ready(n))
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
fn version_key(v: &str) -> Vec<u64> {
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
            .filter(|f| {
                self.group.ip_home(f).is_some_and(|(p, l)| {
                    p == self.provider && provider.network_zone(&l) == here
                })
            })
            .map(|f| f.ip.clone())
            .collect()
    }
}

/// A group's role as a node joins: workers and ingress join as agents
/// here; controllers (#101) and the bastion (#111) join another way.
pub fn joins_as_agent(group_name: &str, group: &Group) -> Result<()> {
    match group.role {
        Role::Worker | Role::Ingress => Ok(()),
        Role::Controller => bail!(
            "{group_name} is a controllers' group: a controller joins etcd one at a time, \
             which `uz kube replace` does for now (#101)"
        ),
        Role::Bastion => {
            bail!("{group_name} is the bastion's group: it isn't a node of the cluster (#111)")
        }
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
    server: &'a str,
    token: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    version: &'a str,
    peers: &'a [String],
    controllers: &'a [String],
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    hardened: bool,
    #[serde(skip_serializing_if = "str::is_empty")]
    zone: &'a str,
    node_name: &'a str,
    labels: Vec<String>,
}

/// `uz_daemon::address::Settings`.
#[derive(Serialize)]
struct Address {
    floating_ips: Vec<String>,
}

/// The join bundle of `node`, joining `cluster` with the k3s `token`.
pub fn bundle(node: &Node, cluster: &Cluster, token: &str) -> Result<String> {
    let floating_ips = node.floating_ips();
    let bundle = Bundle {
        host: &node.name,
        kube: Kube {
            enabled: true,
            agent: true,
            server: &cluster.server,
            token,
            version: &cluster.version,
            peers: &cluster.controllers,
            controllers: &cluster.controllers,
            hardened: cluster.hardened,
            zone: node.zone(),
            node_name: &node.name,
            labels: node.labels(),
        },
        address: (!floating_ips.is_empty()).then_some(Address { floating_ips }),
    };
    toml::to_string(&bundle).context("encode the join bundle")
}

/// The join record of `node` (the bootstrap token's Secret), made at
/// `now` (seconds since the epoch) by `made_by` (`uz kube group add`, the
/// autoscaler). The server's addresses come later
/// ([`JOIN_ADDRESS_ANNOTATION`], [`with_addresses`]), once the provider
/// has given them.
pub fn record(token: &Token, node: &Node, now: u64, made_by: &str) -> Value {
    let expires = now + TOKEN_TTL_SECS;
    json!({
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
    })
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

/// A release of uzcoded: its tag and the SHA-256 of each `uzcoded-ARCH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub sums: BTreeMap<String, String>,
}

impl Release {
    /// The `uzcoded-ARCH` sums in a release's SHA256SUMS.
    pub fn parse(tag: &str, sums: &str) -> Result<Release> {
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
            sums,
        })
    }

    /// The release `tag` (`v0.4.5`), or this uz's own, or the latest.
    pub async fn fetch(tag: Option<&str>) -> Result<Release> {
        let _ = rustls_graviola::default_provider().install_default();
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(60))
            .build()?;
        let tag = match tag.or(option_env!("VERSION").filter(|v| !v.is_empty())) {
            Some(t) if t.starts_with('v') => t.to_string(),
            Some(t) => format!("v{t}"),
            None => {
                let url = format!("{API}/releases/latest");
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
        let url = format!("{RELEASES}/download/{tag}/SHA256SUMS");
        let sums = client
            .get(&url)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .with_context(|| format!("downloading {url}"))?
            .text()
            .await?;
        Release::parse(&tag, &sums)
    }
}

/// The user-data a new server boots with: a shell script (cloud-init runs
/// it once, on Hetzner and UpCloud alike) that downloads uzcoded for its
/// arch from `release`, checks it against the sum pinned here, installs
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
url={RELEASES}/download/{tag}/uzcoded-$arch
command -v curl >/dev/null || {{ apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -yq curl; }}
for try in 1 2 3 4 5 6 7 8 9 10; do
  curl -fsSL --retry 3 -o /tmp/uzcoded "$url" && break
  sleep 5
done
echo "$sum  /tmp/uzcoded" | sha256sum -c -
chmod 755 /tmp/uzcoded
/tmp/uzcoded setup
rm -f /tmp/uzcoded
/usr/local/bin/uzcoded join /etc/uz/join.toml
rm -f /etc/uz/join.toml
"#,
        tag = release.tag,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::groups::FloatingIp;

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
                purpose: crate::kube::groups::Purpose::Egress,
                provider: "hetzner".into(),
                location: "nbg1".into(),
            },
            FloatingIp {
                ip: "203.0.113.8".into(),
                purpose: crate::kube::groups::Purpose::Egress,
                provider: "upcloud".into(),
                location: "de-fra1".into(),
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
        // nbg1's IP reaches fsn1 (one network zone); UpCloud's doesn't.
        assert_eq!(
            parsed["address"]["floating_ips"].as_array().unwrap().len(),
            1
        );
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
            "aa  uzcoded-x86_64\nbb  uzcoded-aarch64\ncc  uzcoded_0.4.5_amd64.deb\ndd  uz-x86_64-linux.tar.gz\n",
        )
        .unwrap();
        assert_eq!(release.sums.len(), 2);
        let script = user_data("host = \"x\"\n", &release);
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains("host = \"x\"\nUZ_BUNDLE\n"));
        assert!(script.contains("  x86_64) sum=aa ;;"));
        assert!(script.contains("  aarch64) sum=bb ;;"));
        assert!(script.contains("/releases/download/v0.4.5/uzcoded-$arch"));
        assert!(script.contains("uzcoded join /etc/uz/join.toml"));
        assert!(Release::parse("v1", "aa  uz.deb\n").is_err());
    }
}
