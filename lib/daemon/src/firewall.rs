// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The host firewall: a default-deny inbound policy the daemon owns, and
//! the settings file on the host that shapes it.
//!
//! Everything lives in one chain this module owns (`UZ_FIREWALL`), jumped
//! to from `INPUT` in both families - IPv4 and IPv6 - so it can be rebuilt
//! on every converge without touching any other firewall rule on the host.
//! What is not explicitly allowed - SSH, the loopback interface,
//! established traffic, the DHCP client, the WireGuard mesh the daemon may
//! also run, what a Kubernetes controller needs when the host is one
//! ([`kube::inbound_rules`]), and whatever [`Settings::allow`] lists - is
//! dropped.
//!
//! On a Kubernetes node a second chain, [`NODEPORT_CHAIN`] in the `mangle`
//! table, closes the NodePorts to all but the cluster: kube-proxy sends
//! them on to pods before `INPUT` sees them ([`nodeport_rules`]).
//!
//! A third, [`LIMIT_CHAIN`], also in `mangle`, holds every address to
//! per-address connection and rate limits on the ports anyone may reach
//! ([`Settings::limits`], [`limit_rules`]), so a flood from one address
//! is slowed down at the host, ahead of Envoy and the servers behind it.
//!
//! A fourth, [`STAFF_CHAIN`], on the edge only, keeps the `staff` zone's
//! port to the bastions ([`staff_rules`], #187).
//!
//! A fifth, [`METRICS_CHAIN`], keeps the node metrics a host serves itself
//! (the metrics module, #26) to the cluster's VictoriaMetrics
//! ([`metrics_rules`]). Like the pod guard it goes with what it guards,
//! not with the inbound policy, and stays when the daemon stops.
//!
//! The settings are an ordinary file on the host, [`SETTINGS_PATH`],
//! written by `uz net firewall` and read here. No file is not an error: it
//! means the default policy, which is exactly the default-deny inbound the
//! daemon is supposed to apply.

use std::net::IpAddr;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::error::{Context, Result};
use crate::kube;
use crate::net::parse_cidr;

pub mod report;

/// Where the firewall settings live on a host.
pub const SETTINGS_PATH: &str = "/etc/uz/firewall.toml";

/// What the firewall module remembers across restarts: which of the peers
/// `uz kube` delivered it has seen as nodes of the cluster
/// ([`crate::kube::seen_peers`]), so one whose node left stays let go.
pub const STATE_PATH: &str = "/var/lib/uzcode/firewall.toml";

/// The chain this module owns in the filter table, in each family. Only
/// its contents are ever rebuilt, so rules anything else adds (other
/// chains, the rest of `INPUT`, nat/mangle) are left alone.
pub const CHAIN: &str = "UZ_FIREWALL";

/// The address families the policy is applied to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    V4,
    V6,
}

/// Both, in the order they are applied.
pub const FAMILIES: [Family; 2] = [Family::V4, Family::V6];

impl Family {
    /// The tool that edits this family's rules.
    pub fn command(self) -> &'static str {
        match self {
            Family::V4 => "iptables",
            Family::V6 => "ip6tables",
        }
    }

    fn icmp(self) -> &'static str {
        match self {
            Family::V4 => "icmp",
            Family::V6 => "ipv6-icmp",
        }
    }
}

/// The inbound policy, as the settings file on a host spells it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// Whether the default-deny policy is in force. Defaults to on, so a
    /// host with no settings file still closes everything but SSH.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The port `sshd` listens on. Left out, the module asks `sshd -T`
    /// and falls back to 22.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_port: Option<u16>,
    /// Who may reach SSH: addresses, CIDRs or DNS names (see
    /// [`Settings::wg_from`]), e.g. a bastion's and your own. Left out
    /// (`None`), anyone may; the mesh and, on a Kubernetes node, the
    /// other nodes get in either way. Set with `uz net firewall
    /// ssh-from`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_from: Option<Vec<String>>,
    /// Who may reach the WireGuard mesh's port: addresses, CIDRs or DNS
    /// names - a home router's DDNS name, say - which the daemon resolves
    /// again every minute, so a home whose address changes keeps getting
    /// in. Left out (`None`), anyone may; the mesh's members with an
    /// endpoint get in either way. On a bastion this is the allow-list of
    /// the engineers' homes. Set with `uz net firewall wg-from`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_from: Option<Vec<String>>,
    /// The bastions that pass SSH on to this host, by the address their
    /// traffic leaves with. Not set by hand: `uz net mesh apply` works it
    /// out from the bastions' `uzcode_gateway` in the inventory. While
    /// there are any, SSH is only let in from them - the way in is the
    /// tunnel - and [`Settings::ssh_from`] is not used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_via: Vec<String>,
    /// Extra inbound exceptions, `"<tcp|udp>:<port>[:<source>]"`, e.g.
    /// `"tcp:443"` or `"udp:8000-8100:10.0.0.0/8"`. A missing source, or
    /// `*`, means any host; an IPv4 source only opens the IPv4 rule, an
    /// IPv6 source only the IPv6 one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// Leave the rules in place when the daemon stops, and the mesh's
    /// tunnel up with them, instead of opening the host. Off by default,
    /// so a host whose daemon won't come back can't lock anyone out; on
    /// for a bastion, whose break-glass is moving its address to a new
    /// host, not getting into the old one. Set with `uz net firewall
    /// keep-on-stop`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub keep_on_stop: bool,
    /// Per-address connection and rate limits on the ports anyone may
    /// reach (#29), so one address opening connections in a loop is
    /// slowed down at the host instead of crowding everyone else out. On
    /// by default, with values a person (or an office behind one address)
    /// never comes near; written only when changed. Set with `uz net
    /// firewall limits`.
    #[serde(default, skip_serializing_if = "Limits::is_default")]
    pub limits: Limits,
}

/// [`Settings::limits`]: what one address may do on each public port.
///
/// The ports are the ones anyone may reach: the edge's well-known ones
/// ([`EDGE_PORTS`]: the sites, mail and DNS), the `allow` entries without
/// a source, every port the cluster publishes through a `LoadBalancer`
/// (git over SSH among them, whatever its port) and [`Limits::ports`].
/// The host's own SSH and the WireGuard port aren't among them unless
/// named. The other nodes but those of an untrusted zone, the pods, the
/// mesh and loopback aren't limited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Limits {
    /// Whether the limits are in force (with the policy).
    pub enabled: bool,
    /// The most TCP connections one address holds open to a port at once;
    /// past that, its new ones are dropped until some close.
    pub connections: u32,
    /// New connections (UDP: new flows, e.g. DNS queries) one address may
    /// open to a port per second, once its burst is spent. Past that,
    /// they're dropped, so a client in a loop backs off and retries.
    pub rate: u32,
    /// How many new connections one address may open at once before
    /// `rate` holds it back.
    pub burst: u32,
    /// More ports to limit, as `"<tcp|udp>:<port>"`, e.g. `"tcp:8443"`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<String>,
}

/// The ports anyone may reach on an ingress node, limited whether or not
/// anything says they're open: the sites (80, 443), mail (25, 465, 587,
/// 993, 995) and DNS (53).
pub const EDGE_PORTS: [&str; 9] = [
    "tcp:80", "tcp:443", "tcp:25", "tcp:465", "tcp:587", "tcp:993", "tcp:995", "tcp:53", "udp:53",
];

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            enabled: true,
            connections: 128,
            rate: 32,
            burst: 128,
            ports: Vec::new(),
        }
    }
}

impl Limits {
    pub fn is_default(&self) -> bool {
        *self == Limits::default()
    }

    pub fn validate(&self) -> Result<()> {
        for (what, value, max) in [
            ("connections", self.connections, 65_535),
            ("rate", self.rate, 10_000),
            ("burst", self.burst, 10_000),
        ] {
            if value == 0 || value > max {
                bail!("limits: {what} must be 1-{max}, not {value}");
            }
        }
        for spec in &self.ports {
            let port = parse_allow(spec).with_ctx(|| "limits: ports".to_string())?;
            if port.source.is_some() {
                bail!("limits: port {spec:?} takes no source: every address is limited");
            }
        }
        Ok(())
    }

    /// In words, for the journal and `uz net firewall status`.
    pub fn describe(&self) -> String {
        if !self.enabled {
            return "off".into();
        }
        format!(
            "{} connections at once, {} new a second (bursts of {}) per address and port",
            self.connections, self.rate, self.burst
        )
    }
}

fn yes() -> bool {
    true
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            enabled: true,
            ssh_port: None,
            ssh_from: None,
            wg_from: None,
            ssh_via: Vec::new(),
            allow: Vec::new(),
            keep_on_stop: false,
            limits: Limits::default(),
        }
    }
}

impl Settings {
    /// Read the settings at `path`. A missing file is the default policy,
    /// not an error.
    pub fn load(path: &str) -> Result<Settings> {
        let body = match std::fs::read_to_string(path) {
            Ok(body) => body,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Settings::default()),
            Err(e) => bail!("read {path}: {e}"),
        };
        Settings::parse(&body).with_ctx(|| format!("parse {path}"))
    }

    pub fn parse(body: &str) -> Result<Settings> {
        let settings: Settings = toml::from_str(body).ctx("parse firewall settings")?;
        settings.validate()?;
        Ok(settings)
    }

    /// Encode the settings the way [`SETTINGS_PATH`] holds them, with the
    /// comment that says who writes the file.
    pub fn encode(&self) -> Result<String> {
        self.validate()?;
        let body = toml::to_string(self).ctx("encode firewall settings")?;
        Ok(format!(
            "# Written by `uz net firewall`; the uzcode daemon reads it.\n\
             #\n\
             # Default-deny inbound, IPv4 and IPv6: only what is listed here\n\
             # (plus SSH, loopback, established traffic and the WireGuard mesh)\n\
             # gets in. Edit with `uz net firewall`, not by hand.\n\n{body}"
        ))
    }

    pub fn validate(&self) -> Result<()> {
        if self.ssh_port == Some(0) {
            bail!("ssh_port must be a port number (1-65535)");
        }
        for rule in &self.allow {
            parse_allow(rule)?;
        }
        self.limits.validate()?;
        for (what, sources) in [("ssh_from", &self.ssh_from), ("wg_from", &self.wg_from)] {
            for source in sources.iter().flatten() {
                if source_family(source).is_none() && !is_name(source) {
                    bail!("{what} {source:?} is not an IP address, CIDR or DNS name");
                }
            }
        }
        for source in &self.ssh_via {
            if source_family(source).is_none() {
                bail!("ssh_via {source:?} is not an IP address or CIDR");
            }
        }
        Ok(())
    }

    /// Whether the daemon leaves the rules (and the tunnel) in place when
    /// it stops: [`Settings::keep_on_stop`], while the policy is on.
    pub fn kept_on_stop(&self) -> bool {
        self.enabled && self.keep_on_stop
    }

    /// Whether the settings at `path` keep the rules when the daemon
    /// stops; `last`, what they said when last read, if they can't be
    /// read now.
    pub fn keep_on_stop_at(path: &str, last: bool) -> bool {
        Settings::load(path).map_or(last, |s| s.kept_on_stop())
    }

    /// Who may reach SSH: `None` for anyone, else only these sources.
    /// Behind a bastion ([`Settings::ssh_via`]) that is the bastion.
    pub fn ssh_sources(&self) -> Option<&[String]> {
        if !self.ssh_via.is_empty() {
            return Some(&self.ssh_via);
        }
        self.ssh_from.as_deref()
    }

    /// The DNS names among the sources, which the daemon resolves; with
    /// `cfg`, also the names in the endpoints of the mesh's members,
    /// which [`Settings::concrete`] lets reach the WireGuard port.
    pub fn names(&self, cfg: &Config) -> Vec<String> {
        let mut names: Vec<String> = self
            .ssh_from
            .iter()
            .chain(&self.wg_from)
            .flatten()
            .cloned()
            .chain(member_endpoints(self, cfg))
            .filter(|s| source_family(s).is_none() && is_name(s))
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// The settings as rules can use them: every DNS name among the
    /// sources replaced with the addresses `lookup` gives for it (none
    /// when it has none), and while the WireGuard port is limited
    /// ([`Settings::wg_from`]), the mesh's members with an endpoint added
    /// to it, so the mesh itself keeps working.
    pub fn concrete(&self, cfg: &Config, lookup: impl Fn(&str) -> Vec<String>) -> Settings {
        let resolve = |sources: &[String]| {
            let mut out: Vec<String> = Vec::new();
            for source in sources {
                let addrs = if source_family(source).is_some() {
                    vec![source.clone()]
                } else {
                    lookup(source)
                };
                for a in addrs {
                    if !out.contains(&a) {
                        out.push(a);
                    }
                }
            }
            out
        };
        let mut wg_from = self.wg_from.clone();
        if let Some(list) = &mut wg_from {
            list.extend(member_endpoints(self, cfg));
        }
        Settings {
            ssh_from: self.ssh_from.as_deref().map(resolve),
            wg_from: wg_from.as_deref().map(resolve),
            ..self.clone()
        }
    }
}

/// The hosts in the endpoints of the mesh's members, while the WireGuard
/// port is limited: they dial in from there.
fn member_endpoints(settings: &Settings, cfg: &Config) -> Vec<String> {
    if settings.wg_from.is_none() {
        return Vec::new();
    }
    cfg.peers
        .iter()
        .filter_map(|p| crate::net::split_host_port(&p.endpoint).ok())
        .map(|(host, _)| host)
        .collect()
}

/// Whether `s` reads as a DNS name: dot-separated labels of letters,
/// digits and hyphens, with at least one dot and one letter, so it is
/// told apart from an address.
pub fn is_name(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    s.len() <= 253
        && s.contains('.')
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// The addresses a DNS name has now, IPv4 and IPv6, through the host's
/// resolver; none when it can't be resolved.
pub fn resolve(name: &str) -> Vec<String> {
    use std::net::ToSocketAddrs;
    let mut out: Vec<String> = Vec::new();
    for addr in (name, 0).to_socket_addrs().into_iter().flatten() {
        let ip = addr.ip().to_string();
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out.sort();
    out
}

/// One parsed entry of [`Settings::allow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allow {
    /// `tcp` or `udp`.
    pub proto: String,
    /// iptables-ready, e.g. `"443"` or `"9000:9100"`.
    pub port: String,
    /// A source address/CIDR, or `None` for any host.
    pub source: Option<String>,
}

impl Allow {
    /// The family a source restricts the rule to, or `None` when it
    /// applies to both.
    pub fn family(&self) -> Option<Family> {
        self.source.as_deref().and_then(source_family)
    }
}

/// Parse `"<tcp|udp>:<port>[:<source>]"`. `port` may be a range written
/// `first-last`; `source` may be `*` or empty for any host.
pub fn parse_allow(spec: &str) -> Result<Allow> {
    // `splitn`, not `split`: an IPv6 source carries colons of its own.
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    let (proto, port, source) = match parts.as_slice() {
        [proto, port] => (*proto, *port, ""),
        [proto, port, source] => (*proto, *port, *source),
        _ => bail!("bad rule {spec:?}: want <tcp|udp>:<port>[:<source>]"),
    };

    let proto = proto.to_ascii_lowercase();
    if !matches!(proto.as_str(), "tcp" | "udp") {
        bail!("bad rule {spec:?}: protocol must be tcp or udp");
    }

    let port = parse_port(port).with_ctx(|| format!("bad rule {spec:?}"))?;
    let source = match source {
        "" | "*" => None,
        s => {
            if source_family(s).is_none() {
                bail!("bad rule {spec:?}: source {s:?} is not an IP address or CIDR");
            }
            Some(s.to_string())
        }
    };

    Ok(Allow {
        proto,
        port,
        source,
    })
}

fn parse_port(s: &str) -> Result<String> {
    let (first, last) = match s.split_once('-') {
        Some((a, b)) => (port_number(a)?, port_number(b)?),
        None => {
            let p = port_number(s)?;
            (p, p)
        }
    };
    if first == 0 || last == 0 {
        bail!("port {s:?} must be 1-65535");
    }
    if first > last {
        bail!("port range {s:?} is backwards");
    }
    Ok(if first == last {
        first.to_string()
    } else {
        format!("{first}:{last}")
    })
}

fn port_number(s: &str) -> Result<u16> {
    s.parse::<u16>()
        .map_err(|_| crate::error::Error(format!("port {s:?} is not a number")))
}

/// The family an address or CIDR belongs to, or `None` if it is neither.
fn source_family(s: &str) -> Option<Family> {
    if let Ok((ip, _)) = parse_cidr(s) {
        return Some(family_of(ip));
    }
    s.parse::<IpAddr>().ok().map(family_of)
}

fn family_of(ip: IpAddr) -> Family {
    if ip.is_ipv4() { Family::V4 } else { Family::V6 }
}

/// The rules that make up the policy for one family, in the order they
/// are appended to [`CHAIN`], ending with the terminal drop. Kept pure so
/// the policy can be tested without touching a host's firewall.
pub fn inbound_rules(
    family: Family,
    settings: &Settings,
    ssh_port: u16,
    cfg: &Config,
    kube: &kube::Settings,
) -> Result<Vec<Vec<String>>> {
    let mut rules: Vec<Vec<String>> = vec![
        rule(&["-i", "lo", "-j", "ACCEPT"]),
        rule(&[
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ]),
        // ICMP has no ports; letting it through keeps ping, path-MTU
        // discovery and (for IPv6) neighbour discovery working.
        rule(&["-p", family.icmp(), "-j", "ACCEPT"]),
    ];

    // Keep the DHCP client working: its servers answer unicast, which
    // conntrack does not tie back to the multicast request.
    match family {
        Family::V4 => rules.push(rule(&[
            "-p", "udp", "--sport", "67", "--dport", "68", "-j", "ACCEPT",
        ])),
        Family::V6 => rules.push(rule(&[
            "-p", "udp", "--sport", "547", "--dport", "546", "-j", "ACCEPT",
        ])),
    }

    if cfg.mesh_enabled() {
        // The WireGuard handshake arrives on the physical interface, and
        // peer traffic on the tunnel itself, so neither may be dropped
        // just because the firewall only knows about SSH.
        if cfg.interface.listen_port > 0 {
            let port = cfg.interface.listen_port.to_string();
            match &settings.wg_from {
                None => rules.push(rule(&["-p", "udp", "--dport", &port, "-j", "ACCEPT"])),
                // Names were resolved by the caller (Settings::concrete);
                // one left as a name has no address and lets nobody in.
                Some(sources) => {
                    for source in sources {
                        if source_family(source) == Some(family) {
                            rules.push(rule(&[
                                "-s", source, "-p", "udp", "--dport", &port, "-j", "ACCEPT",
                            ]));
                        }
                    }
                }
            }
        }
        rules.push(rule(&["-i", cfg.interface.name.as_str(), "-j", "ACCEPT"]));
    }

    rules.extend(kube::inbound_rules(kube, family == Family::V4));

    let ssh = ssh_port.to_string();
    match settings.ssh_sources() {
        None => rules.push(rule(&["-p", "tcp", "--dport", &ssh, "-j", "ACCEPT"])),
        Some(sources) => {
            for source in sources {
                if source_family(source) == Some(family) {
                    rules.push(rule(&[
                        "-s", source, "-p", "tcp", "--dport", &ssh, "-j", "ACCEPT",
                    ]));
                }
            }
        }
    }

    for spec in &settings.allow {
        let allow = parse_allow(spec)?;
        if let Some(src_family) = allow.family()
            && src_family != family
        {
            continue;
        }
        let mut r = rule(&["-p", allow.proto.as_str(), "--dport", allow.port.as_str()]);
        if let Some(source) = &allow.source {
            r.push("-s".into());
            r.push(source.clone());
        }
        r.push("-j".into());
        r.push("ACCEPT".into());
        rules.push(r);
    }

    rules.push(rule(&["-j", "DROP"]));
    Ok(rules)
}

fn rule(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// The chain in the `mangle` table, hooked first into `PREROUTING` in
/// each family, that keeps a Kubernetes node's NodePorts to the cluster
/// ([`nodeport_rules`]). It goes with the inbound policy: on and off with
/// it, and away with it when the daemon stops (unless kept).
pub const NODEPORT_CHAIN: &str = "UZ_NODEPORTS";

/// What keeps a Kubernetes node's NodePorts ([`kube::NODE_PORTS`]) from
/// the internet, as rules for [`NODEPORT_CHAIN`]. kube-proxy sends a
/// NodePort on to a pod before `INPUT` sees it, so [`CHAIN`] never gets
/// to drop it, and every LoadBalancer Service would answer on its
/// NodePorts to anyone, beside the edge's own ports. `mangle PREROUTING`
/// sees the node's own address first. What the node lets in anyway goes
/// on (`RETURN`): its pods (k3s's ServiceLB passes the edge's ports on to
/// the NodePorts from a pod), the other nodes but those of an untrusted
/// zone, the mesh's tunnel and [`Settings::allow`]'s entries. A new
/// connection to a NodePort from anywhere else is dropped. Empty when the
/// host is no Kubernetes node.
pub fn nodeport_rules(
    family: Family,
    settings: &Settings,
    cfg: &Config,
    kube: &kube::Settings,
) -> Result<Vec<Vec<String>>> {
    if !kube.enabled {
        return Ok(Vec::new());
    }
    let mut rules = vec![rule(&["-i", "lo", "-j", "RETURN"])];
    for iface in kube::POD_INTERFACES {
        rules.push(rule(&["-i", iface, "-j", "RETURN"]));
    }
    if cfg.mesh_enabled() {
        rules.push(rule(&["-i", cfg.interface.name.as_str(), "-j", "RETURN"]));
    }
    for peer in kube
        .peers
        .iter()
        .filter(|p| source_family(p) == Some(family) && !kube.untrusted.contains(p))
    {
        rules.push(rule(&["-s", peer, "-j", "RETURN"]));
    }
    for spec in &settings.allow {
        let allow = parse_allow(spec)?;
        if allow.family().is_some_and(|f| f != family) {
            continue;
        }
        let mut r = rule(&["-p", allow.proto.as_str(), "--dport", allow.port.as_str()]);
        if let Some(source) = &allow.source {
            r.extend(rule(&["-s", source]));
        }
        r.extend(rule(&["-j", "RETURN"]));
        rules.push(r);
    }
    for proto in ["tcp", "udp"] {
        rules.push(rule(&[
            "-p",
            proto,
            "--dport",
            kube::NODE_PORTS,
            "-m",
            "addrtype",
            "--dst-type",
            "LOCAL",
            "-m",
            "conntrack",
            "--ctstate",
            "NEW",
            "-j",
            "DROP",
        ]));
    }
    Ok(rules)
}

/// The chain in the `mangle` table, hooked first into `PREROUTING` in
/// each family, that holds every address to [`Settings::limits`] on the
/// public ports ([`limit_rules`]). It goes with the inbound policy, as
/// [`NODEPORT_CHAIN`] does.
pub const LIMIT_CHAIN: &str = "UZ_LIMITS";

/// The chain in the `mangle` table, hooked first into `PREROUTING` in
/// each family, that keeps the edge's staff port to the bastions
/// ([`staff_rules`]). It goes with the inbound policy, as
/// [`NODEPORT_CHAIN`] does.
pub const STAFF_CHAIN: &str = "UZ_STAFF";

/// What keeps the `staff` zone's port on the edge ([`kube::Staff`],
/// ADR-0001, #187) to the bastions, as rules for [`STAFF_CHAIN`]. Envoy
/// lets only the bastions' Floating IPs through it and answers anyone else
/// with a 403; this keeps anyone else from reaching Envoy there at all, so
/// from the internet the port doesn't answer. kube-proxy hands what comes
/// to the Envoys' Service (the Floating IPs among it, `externalIPs`) on
/// before `INPUT`, so it's `mangle PREROUTING`, on the host's own
/// addresses. What goes on (`RETURN`): loopback, the pods, the mesh's
/// tunnel, the cluster's nodes but those of an untrusted zone, and the
/// staff's sources. A new connection to the port from anywhere else is
/// dropped. Empty when the host isn't the edge (`staff` is `None`) or no
/// Kubernetes node.
pub fn staff_rules(
    family: Family,
    cfg: &Config,
    kube: &kube::Settings,
    staff: Option<&kube::Staff>,
) -> Vec<Vec<String>> {
    let Some(staff) = staff.filter(|_| kube.enabled) else {
        return Vec::new();
    };
    let port = staff.port.to_string();
    let mut rules = vec![rule(&["-i", "lo", "-j", "RETURN"])];
    for iface in kube::POD_INTERFACES {
        rules.push(rule(&["-i", iface, "-j", "RETURN"]));
    }
    if cfg.mesh_enabled() {
        rules.push(rule(&["-i", cfg.interface.name.as_str(), "-j", "RETURN"]));
    }
    for peer in kube
        .peers
        .iter()
        .filter(|p| source_family(p) == Some(family) && !kube.untrusted.contains(p))
    {
        rules.push(rule(&["-s", peer, "-j", "RETURN"]));
    }
    for source in staff
        .from
        .iter()
        .filter(|s| source_family(s) == Some(family))
    {
        rules.push(rule(&[
            "-s", source, "-p", "tcp", "--dport", &port, "-j", "RETURN",
        ]));
    }
    rules.push(rule(&[
        "-p",
        "tcp",
        "--dport",
        &port,
        "-m",
        "addrtype",
        "--dst-type",
        "LOCAL",
        "-m",
        "conntrack",
        "--ctstate",
        "NEW",
        "-j",
        "DROP",
    ]));
    rules
}

/// The chain in the `mangle` table, hooked first into `PREROUTING` in
/// each family, that keeps the host's own node metrics to the cluster's
/// VictoriaMetrics ([`metrics_rules`], #26).
pub const METRICS_CHAIN: &str = "UZ_METRICS";

/// What keeps the node metrics a host serves itself (on `port`, at its
/// address on the pod network) to the scrapers `from`, VictoriaMetrics'
/// pods, as rules for [`METRICS_CHAIN`]. `mangle PREROUTING` sees every
/// interface, the pods' too, which [`CHAIN`] lets in whole: so here
/// nothing goes on to the port but loopback and `from`, not the other
/// pods, nor the nodes, nor the mesh. A new connection to it from anywhere
/// else is dropped. With no scraper (VictoriaMetrics has no pod), nobody
/// gets in.
pub fn metrics_rules(family: Family, port: u16, from: &[String]) -> Vec<Vec<String>> {
    let port = port.to_string();
    let mut rules = vec![rule(&["-i", "lo", "-j", "RETURN"])];
    for source in from.iter().filter(|s| source_family(s) == Some(family)) {
        rules.push(rule(&[
            "-s", source, "-p", "tcp", "--dport", &port, "-j", "RETURN",
        ]));
    }
    rules.push(rule(&[
        "-p",
        "tcp",
        "--dport",
        &port,
        "-m",
        "addrtype",
        "--dst-type",
        "LOCAL",
        "-m",
        "conntrack",
        "--ctstate",
        "NEW",
        "-j",
        "DROP",
    ]));
    rules
}

/// Bring [`METRICS_CHAIN`] to `guard` (the port and the scrapers'
/// addresses) in both families, or take it away when there is nothing to
/// guard (`None`).
pub fn guard_metrics(guard: Option<(u16, &[String])>) -> Result<()> {
    for family in FAMILIES {
        let rules = guard
            .map(|(port, from)| metrics_rules(family, port, from))
            .unwrap_or_default();
        fill_mangle(family, METRICS_CHAIN, &rules)?;
    }
    Ok(())
}

/// The ports [`Settings::limits`] covers, as (`tcp`|`udp`, iptables port),
/// each once: [`EDGE_PORTS`], the `allow` entries open to anyone, the
/// ports the cluster publishes (`published`, as `"tcp:2222"`) and the
/// limits' own. Not the host's SSH port (`ssh_port`), which sshd guards
/// itself and the admins need however many sessions they open, unless the
/// limits name it.
pub fn limited_ports(
    settings: &Settings,
    ssh_port: u16,
    published: &[String],
) -> Result<Vec<(String, String)>> {
    let mut ports: Vec<(String, String)> = Vec::new();
    let ssh = ssh_port.to_string();
    let mut add = |spec: &str, named: bool| -> Result<()> {
        let allow = parse_allow(spec)?;
        if allow.source.is_some() || (!named && allow.proto == "tcp" && allow.port == ssh) {
            return Ok(());
        }
        let port = (allow.proto, allow.port);
        if !ports.contains(&port) {
            ports.push(port);
        }
        Ok(())
    };
    for spec in EDGE_PORTS {
        add(spec, false)?;
    }
    for spec in settings.allow.iter().chain(published) {
        add(spec, false)?;
    }
    for spec in &settings.limits.ports {
        add(spec, true)?;
    }
    Ok(ports)
}

/// What holds every address to [`Settings::limits`] on the public ports
/// ([`limited_ports`]), as rules for [`LIMIT_CHAIN`]. `mangle PREROUTING`
/// sees a connection before kube-proxy or ServiceLB send it on to a pod,
/// so the edge's ports are covered as well as what the host serves
/// itself. Only new connections to the host's own addresses (its Floating
/// IPs among them) are judged. What the host trusts goes on (`RETURN`):
/// loopback, the pods, the mesh's tunnel and the cluster's nodes but those
/// of an untrusted zone, whose workspaces are users like any other. For
/// each port, an address past `connections` open ones (TCP) or past `rate`
/// new ones a second, after a burst of `burst`, has its new ones dropped:
/// a client retries later, a loop is slowed down. An IPv6 address counts
/// by its /64, which one machine usually has whole. Empty when the limits
/// are off or there's nothing to limit.
pub fn limit_rules(
    family: Family,
    settings: &Settings,
    ssh_port: u16,
    cfg: &Config,
    kube: &kube::Settings,
    published: &[String],
) -> Result<Vec<Vec<String>>> {
    let limits = &settings.limits;
    let ports = limited_ports(settings, ssh_port, published)?;
    if !limits.enabled || ports.is_empty() {
        return Ok(Vec::new());
    }
    let mut rules = vec![rule(&["-i", "lo", "-j", "RETURN"])];
    if kube.enabled {
        for iface in kube::POD_INTERFACES {
            rules.push(rule(&["-i", iface, "-j", "RETURN"]));
        }
    }
    if cfg.mesh_enabled() {
        rules.push(rule(&["-i", cfg.interface.name.as_str(), "-j", "RETURN"]));
    }
    if kube.enabled {
        for peer in kube
            .peers
            .iter()
            .filter(|p| source_family(p) == Some(family) && !kube.untrusted.contains(p))
        {
            rules.push(rule(&["-s", peer, "-j", "RETURN"]));
        }
    }
    rules.push(rule(&[
        "-m",
        "conntrack",
        "!",
        "--ctstate",
        "NEW",
        "-j",
        "RETURN",
    ]));
    rules.push(rule(&[
        "-m",
        "addrtype",
        "!",
        "--dst-type",
        "LOCAL",
        "-j",
        "RETURN",
    ]));
    let (fam, mask) = match family {
        Family::V4 => ("4", "32"),
        Family::V6 => ("6", "64"),
    };
    let connections = limits.connections.to_string();
    let rate = format!("{}/sec", limits.rate);
    let burst = limits.burst.to_string();
    for (proto, port) in &ports {
        if proto == "tcp" {
            rules.push(rule(&[
                "-p",
                proto,
                "--dport",
                port,
                "-m",
                "connlimit",
                "--connlimit-above",
                &connections,
                "--connlimit-mask",
                mask,
                "-j",
                "DROP",
            ]));
        }
        // At most 15 characters: "uz6u65000-65535".
        let name = format!("uz{fam}{}{}", &proto[..1], port.replace(':', "-"));
        rules.push(rule(&[
            "-p",
            proto,
            "--dport",
            port,
            "-m",
            "hashlimit",
            "--hashlimit-above",
            &rate,
            "--hashlimit-burst",
            &burst,
            "--hashlimit-mode",
            "srcip",
            "--hashlimit-srcmask",
            mask,
            "--hashlimit-name",
            &name,
            "-j",
            "DROP",
        ]));
    }
    Ok(rules)
}

/// The port to keep open for SSH: the setting, or what `sshd -T` reports,
/// or 22 as a last resort.
pub fn ssh_port(settings: &Settings) -> u16 {
    settings.ssh_port.or_else(detect_ssh_port).unwrap_or(22)
}

fn detect_ssh_port() -> Option<u16> {
    let out = Command::new("sshd").arg("-T").output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| {
            let line = line.trim();
            let value = line
                .strip_prefix("port ")
                .or_else(|| line.strip_prefix("Port "))?;
            value.trim().parse().ok()
        })
}

/// Make sure both families' tools are there to apply with.
pub fn prepare() -> Result<()> {
    crate::daemon::host::ensure_tools(&[("iptables", "iptables"), ("ip6tables", "iptables")])
}

/// Put a delivered policy in place on this host ([`SETTINGS_PATH`]),
/// reports whether anything changed. The daemon picks it up on reload.
pub fn accept(settings: &Settings) -> Result<bool> {
    let body = settings.encode()?;
    crate::daemon::host::put(SETTINGS_PATH, body.as_bytes(), 0o644)
}

/// Bring [`CHAIN`] to match `settings` in both families: create and hook
/// it if needed, flush it, then append the policy's rules; the same for
/// the `mangle` chains that go with it ([`NODEPORT_CHAIN`],
/// [`LIMIT_CHAIN`], [`STAFF_CHAIN`]). `published` are the ports the
/// cluster publishes (`"tcp:2222"`), which the limits cover too; `staff`
/// the staff port, on the edge. Safe to call repeatedly.
pub fn apply(
    settings: &Settings,
    ssh_port: u16,
    cfg: &Config,
    kube: &kube::Settings,
    published: &[String],
    staff: Option<&kube::Staff>,
) -> Result<()> {
    for family in FAMILIES {
        apply_family(family, settings, ssh_port, cfg, kube, published, staff)?;
    }
    Ok(())
}

fn apply_family(
    family: Family,
    settings: &Settings,
    ssh_port: u16,
    cfg: &Config,
    kube: &kube::Settings,
    published: &[String],
    staff: Option<&kube::Staff>,
) -> Result<()> {
    let rules = inbound_rules(family, settings, ssh_port, cfg, kube)?;

    ensure_chain(family)?;
    run(family, &["-F", CHAIN]).with_ctx(|| format!("flush {} {CHAIN}", family.command()))?;
    for r in &rules {
        let argv = append_args(r);
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        run(family, &refs).with_ctx(|| format!("add rule: {}", r.join(" ")))?;
    }

    let nodeports = nodeport_rules(family, settings, cfg, kube)?;
    fill_mangle(family, NODEPORT_CHAIN, &nodeports)?;
    let limits = limit_rules(family, settings, ssh_port, cfg, kube, published)?;
    fill_mangle(family, LIMIT_CHAIN, &limits)?;
    fill_mangle(family, STAFF_CHAIN, &staff_rules(family, cfg, kube, staff))
}

/// Make `chain` in the `mangle` table hold `rules`, hooked first into
/// `PREROUTING`; with no rules, take it away.
fn fill_mangle(family: Family, chain: &str, rules: &[Vec<String>]) -> Result<()> {
    if rules.is_empty() {
        unguard(family, chain, "PREROUTING");
        return Ok(());
    }
    let t = ["-t", "mangle"];
    if !probe(family, &[&t[..], &["-n", "-L", chain]].concat()) {
        run(family, &[&t[..], &["-N", chain]].concat())
            .with_ctx(|| format!("create chain mangle {chain}"))?;
    }
    if !probe(
        family,
        &[&t[..], &["-C", "PREROUTING", "-j", chain]].concat(),
    ) {
        run(
            family,
            &[&t[..], &["-I", "PREROUTING", "1", "-j", chain]].concat(),
        )
        .with_ctx(|| format!("hook {chain} into mangle PREROUTING"))?;
    }
    run(family, &[&t[..], &["-F", chain]].concat()).with_ctx(|| format!("flush mangle {chain}"))?;
    for r in rules {
        let mut argv = vec!["-t", "mangle", "-A", chain];
        argv.extend(r.iter().map(String::as_str));
        run(family, &argv).with_ctx(|| format!("add rule: {}", r.join(" ")))?;
    }
    Ok(())
}

/// Remove [`CHAIN`] and its jump in both families, leaving the host's
/// firewall as it was. A no-op when nothing was ever applied.
pub fn flush() -> Result<()> {
    for family in FAMILIES {
        while probe(family, &["-C", "INPUT", "-j", CHAIN]) {
            let _ = run(family, &["-D", "INPUT", "-j", CHAIN]);
        }
        let _ = run(family, &["-F", CHAIN]);
        let _ = run(family, &["-X", CHAIN]);
        unguard(family, NODEPORT_CHAIN, "PREROUTING");
        unguard(family, LIMIT_CHAIN, "PREROUTING");
        unguard(family, STAFF_CHAIN, "PREROUTING");
    }
    Ok(())
}

/// The `mangle` chains of the pod guard ([`kube::pod_guard_rules`]), and
/// the built-in chain each is hooked into, first.
pub const POD_GUARD: [(&str, &str); 2] = [
    ("UZ_PODS_LOCAL", "PREROUTING"),
    ("UZ_PODS_FORWARD", "FORWARD"),
];

/// Bring the pod guard to match `kube` in both families: its chains made,
/// hooked first and filled, or taken away when there is nothing to guard.
/// It goes with k3s, not with the inbound policy: it is in force while the
/// host is in a cluster with untrusted zones, firewall on or off.
pub fn guard_pods(kube: &kube::Settings) -> Result<usize> {
    let mut count = 0;
    for family in FAMILIES {
        let guard = kube::pod_guard_rules(kube, family == Family::V4);
        let empty = guard.local.is_empty() && guard.forward.is_empty();
        for ((chain, hook), rules) in POD_GUARD.iter().zip([&guard.local, &guard.forward]) {
            if empty {
                unguard(family, chain, hook);
                continue;
            }
            let t = ["-t", "mangle"];
            if !probe(family, &[&t[..], &["-n", "-L", chain]].concat()) {
                run(family, &[&t[..], &["-N", chain]].concat())
                    .with_ctx(|| format!("create chain mangle {chain}"))?;
            }
            if !probe(family, &[&t[..], &["-C", hook, "-j", chain]].concat()) {
                run(family, &[&t[..], &["-I", hook, "1", "-j", chain]].concat())
                    .with_ctx(|| format!("hook {chain} into mangle {hook}"))?;
            }
            run(family, &[&t[..], &["-F", chain]].concat())
                .with_ctx(|| format!("flush mangle {chain}"))?;
            for r in rules {
                let mut argv = vec!["-t", "mangle", "-A", chain];
                argv.extend(r.iter().map(String::as_str));
                run(family, &argv).with_ctx(|| format!("add rule: {}", r.join(" ")))?;
                count += 1;
            }
        }
    }
    Ok(count)
}

/// Take a pod guard chain and its hook away; a no-op when there is none.
fn unguard(family: Family, chain: &str, hook: &str) {
    while probe(family, &["-t", "mangle", "-C", hook, "-j", chain]) {
        let _ = run(family, &["-t", "mangle", "-D", hook, "-j", chain]);
    }
    if probe(family, &["-t", "mangle", "-n", "-L", chain]) {
        let _ = run(family, &["-t", "mangle", "-F", chain]);
        let _ = run(family, &["-t", "mangle", "-X", chain]);
    }
}

/// [`CHAIN`] (and [`LIMIT_CHAIN`], [`STAFF_CHAIN`], [`METRICS_CHAIN`]) as
/// text for both families, for `uz net firewall status`.
pub fn ruleset() -> Result<String> {
    let mut out = String::new();
    for family in FAMILIES {
        if let Ok(o) = Command::new(family.command()).args(["-S", CHAIN]).output()
            && o.status.success()
        {
            out.push_str(&format!("# {}\n", family.command()));
            out.push_str(&String::from_utf8_lossy(&o.stdout));
            out.push('\n');
        }
        for chain in [LIMIT_CHAIN, STAFF_CHAIN, METRICS_CHAIN] {
            if let Ok(o) = Command::new(family.command())
                .args(["-t", "mangle", "-S", chain])
                .output()
                && o.status.success()
            {
                out.push_str(&format!("# {} -t mangle\n", family.command()));
                out.push_str(&String::from_utf8_lossy(&o.stdout));
                out.push('\n');
            }
        }
    }
    if out.is_empty() {
        bail!("no {CHAIN} chain (the firewall is not applied)");
    }
    Ok(out)
}

fn ensure_chain(family: Family) -> Result<()> {
    if !probe(family, &["-n", "-L", CHAIN]) {
        run(family, &["-N", CHAIN]).with_ctx(|| format!("create chain {CHAIN}"))?;
    }
    if !probe(family, &["-C", "INPUT", "-j", CHAIN]) {
        run(family, &["-I", "INPUT", "1", "-j", CHAIN])
            .with_ctx(|| format!("hook {CHAIN} into INPUT"))?;
    }
    Ok(())
}

/// A policy rule as the full command arguments that append it to
/// [`CHAIN`].
fn append_args(rule: &[String]) -> Vec<String> {
    let mut argv = vec!["-A".to_string(), CHAIN.to_string()];
    argv.extend(rule.iter().cloned());
    argv
}

fn run(family: Family, args: &[&str]) -> Result<()> {
    crate::wg::run(family.command(), args)
}

/// Whether a rule tool invocation succeeds, without its output.
fn probe(family: Family, args: &[&str]) -> bool {
    Command::new(family.command())
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Interface;

    fn mesh_config() -> Config {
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

    fn joined(rules: &[Vec<String>]) -> Vec<String> {
        rules.iter().map(|r| r.join(" ")).collect()
    }

    #[test]
    fn a_missing_settings_file_means_default_deny() {
        let settings = Settings::default();
        assert!(settings.enabled);
        assert!(settings.allow.is_empty());
    }

    #[test]
    fn a_rule_parses_proto_port_and_source() {
        let a = parse_allow("tcp:443").unwrap();
        assert_eq!(a.proto, "tcp");
        assert_eq!(a.port, "443");
        assert_eq!(a.source, None);
        assert_eq!(a.family(), None);

        let a = parse_allow("UDP:8000-8100:10.0.0.0/8").unwrap();
        assert_eq!(a.proto, "udp");
        assert_eq!(a.port, "8000:8100");
        assert_eq!(a.source.as_deref(), Some("10.0.0.0/8"));
        assert_eq!(a.family(), Some(Family::V4));

        assert_eq!(parse_allow("tcp:443:*").unwrap().source, None);
        assert_eq!(
            parse_allow("tcp:443:2001:db8::/32").unwrap().family(),
            Some(Family::V6)
        );
    }

    #[test]
    fn bad_rules_are_refused() {
        for spec in [
            "",
            "sctp:443",
            "tcp:notaport",
            "tcp:0",
            "tcp:9000-8000",
            "tcp:443:not-an-address",
            "tcp:1:2:3:4",
        ] {
            assert!(parse_allow(spec).is_err(), "{spec:?} was accepted");
        }
    }

    #[test]
    fn a_rule_is_appended_to_the_chain() {
        let argv = append_args(&rule(&["-i", "lo", "-j", "ACCEPT"]));
        assert_eq!(argv.join(" "), "-A UZ_FIREWALL -i lo -j ACCEPT");
    }

    #[test]
    fn the_ipv4_policy_keeps_ssh_mesh_and_loopback_and_drops_the_rest() {
        let mut settings = Settings::default();
        settings.allow.push("tcp:443".into());
        settings.allow.push("udp:53:10.0.0.0/8".into());

        let rules = joined(
            &inbound_rules(
                Family::V4,
                &settings,
                2657,
                &mesh_config(),
                &kube::Settings::default(),
            )
            .unwrap(),
        );

        assert!(rules[0].contains("-i lo"), "{rules:?}");
        assert!(
            rules
                .iter()
                .any(|r| r.contains("--ctstate ESTABLISHED,RELATED"))
        );
        assert!(rules.iter().any(|r| r.contains("--dport 51820")));
        assert!(rules.iter().any(|r| r == "-i wg-uz -j ACCEPT"));
        assert!(rules.iter().any(|r| r.contains("--dport 2657")));
        assert!(
            rules
                .iter()
                .any(|r| r.contains("--dport 443") && r.contains("-j ACCEPT"))
        );
        assert!(
            rules
                .iter()
                .any(|r| r.contains("--dport 53") && r.contains("-s 10.0.0.0/8"))
        );
        assert_eq!(rules.last().unwrap(), "-j DROP");
    }

    #[test]
    fn the_ipv6_policy_uses_icmpv6_and_skips_ipv4_only_rules() {
        let mut settings = Settings::default();
        settings.allow.push("tcp:443".into());
        settings.allow.push("tcp:8080:10.0.0.0/8".into());
        settings.allow.push("tcp:8443:2001:db8::/32".into());

        let rules = joined(
            &inbound_rules(
                Family::V6,
                &settings,
                22,
                &Config::default(),
                &kube::Settings::default(),
            )
            .unwrap(),
        );

        assert!(
            rules.iter().any(|r| r.contains("-p ipv6-icmp")),
            "{rules:?}"
        );
        assert!(rules.iter().any(|r| r.contains("--sport 547")));
        assert!(rules.iter().any(|r| r.contains("--dport 22")));
        // Source-less rule applies to both families.
        assert!(rules.iter().any(|r| r.contains("--dport 443")));
        // An IPv4 source only exists in the IPv4 policy.
        assert!(
            !rules.iter().any(|r| r.contains("--dport 8080")),
            "{rules:?}"
        );
        // An IPv6 source exists here.
        assert!(
            rules
                .iter()
                .any(|r| r.contains("--dport 8443") && r.contains("-s 2001:db8::/32"))
        );
        assert_eq!(rules.last().unwrap(), "-j DROP");
    }

    #[test]
    fn a_host_without_the_mesh_only_opens_ssh() {
        let rules = joined(
            &inbound_rules(
                Family::V4,
                &Settings::default(),
                22,
                &Config::default(),
                &kube::Settings::default(),
            )
            .unwrap(),
        );
        assert!(!rules.iter().any(|r| r.contains("51820")), "{rules:?}");
        assert!(!rules.iter().any(|r| r.contains("wg-uz")), "{rules:?}");
        assert!(rules.iter().any(|r| r.contains("--dport 22")));
        assert!(rules.iter().any(|r| r.contains("--sport 67")));
    }

    #[test]
    fn ssh_from_only_lets_its_sources_reach_ssh() {
        let settings = Settings {
            ssh_from: Some(vec!["198.51.100.9".into(), "2001:db8::/32".into()]),
            ..Settings::default()
        };
        let rules_for = |family| {
            joined(
                &inbound_rules(
                    family,
                    &settings,
                    22,
                    &Config::default(),
                    &kube::Settings::default(),
                )
                .unwrap(),
            )
        };
        let v4 = rules_for(Family::V4);
        assert!(v4.contains(&"-s 198.51.100.9 -p tcp --dport 22 -j ACCEPT".to_string()));
        assert!(
            !v4.contains(&"-p tcp --dport 22 -j ACCEPT".to_string()),
            "{v4:?}"
        );
        assert!(!v4.iter().any(|r| r.contains("2001:db8")), "{v4:?}");
        let v6 = rules_for(Family::V6);
        assert!(v6.contains(&"-s 2001:db8::/32 -p tcp --dport 22 -j ACCEPT".to_string()));

        let bad = Settings {
            ssh_from: Some(vec!["home".into()]),
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn behind_a_bastion_only_the_bastion_reaches_ssh() {
        let settings = Settings {
            ssh_from: Some(vec!["198.51.100.9".into()]),
            ssh_via: vec!["203.0.113.1".into()],
            ..Settings::default()
        };
        let v4 = joined(
            &inbound_rules(
                Family::V4,
                &settings,
                22,
                &Config::default(),
                &kube::Settings::default(),
            )
            .unwrap(),
        );
        let ssh: Vec<&String> = v4.iter().filter(|r| r.contains("--dport 22")).collect();
        assert_eq!(
            ssh,
            ["-s 203.0.113.1 -p tcp --dport 22 -j ACCEPT"],
            "{v4:?}"
        );

        let back = Settings::parse(&settings.encode().unwrap()).unwrap();
        assert_eq!(back.ssh_via, settings.ssh_via);
        let bad = Settings {
            ssh_via: vec!["bastion".into()],
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn a_kubernetes_controller_keeps_its_api_open_before_the_drop() {
        let kube = kube::Settings {
            enabled: true,
            ..kube::Settings::default()
        };
        let rules = joined(
            &inbound_rules(
                Family::V4,
                &Settings::default(),
                22,
                &Config::default(),
                &kube,
            )
            .unwrap(),
        );
        assert!(
            rules.iter().any(|r| r.contains("--dport 6443")),
            "{rules:?}"
        );
        assert!(rules.iter().any(|r| r == "-i cni0 -j ACCEPT"), "{rules:?}");
        assert_eq!(rules.last().unwrap(), "-j DROP");
    }

    #[test]
    fn settings_round_trip_through_toml() {
        let mut settings = Settings {
            ssh_port: Some(2657),
            ..Settings::default()
        };
        settings.allow.push("tcp:443".into());

        let text = settings.encode().unwrap();
        let back = Settings::parse(&text).unwrap();
        assert!(back.enabled);
        assert_eq!(back.ssh_port, Some(2657));
        assert_eq!(back.allow, vec!["tcp:443".to_string()]);
    }

    #[test]
    fn dns_names_are_told_from_addresses() {
        for name in ["home.example.com", "xkeaf58.glddns.com", "a-b.example.org."] {
            assert!(is_name(name), "{name}");
        }
        for not in [
            "",
            "home",
            "10.0.0.1",
            "-a.example.com",
            "a..b",
            "a_b.example.com",
        ] {
            assert!(!is_name(not), "{not}");
        }
    }

    #[test]
    fn wg_from_limits_the_mesh_port_to_its_sources_and_the_members() {
        let mut cfg = mesh_config();
        cfg.peers.push(crate::config::Peer {
            name: "cp-1".into(),
            endpoint: "203.0.113.7:51820".into(),
            ..Default::default()
        });
        cfg.peers.push(crate::config::Peer {
            name: "laptop".into(),
            ..Default::default()
        });
        let settings = Settings {
            wg_from: Some(vec![
                "home.example.com".into(),
                "198.51.100.0/24".into(),
                "gone.example.com".into(),
            ]),
            ..Settings::default()
        };
        settings.validate().unwrap();
        assert_eq!(
            settings.names(&cfg),
            ["gone.example.com", "home.example.com"]
        );
        let concrete = settings.concrete(&cfg, |name| match name {
            "home.example.com" => vec!["192.0.2.10".into(), "2001:db8::10".into()],
            _ => Vec::new(),
        });
        let v4 = joined(
            &inbound_rules(Family::V4, &concrete, 22, &cfg, &kube::Settings::default()).unwrap(),
        );
        let wg: Vec<&String> = v4.iter().filter(|r| r.contains("--dport 51820")).collect();
        assert_eq!(
            wg,
            [
                "-s 192.0.2.10 -p udp --dport 51820 -j ACCEPT",
                "-s 198.51.100.0/24 -p udp --dport 51820 -j ACCEPT",
                "-s 203.0.113.7 -p udp --dport 51820 -j ACCEPT",
            ],
            "{v4:?}"
        );
        // The tunnel itself stays open: the members are in already.
        assert!(v4.iter().any(|r| r == "-i wg-uz -j ACCEPT"));
        let v6 = joined(
            &inbound_rules(Family::V6, &concrete, 22, &cfg, &kube::Settings::default()).unwrap(),
        );
        let wg: Vec<&String> = v6.iter().filter(|r| r.contains("--dport 51820")).collect();
        assert_eq!(wg, ["-s 2001:db8::10 -p udp --dport 51820 -j ACCEPT"]);

        // Without wg_from, anyone, and the members aren't added.
        let open = Settings::default().concrete(&cfg, |_| Vec::new());
        assert_eq!(open.wg_from, None);
        let v4 = joined(
            &inbound_rules(Family::V4, &open, 22, &cfg, &kube::Settings::default()).unwrap(),
        );
        assert!(v4.contains(&"-p udp --dport 51820 -j ACCEPT".to_string()));
    }

    #[test]
    fn keep_on_stop_is_off_by_default_and_written_only_when_on() {
        let default = Settings::default();
        assert!(!default.kept_on_stop());
        assert!(!default.encode().unwrap().contains("keep_on_stop"));
        let kept = Settings {
            keep_on_stop: true,
            ..Settings::default()
        };
        let body = kept.encode().unwrap();
        assert!(body.contains("keep_on_stop = true"), "{body}");
        assert!(Settings::parse(&body).unwrap().kept_on_stop());
        // An open host has nothing to keep.
        let off = Settings {
            enabled: false,
            ..kept
        };
        assert!(!off.kept_on_stop());
        // A file that can't be read (here a directory) leaves what it
        // said last; a missing one is the default, which doesn't keep.
        assert!(Settings::keep_on_stop_at("/", true));
        assert!(!Settings::keep_on_stop_at("/", false));
        assert!(!Settings::keep_on_stop_at(
            "/nonexistent/firewall.toml",
            true
        ));
    }

    #[test]
    fn ssh_from_takes_names_too() {
        let settings = Settings {
            ssh_from: Some(vec!["home.example.com".into(), "198.51.100.9".into()]),
            ..Settings::default()
        };
        settings.validate().unwrap();
        let concrete = settings.concrete(&Config::default(), |_| vec!["192.0.2.10".into()]);
        assert_eq!(concrete.ssh_from.unwrap(), ["192.0.2.10", "198.51.100.9"]);
        let bad = Settings {
            wg_from: Some(vec!["not an address".into()]),
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn every_public_port_is_limited_per_address() {
        let kube = kube::Settings {
            enabled: true,
            agent: true,
            peers: vec!["198.51.100.1".into(), "198.51.100.2".into()],
            untrusted: vec!["198.51.100.2".into()],
            ..kube::Settings::default()
        };
        let settings = Settings {
            allow: vec![
                "tcp:8443".into(),
                "tcp:9000:10.0.0.0/8".into(),
                "tcp:22".into(),
            ],
            ..Settings::default()
        };
        let published = vec!["tcp:2222".to_string(), "tcp:443".to_string()];
        let ports = limited_ports(&settings, 22, &published).unwrap();
        let ports: Vec<String> = ports.iter().map(|(p, n)| format!("{p}:{n}")).collect();
        assert_eq!(
            ports,
            [
                "tcp:80", "tcp:443", "tcp:25", "tcp:465", "tcp:587", "tcp:993", "tcp:995",
                "tcp:53", "udp:53", "tcp:8443", "tcp:2222",
            ]
        );

        let v4 = joined(
            &limit_rules(Family::V4, &settings, 22, &mesh_config(), &kube, &published).unwrap(),
        );
        // The trusted go on first; the untrusted node is limited.
        assert_eq!(
            v4[..8],
            [
                "-i lo -j RETURN",
                "-i cni0 -j RETURN",
                "-i flannel.1 -j RETURN",
                "-i flannel-wg -j RETURN",
                "-i wg-uz -j RETURN",
                "-s 198.51.100.1 -j RETURN",
                "-m conntrack ! --ctstate NEW -j RETURN",
                "-m addrtype ! --dst-type LOCAL -j RETURN",
            ]
        );
        assert!(!v4.iter().any(|r| r.contains("198.51.100.2")), "{v4:?}");
        assert!(v4.contains(
            &"-p tcp --dport 443 -m connlimit --connlimit-above 128 --connlimit-mask 32 -j DROP"
                .to_string()
        ));
        assert!(
            v4.contains(
                &"-p tcp --dport 2222 -m hashlimit --hashlimit-above 32/sec --hashlimit-burst 128 \
              --hashlimit-mode srcip --hashlimit-srcmask 32 --hashlimit-name uz4t2222 -j DROP"
                    .to_string()
            )
        );
        // UDP has no connections to count, only a rate.
        assert!(
            !v4.iter()
                .any(|r| r.contains("-p udp") && r.contains("connlimit"))
        );
        assert!(
            v4.iter()
                .any(|r| r.contains("-p udp --dport 53 -m hashlimit"))
        );
        // Not the host's SSH, even when allowed, nor what only some may reach.
        assert!(!v4.iter().any(|r| r.contains("--dport 22 ")), "{v4:?}");
        assert!(!v4.iter().any(|r| r.contains("--dport 9000")), "{v4:?}");
        for r in v4.iter().filter(|r| r.contains("hashlimit-name")) {
            let name = r.split("--hashlimit-name ").nth(1).unwrap();
            assert!(name.split(' ').next().unwrap().len() <= 15, "{r}");
        }

        // IPv6 counts an address by its /64.
        let v6 = joined(
            &limit_rules(Family::V6, &settings, 22, &Config::default(), &kube, &[]).unwrap(),
        );
        assert!(
            v6.contains(
                &"-p tcp --dport 80 -m connlimit --connlimit-above 128 --connlimit-mask 64 -j DROP"
                    .to_string()
            )
        );
        assert!(!v6.iter().any(|r| r.contains("198.51.100")), "{v6:?}");

        // Named, the SSH port is limited too; off, nothing is.
        let mut named = settings.clone();
        named.limits.ports.push("tcp:22".into());
        let v4 =
            joined(&limit_rules(Family::V4, &named, 22, &Config::default(), &kube, &[]).unwrap());
        assert!(v4.iter().any(|r| r.contains("--dport 22 ")), "{v4:?}");
        named.limits.enabled = false;
        assert!(
            limit_rules(Family::V4, &named, 22, &Config::default(), &kube, &[])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn limits_are_kept_only_when_changed_and_checked() {
        let default = Settings::default();
        assert!(!default.encode().unwrap().contains("limits"));
        let mut changed = Settings::default();
        changed.limits.connections = 64;
        changed.limits.ports.push("tcp:2222".into());
        let body = changed.encode().unwrap();
        let back = Settings::parse(&body).unwrap();
        assert_eq!(back.limits.connections, 64);
        assert_eq!(back.limits.rate, Limits::default().rate);
        assert_eq!(back.limits.ports, ["tcp:2222"]);
        // A partial table takes the defaults for the rest.
        let partial = Settings::parse("[limits]\nrate = 10\n").unwrap();
        assert_eq!(partial.limits.rate, 10);
        assert_eq!(partial.limits.connections, 128);
        assert!(partial.limits.enabled);
        for bad in [
            "[limits]\nrate = 0\n",
            "[limits]\nburst = 20000\n",
            "[limits]\nports = [\"tcp:443:10.0.0.0/8\"]\n",
            "[limits]\nports = [\"icmp:1\"]\n",
        ] {
            assert!(Settings::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_hosts_metrics_take_victoria_metrics_only() {
        let from = vec!["10.42.3.17".to_string(), "fd00:42::17".to_string()];
        let v4 = joined(&metrics_rules(Family::V4, 9110, &from));
        assert_eq!(
            v4,
            [
                "-i lo -j RETURN",
                "-s 10.42.3.17 -p tcp --dport 9110 -j RETURN",
                "-p tcp --dport 9110 -m addrtype --dst-type LOCAL \
                 -m conntrack --ctstate NEW -j DROP",
            ]
        );
        // Not the pods as such: VictoriaMetrics' alone.
        assert!(
            !v4.iter()
                .any(|r| r.contains("cni0") || r.contains("flannel"))
        );
        let v6 = joined(&metrics_rules(Family::V6, 9110, &from));
        assert_eq!(v6[1], "-s fd00:42::17 -p tcp --dport 9110 -j RETURN");
        // No scraper yet: nobody.
        let none = joined(&metrics_rules(Family::V4, 9110, &[]));
        assert_eq!(none.len(), 2);
        assert!(none[1].ends_with("-j DROP"));
    }

    #[test]
    fn the_edges_staff_port_takes_the_bastions_and_the_cluster_only() {
        let kube = kube::Settings {
            enabled: true,
            agent: true,
            peers: vec![
                "198.51.100.1".into(),
                "198.51.100.2".into(),
                "2001:db8::1".into(),
            ],
            untrusted: vec!["198.51.100.2".into()],
            ..kube::Settings::default()
        };
        let staff = kube::Staff {
            port: 8443,
            from: vec!["145.225.74.129".into(), "2001:db8:b::1".into()],
        };
        let v4 = joined(&staff_rules(
            Family::V4,
            &mesh_config(),
            &kube,
            Some(&staff),
        ));
        assert_eq!(
            v4,
            [
                "-i lo -j RETURN",
                "-i cni0 -j RETURN",
                "-i flannel.1 -j RETURN",
                "-i flannel-wg -j RETURN",
                "-i wg-uz -j RETURN",
                "-s 198.51.100.1 -j RETURN",
                "-s 145.225.74.129 -p tcp --dport 8443 -j RETURN",
                "-p tcp --dport 8443 -m addrtype --dst-type LOCAL \
                 -m conntrack --ctstate NEW -j DROP",
            ]
        );
        let v6 = joined(&staff_rules(
            Family::V6,
            &Config::default(),
            &kube,
            Some(&staff),
        ));
        assert!(
            v6.contains(&"-s 2001:db8::1 -j RETURN".to_string()),
            "{v6:?}"
        );
        assert!(
            v6.contains(&"-s 2001:db8:b::1 -p tcp --dport 8443 -j RETURN".to_string()),
            "{v6:?}"
        );
        assert!(!v6.iter().any(|r| r.contains("145.225.74.129")), "{v6:?}");
        assert!(v6.last().unwrap().ends_with("-j DROP"));

        // No bastion: the cluster only.
        let alone = kube::Staff {
            port: 8443,
            from: Vec::new(),
        };
        let v4 = joined(&staff_rules(
            Family::V4,
            &Config::default(),
            &kube,
            Some(&alone),
        ));
        assert!(
            !v4.iter().any(|r| r.contains("--dport 8443 -j RETURN")),
            "{v4:?}"
        );
        assert!(v4.last().unwrap().ends_with("-j DROP"));

        // Not the edge, or no node: nothing.
        assert!(staff_rules(Family::V4, &Config::default(), &kube, None).is_empty());
        let off = kube::Settings::default();
        assert!(staff_rules(Family::V4, &Config::default(), &off, Some(&staff)).is_empty());
    }

    #[test]
    fn a_nodes_nodeports_take_the_cluster_only() {
        let kube = kube::Settings {
            enabled: true,
            agent: true,
            peers: vec![
                "198.51.100.1".into(),
                "198.51.100.2".into(),
                "2001:db8::1".into(),
            ],
            untrusted: vec!["198.51.100.2".into()],
            ..kube::Settings::default()
        };
        let settings = Settings {
            allow: vec!["tcp:30080".into(), "udp:31000:2001:db8::/32".into()],
            ..Settings::default()
        };
        let v4 = joined(&nodeport_rules(Family::V4, &settings, &mesh_config(), &kube).unwrap());
        assert_eq!(
            v4,
            [
                "-i lo -j RETURN",
                "-i cni0 -j RETURN",
                "-i flannel.1 -j RETURN",
                "-i flannel-wg -j RETURN",
                "-i wg-uz -j RETURN",
                "-s 198.51.100.1 -j RETURN",
                "-p tcp --dport 30080 -j RETURN",
                "-p tcp --dport 30000:32767 -m addrtype --dst-type LOCAL \
                 -m conntrack --ctstate NEW -j DROP",
                "-p udp --dport 30000:32767 -m addrtype --dst-type LOCAL \
                 -m conntrack --ctstate NEW -j DROP",
            ]
        );
        let v6 = joined(&nodeport_rules(Family::V6, &settings, &Config::default(), &kube).unwrap());
        assert!(
            v6.contains(&"-s 2001:db8::1 -j RETURN".to_string()),
            "{v6:?}"
        );
        assert!(
            v6.contains(&"-p udp --dport 31000 -s 2001:db8::/32 -j RETURN".to_string()),
            "{v6:?}"
        );
        assert!(!v6.iter().any(|r| r.contains("wg-uz")), "{v6:?}");
        assert!(v6.last().unwrap().ends_with("-j DROP"));

        let off = kube::Settings::default();
        assert!(
            nodeport_rules(Family::V4, &settings, &Config::default(), &off)
                .unwrap()
                .is_empty()
        );
    }
}
