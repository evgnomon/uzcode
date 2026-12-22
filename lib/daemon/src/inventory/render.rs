// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Derives one host's config.toml from the whole topology. Nothing here
//! is decided per host: the address and key were recorded by
//! `uz net mesh add`, and every other mesh member becomes a `[[peer]]`,
//! so the two sides of a link are always built from the same facts.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::Deserialize;

use crate::config::{Config, Gateway, Interface, Peer, Service, parse_gateway};
use crate::error::{Context, Result};
use crate::inventory::{Host, Inventory};

/// Fallbacks for the mesh-wide inputs an inventory may leave out.
const DEFAULT_INTERFACE: &str = "wg-uz";
const DEFAULT_LISTEN_PORT: i64 = 51820;
const DEFAULT_KEEPALIVE: i64 = 25;

/// One entry of `uzcode_services` in host_vars, as written by hand. A
/// forward names the mesh member it targets (`peer`), and that is
/// resolved to its address here, so no address is ever repeated by hand;
/// `client_address` is for pointing somewhere outside the mesh.
#[derive(Debug, Deserialize)]
struct ServiceVars {
    name: String,
    #[serde(default)]
    protocol: String,
    local_port: i64,
    #[serde(default)]
    remote_bind: String,
    #[serde(default)]
    peer: String,
    #[serde(default)]
    client_address: String,
}

impl Inventory {
    /// The hosts with the mesh on - the ones that peer with each other.
    pub fn members(&self) -> impl Iterator<Item = &Host> {
        self.hosts.iter().filter(|h| h.mesh_enabled)
    }

    /// The WireGuard port every member listens on.
    pub fn listen_port(&self) -> i64 {
        match self.settings.listen_port {
            0 => DEFAULT_LISTEN_PORT,
            p => p,
        }
    }

    /// Refuse a topology in which two members claim the same tunnel
    /// address - the clash this whole arrangement exists to prevent, and
    /// one a hand-edited host_vars file could still introduce.
    pub fn check_addresses(&self) -> Result<()> {
        let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
        for h in self.members() {
            if let Some(other) = seen.insert(&h.address, &h.name) {
                bail!(
                    "{other} and {} both claim the tunnel address {}; fix host_vars before \
                     installing",
                    h.name,
                    h.address
                );
            }
        }
        Ok(())
    }

    /// The config.toml for mesh member `name`: its own interface, a
    /// `[[peer]]` for every other member, and its services.
    pub fn config_for(&self, name: &str) -> Result<Config> {
        let host = self
            .host(name)
            .ok_or_else(|| err!("{name} is not in the inventory"))?;
        if host.address.is_empty() || host.public_key.is_empty() {
            bail!(
                "{name} has no uzcode_address/uzcode_public_key. Hosts join the mesh with \
                 `uz net mesh add {name}`, which allocates the address and mints the keypair - \
                 don't write host_vars by hand."
            );
        }

        let keepalive = self
            .settings
            .persistent_keepalive
            .unwrap_or(DEFAULT_KEEPALIVE);
        let interface = match self.settings.interface.as_str() {
            "" => DEFAULT_INTERFACE,
            s => s,
        };

        let mut cfg = Config {
            interface: Interface {
                name: interface.to_string(),
                address: format!("{}/{}", host.address, self.prefix()?),
                listen_port: self.listen_port(),
                mtu: self.settings.mtu.max(0),
            },
            ..Config::default()
        };

        // Only a peer that publishes an endpoint can be dialled; towards
        // those, and only those, this host keeps its NAT mapping alive.
        // A bastion's destinations are routed through it, so they are
        // among the addresses its tunnel carries.
        self.check_gateways()?;
        for peer in self.members().filter(|p| p.name != name) {
            let dials = !peer.endpoint.is_empty();
            let mut allowed_ips = vec![format!("{}/32", peer.address)];
            for g in gateways_of(peer)? {
                if !allowed_ips.contains(&g.cidr()) {
                    allowed_ips.push(g.cidr());
                }
            }
            cfg.peers.push(Peer {
                name: peer.name.clone(),
                public_key: peer.public_key.clone(),
                endpoint: peer.endpoint.clone(),
                allowed_ips,
                persistent_keepalive: if dials { keepalive } else { 0 },
                gateway: peer.gateway.clone(),
                ..Peer::default()
            });
        }
        cfg.gateway = host.gateway.clone();
        if !cfg.gateway.is_empty() {
            // What it passes on leaves from the address the allow-lists
            // name it by; one that can't be told leaves the usual way.
            cfg.gateway_source = bastion_address(host).unwrap_or_default();
        }

        for (i, value) in host.services.iter().enumerate() {
            let svc: ServiceVars = serde_yaml::from_value(value.clone())
                .with_ctx(|| format!("{name}: uzcode_services[{i}]"))?;
            cfg.services.push(self.service(name, svc)?);
        }

        cfg.validate().ctx(name)?;
        Ok(cfg)
    }

    /// Refuse gateways WireGuard can't route: one destination behind two
    /// bastions, or a destination that is a member's own endpoint (its
    /// tunnel would be routed into itself).
    pub fn check_gateways(&self) -> Result<()> {
        let mut seen: BTreeMap<String, &str> = BTreeMap::new();
        for h in self.members() {
            for g in gateways_of(h)? {
                if let Some(other) = seen.insert(g.cidr(), &h.name)
                    && other != h.name
                {
                    bail!(
                        "{other} and {} are both gateways to {}; one destination can only be \
                         behind one bastion",
                        h.name,
                        g.destination
                    );
                }
            }
        }
        for h in self.members().filter(|h| !h.endpoint.is_empty()) {
            let Ok((ip, _)) = crate::net::split_host_port(&h.endpoint) else {
                continue;
            };
            let Ok(ip) = ip.parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            for (cidr, bastion) in &seen {
                if crate::net::Prefix::parse(cidr).is_ok_and(|p| p.contains(ip)) {
                    bail!(
                        "{bastion} is a gateway to {cidr}, which holds {}'s endpoint {}; its \
                         tunnel can't be routed through another tunnel",
                        h.name,
                        h.endpoint
                    );
                }
            }
        }
        Ok(())
    }

    fn service(&self, host: &str, svc: ServiceVars) -> Result<Service> {
        let client_address = match (svc.remote_bind.is_empty(), svc.client_address.is_empty()) {
            (true, _) => String::new(),
            (false, false) => svc.client_address,
            (false, true) => {
                let target = self
                    .host(&svc.peer)
                    .filter(|p| !p.address.is_empty())
                    .ok_or_else(|| {
                        err!(
                            "{host}: service {:?} forwards to peer {:?}, which is not a mesh \
                             member",
                            svc.name,
                            svc.peer
                        )
                    })?;
                target.address.clone()
            }
        };
        Ok(Service {
            name: svc.name,
            protocol: match svc.protocol.as_str() {
                "" => "tcp".to_string(),
                p => p.to_string(),
            },
            remote_bind: svc.remote_bind,
            client_address,
            local_port: svc.local_port,
        })
    }
}

/// A gateway destination that stands for every Kubernetes node in the
/// inventory ([`Host::kube`] set), e.g. `tcp:22:kube-nodes`.
pub const KUBE_NODES: &str = "kube-nodes";
/// A gateway destination that stands for every Kubernetes controller in
/// the inventory, e.g. `tcp:6443:kube-controllers`.
pub const KUBE_CONTROLLERS: &str = "kube-controllers";
/// A gateway destination that stands for where the cluster's edge answers
/// for good: the ingress groups' Floating IPs, else every node, e.g.
/// `tcp:8443:kube-edge`, the port the `staff` zone answers on (#185).
pub const KUBE_EDGE: &str = "kube-edge";

impl Inventory {
    /// Whether a bastion's gateway follows the cluster: names
    /// [`KUBE_NODES`], [`KUBE_CONTROLLERS`] or [`KUBE_EDGE`].
    pub fn follows_kube(&self) -> bool {
        self.hosts.iter().flat_map(|h| &h.gateway).any(|s| {
            matches!(
                s.splitn(3, ':').nth(2),
                Some(KUBE_NODES | KUBE_CONTROLLERS | KUBE_EDGE)
            )
        })
    }

    /// Turn every gateway entry that names [`KUBE_NODES`] or
    /// [`KUBE_CONTROLLERS`] into one entry per such host, by its public
    /// address (`public` tells it). So a bastion follows the cluster as
    /// `uz kube` adds and takes out nodes. Mesh members are left out:
    /// they are reached over the mesh itself. An entry covering the API's
    /// port also gets the API's Floating IPs (`api_ips`, #112), the
    /// address kubeconfigs point at whichever controller holds it. An
    /// entry naming [`KUBE_EDGE`] gets the ingress groups' Floating IPs
    /// (`edge_ips`), or every node when there are none.
    pub fn expand_gateways(
        &mut self,
        public: impl Fn(&Host) -> Option<Ipv4Addr>,
        api_ips: &[String],
        edge_ips: &[String],
    ) -> Result<()> {
        if !self.follows_kube() {
            return Ok(());
        }
        let symbolic = |spec: &str| {
            matches!(
                spec.splitn(3, ':').nth(2),
                Some(KUBE_NODES | KUBE_CONTROLLERS | KUBE_EDGE)
            )
        };
        let edge: Vec<&String> = edge_ips
            .iter()
            .filter(|ip| ip.parse::<Ipv4Addr>().is_ok())
            .collect();
        let mut nodes: Vec<(bool, Ipv4Addr)> = Vec::new();
        for h in self
            .hosts
            .iter()
            .filter(|h| !h.kube.is_empty() && !h.mesh_enabled)
        {
            let ip = public(h).ok_or_else(|| {
                err!(
                    "can't tell the public address of {}, a Kubernetes node behind a bastion; \
                     set ansible_host in its host_vars",
                    h.name
                )
            })?;
            nodes.push((h.kube == crate::inventory::KUBE_CONTROLLER, ip));
        }
        for h in &mut self.hosts {
            let mut out: Vec<String> = Vec::new();
            for spec in &h.gateway {
                let parts: Vec<&str> = spec.splitn(3, ':').collect();
                let expanded: Vec<String> = match parts.as_slice() {
                    [proto, port, dest] if *dest == KUBE_EDGE && !edge.is_empty() => edge
                        .iter()
                        .map(|ip| format!("{proto}:{port}:{ip}"))
                        .collect(),
                    [proto, port, dest] if symbolic(spec) => {
                        let api = *proto == "tcp"
                            && port_covers(&port.replace('-', ":"), crate::kube::API_PORT);
                        nodes
                            .iter()
                            .filter(|(controller, _)| *dest != KUBE_CONTROLLERS || *controller)
                            .map(|(_, ip)| ip.to_string())
                            .chain(
                                api_ips
                                    .iter()
                                    .filter(|ip| api && ip.parse::<Ipv4Addr>().is_ok())
                                    .cloned(),
                            )
                            .map(|ip| format!("{proto}:{port}:{ip}"))
                            .collect()
                    }
                    _ => vec![spec.clone()],
                };
                for e in expanded {
                    if !out.contains(&e) {
                        out.push(e);
                    }
                }
            }
            h.gateway = out;
        }
        Ok(())
    }

    /// The bastions whose gateway covers `public`, a host's public
    /// address, on any port: the hosts behind a bastion.
    pub fn behind_a_bastion(&self, public: Ipv4Addr) -> Result<bool> {
        for h in self.members() {
            for g in gateways_of(h)? {
                if crate::net::Prefix::parse(&g.cidr())?.contains(public) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// The addresses SSH to `public` arrives from when the bastions pass
    /// it on: every bastion with a tcp gateway to `public` on `ssh_port`,
    /// by the address its traffic leaves with (its endpoint's). Empty
    /// when no bastion passes SSH on to it.
    pub fn ssh_bastions(&self, public: Ipv4Addr, ssh_port: u16) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for h in self.members() {
            let mut passes_ssh = false;
            for g in gateways_of(h)? {
                passes_ssh |= g.proto == "tcp"
                    && port_covers(&g.port, ssh_port)
                    && crate::net::Prefix::parse(&g.cidr())?.contains(public);
            }
            if !passes_ssh {
                continue;
            }
            let addr = bastion_address(h)?;
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
        Ok(out)
    }
}

impl Inventory {
    /// The bastions that pass tcp `port` on to the Kubernetes controller
    /// at `public`, by the address their traffic leaves with: a gateway
    /// to that address (or a CIDR holding it), to `kube-controllers` or to
    /// `kube-nodes`. Reads the gateways as written, so it works before
    /// [`Inventory::expand_gateways`] and before `uz kube` has marked the
    /// host a controller. Empty when there is no such bastion.
    pub fn bastions_to(&self, public: &str, port: u16) -> Result<Vec<String>> {
        let ip: Option<Ipv4Addr> = public.parse().ok();
        let mut out = Vec::new();
        for h in self.members() {
            let passes = h.gateway.iter().any(|spec| {
                let parts: Vec<&str> = spec.splitn(3, ':').collect();
                let [proto, ports, dest] = parts.as_slice() else {
                    return false;
                };
                let to_it = match *dest {
                    KUBE_NODES | KUBE_CONTROLLERS => true,
                    cidr => ip.is_some_and(|ip| {
                        crate::net::Prefix::parse(cidr)
                            .or_else(|_| crate::net::Prefix::parse(&format!("{cidr}/32")))
                            .is_ok_and(|p| p.contains(ip))
                    }),
                };
                *proto == "tcp" && port_covers(&ports.replace('-', ":"), port) && to_it
            });
            if !passes {
                continue;
            }
            let addr = bastion_address(h)?;
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
        Ok(out)
    }
}

/// Whether an iptables port spec (`"22"` or `"20:30"`) covers `port`.
fn port_covers(spec: &str, port: u16) -> bool {
    let (first, last) = spec.split_once(':').unwrap_or((spec, spec));
    match (first.parse::<u16>(), last.parse::<u16>()) {
        (Ok(a), Ok(b)) => (a..=b).contains(&port),
        _ => false,
    }
}

/// The address a bastion's passed-on traffic leaves with: its endpoint's.
/// The bastion SNATs to it ([`Config::gateway_source`]), so for a group's
/// bastion, whose endpoint is its Floating IP (#111), every allow-list
/// naming it matches whichever server holds the IP.
fn bastion_address(h: &Host) -> Result<String> {
    use std::net::ToSocketAddrs;
    let from = match h.endpoint.as_str() {
        "" => h.ansible_host.clone(),
        e => crate::net::split_host_port(e)?.0,
    };
    if from.is_empty() {
        bail!(
            "{} is a gateway but has no uzcode_endpoint to tell its address by",
            h.name
        );
    }
    if let Ok(ip) = from.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string());
    }
    (from.as_str(), 0)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.find(|a| a.is_ipv4()))
        .map(|a| a.ip().to_string())
        .ok_or_else(|| {
            err!(
                "can't resolve {from}, the address of the bastion {}",
                h.name
            )
        })
}

/// A host's `uzcode_gateway` entries, parsed.
fn gateways_of(host: &Host) -> Result<Vec<Gateway>> {
    host.gateway
        .iter()
        .map(|s| parse_gateway(s).with_ctx(|| format!("{}: uzcode_gateway", host.name)))
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::inventory::tests::new_inventory;
    use std::collections::BTreeMap;

    const SETTINGS: &str = "uzcode_network: 10.10.0.0/24\nuzcode_interface: wg-uzcode\n";

    fn member(address: &str, extra: &str) -> String {
        format!(
            "uzcode_mesh_enabled: true\nuzcode_address: {address}\nuzcode_public_key: \
             key-{address}\n{extra}"
        )
    }

    #[test]
    fn every_other_member_is_a_peer_and_only_endpoints_get_keepalive() {
        let vars = BTreeMap::from([
            (
                "edge",
                member("10.10.0.1", "uzcode_endpoint: edge.example:51820\n"),
            ),
            ("laptop", member("10.10.0.2", "")),
            ("phone", member("10.10.0.3", "")),
            ("off", "ansible_user: root\n".to_string()),
        ]);
        let (_tmp, inv) = new_inventory(SETTINGS, &vars);

        let cfg = inv.config_for("laptop").unwrap();
        assert_eq!(cfg.interface.name, "wg-uzcode");
        assert_eq!(cfg.interface.address, "10.10.0.2/24");
        let names: Vec<&str> = cfg.peers.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["edge", "phone"]);
        assert_eq!(cfg.peers[0].persistent_keepalive, 25);
        assert_eq!(cfg.peers[1].persistent_keepalive, 0);
        assert_eq!(cfg.peers[1].allowed_ips, ["10.10.0.3/32"]);
    }

    #[test]
    fn a_forward_resolves_its_peer_to_an_address() {
        let services = "uzcode_services:\n  - name: web\n    remote_bind: \"0.0.0.0:80\"\n    \
                        peer: laptop\n    local_port: 8080\n";
        let vars = BTreeMap::from([
            ("edge", member("10.10.0.1", services)),
            ("laptop", member("10.10.0.2", "")),
        ]);
        let (_tmp, inv) = new_inventory(SETTINGS, &vars);

        let cfg = inv.config_for("edge").unwrap();
        assert_eq!(cfg.services[0].client_address, "10.10.0.2");
        assert_eq!(cfg.services[0].protocol, "tcp");
        assert_eq!(cfg.forwards().len(), 1);
    }

    #[test]
    fn a_forward_to_a_stranger_is_refused() {
        let services = "uzcode_services:\n  - name: web\n    remote_bind: \"0.0.0.0:80\"\n    \
                        peer: nobody\n    local_port: 8080\n";
        let vars = BTreeMap::from([("edge", member("10.10.0.1", services))]);
        let (_tmp, inv) = new_inventory(SETTINGS, &vars);
        let err = inv.config_for("edge").unwrap_err().to_string();
        assert!(err.contains("not a mesh member"), "{err}");
    }

    #[test]
    fn a_bastions_destinations_are_routed_through_it() {
        let gateway = "uzcode_endpoint: 198.51.100.1:51820\nuzcode_gateway:\n  - \
                       tcp:6443:203.0.113.5\n  - tcp:6443:203.0.113.6\n";
        let vars = BTreeMap::from([
            ("bastion", member("10.10.0.1", gateway)),
            ("laptop", member("10.10.0.2", "")),
        ]);
        let (_tmp, inv) = new_inventory(SETTINGS, &vars);

        let laptop = inv.config_for("laptop").unwrap();
        assert_eq!(
            laptop.peers[0].allowed_ips,
            ["10.10.0.1/32", "203.0.113.5/32", "203.0.113.6/32"]
        );
        assert_eq!(laptop.peers[0].gateway.len(), 2);
        assert!(laptop.gateway.is_empty());

        let bastion = inv.config_for("bastion").unwrap();
        assert_eq!(bastion.gateway.len(), 2);
        assert_eq!(bastion.peers[0].allowed_ips, ["10.10.0.2/32"]);
        assert!(bastion.routes_traffic());
        // What it passes on leaves from its endpoint, the address the
        // allow-lists name it by (#111).
        assert_eq!(bastion.gateway_source, "198.51.100.1");
        assert!(laptop.gateway_source.is_empty());
    }

    #[test]
    fn ssh_behind_a_bastion_comes_from_its_endpoint() {
        let gateway = "uzcode_endpoint: 198.51.100.1:51820\nuzcode_gateway:\n  - \
                       tcp:6443:203.0.113.5\n  - tcp:22:203.0.113.5\n  - \
                       tcp:6443:203.0.113.6\n";
        let vars = BTreeMap::from([
            ("bastion", member("10.10.0.1", gateway)),
            ("laptop", member("10.10.0.2", "")),
        ]);
        let (_tmp, inv) = new_inventory(SETTINGS, &vars);
        let ip = |s: &str| s.parse().unwrap();

        assert_eq!(
            inv.ssh_bastions(ip("203.0.113.5"), 22).unwrap(),
            ["198.51.100.1"]
        );
        assert!(
            inv.ssh_bastions(ip("203.0.113.5"), 2222)
                .unwrap()
                .is_empty()
        );
        assert!(inv.ssh_bastions(ip("203.0.113.6"), 22).unwrap().is_empty());
        assert!(inv.behind_a_bastion(ip("203.0.113.6")).unwrap());
        assert!(!inv.behind_a_bastion(ip("203.0.113.7")).unwrap());
    }

    #[test]
    fn the_api_goes_through_the_bastions_that_pass_it_on() {
        let by_address = "uzcode_endpoint: 198.51.100.1:51820\nuzcode_gateway:\n  - \
                          tcp:6443:203.0.113.5\n  - tcp:22:203.0.113.0/24\n";
        let by_role = "uzcode_endpoint: 198.51.100.2:51820\nuzcode_gateway:\n  - \
                       tcp:6000-7000:kube-controllers\n";
        let vars = BTreeMap::from([
            ("bastion", member("10.10.0.1", by_address)),
            ("bastion-2", member("10.10.0.3", by_role)),
            ("laptop", member("10.10.0.2", "")),
        ]);
        let (_tmp, inv) = new_inventory(SETTINGS, &vars);
        assert_eq!(
            inv.bastions_to("203.0.113.5", 6443).unwrap(),
            ["198.51.100.1", "198.51.100.2"]
        );
        assert_eq!(
            inv.bastions_to("203.0.113.6", 6443).unwrap(),
            ["198.51.100.2"]
        );
        assert_eq!(
            inv.bastions_to("203.0.113.6", 22).unwrap(),
            ["198.51.100.1"]
        );
        assert!(inv.bastions_to("203.0.113.6", 10250).unwrap().is_empty());
    }

    #[test]
    fn kube_destinations_follow_the_nodes() {
        let gateway = "uzcode_endpoint: 198.51.100.1:51820\nuzcode_gateway:\n  - \
                       tcp:6443:kube-controllers\n  - tcp:22:kube-nodes\n  - \
                       tcp:443:192.0.2.9\n";
        let vars = BTreeMap::from([
            ("bastion", member("10.10.0.1", gateway)),
            ("cp-1", "uzcode_kube: controller\n".to_string()),
            ("worker-1", "uzcode_kube: worker\n".to_string()),
            ("other", "ansible_user: root\n".to_string()),
        ]);
        let (_tmp, mut inv) = new_inventory(SETTINGS, &vars);
        // The API's Floating IP goes with the API's port only (#112).
        inv.expand_gateways(
            |h| match h.name.as_str() {
                "cp-1" => Some("203.0.113.1".parse().unwrap()),
                "worker-1" => Some("203.0.113.2".parse().unwrap()),
                _ => None,
            },
            &["203.0.113.50".to_string()],
            &[],
        )
        .unwrap();
        assert_eq!(
            inv.host("bastion").unwrap().gateway,
            [
                "tcp:6443:203.0.113.1",
                "tcp:6443:203.0.113.50",
                "tcp:22:203.0.113.1",
                "tcp:22:203.0.113.2",
                "tcp:443:192.0.2.9"
            ]
        );

        let (_tmp, mut inv) = new_inventory(SETTINGS, &vars);
        let err = inv
            .expand_gateways(|_| None, &[], &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("public address"), "{err}");
    }

    #[test]
    fn the_edge_is_its_floating_ips_or_every_node() {
        let gateway = "uzcode_endpoint: 198.51.100.1:51820\nuzcode_gateway:\n  - \
                       tcp:8443:kube-edge\n";
        let vars = BTreeMap::from([
            ("bastion", member("10.10.0.1", gateway)),
            ("cp-1", "uzcode_kube: controller\n".to_string()),
            ("worker-1", "uzcode_kube: worker\n".to_string()),
        ]);
        let public = |h: &crate::inventory::Host| match h.name.as_str() {
            "cp-1" => Some("203.0.113.1".parse().unwrap()),
            "worker-1" => Some("203.0.113.2".parse().unwrap()),
            _ => None,
        };
        let (_tmp, mut inv) = new_inventory(SETTINGS, &vars);
        inv.expand_gateways(
            public,
            &[],
            &["203.0.113.60".to_string(), "203.0.113.61".to_string()],
        )
        .unwrap();
        assert_eq!(
            inv.host("bastion").unwrap().gateway,
            ["tcp:8443:203.0.113.60", "tcp:8443:203.0.113.61"]
        );
        // No ingress zone: the edge runs on the nodes.
        let (_tmp, mut inv) = new_inventory(SETTINGS, &vars);
        inv.expand_gateways(public, &[], &[]).unwrap();
        assert_eq!(
            inv.host("bastion").unwrap().gateway,
            ["tcp:8443:203.0.113.1", "tcp:8443:203.0.113.2"]
        );
    }

    #[test]
    fn a_port_range_covers_its_ends() {
        assert!(super::port_covers("22", 22));
        assert!(super::port_covers("20:30", 30));
        assert!(!super::port_covers("20:30", 31));
    }

    #[test]
    fn a_gateway_to_a_members_endpoint_is_refused() {
        let vars = BTreeMap::from([
            (
                "bastion",
                member(
                    "10.10.0.1",
                    "uzcode_gateway: [\"tcp:6443:203.0.113.0/24\"]\n",
                ),
            ),
            (
                "edge",
                member("10.10.0.2", "uzcode_endpoint: 203.0.113.9:51820\n"),
            ),
        ]);
        let (_tmp, inv) = new_inventory(SETTINGS, &vars);
        let err = inv.config_for("bastion").unwrap_err().to_string();
        assert!(err.contains("endpoint"), "{err}");
    }

    #[test]
    fn two_members_on_one_address_are_refused() {
        let vars = BTreeMap::from([
            ("a", member("10.10.0.1", "")),
            ("b", member("10.10.0.1", "")),
        ]);
        let (_tmp, inv) = new_inventory(SETTINGS, &vars);
        assert!(inv.check_addresses().is_err());
    }
}
