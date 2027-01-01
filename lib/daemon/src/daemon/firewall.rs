// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The host firewall, as a daemon module.
//!
//! By default a host closes every inbound port except SSH: the settings
//! file [`crate::firewall::SETTINGS_PATH`] does not have to exist for the
//! policy to be in force. It is read here, turned into one iptables chain
//! ([`crate::firewall::CHAIN`]) the module owns in both IPv4 and IPv6,
//! and reapplied whenever the file or the mesh config changes. `uz net
//! firewall` writes the file on the host and reloads the daemon, which
//! converges this module.
//!
//! A host that is in the mesh keeps working: the WireGuard listen port
//! and the tunnel interface are always allowed, next to SSH. So does a
//! Kubernetes controller: while `uz kube` has one on the host, its API,
//! its pods and its fellow controllers are let in too.
//!
//! The other nodes are let in by cluster membership (#92): every tick the
//! module reads the Nodes (with kube-proxy's credentials) and lets each in
//! by its role, on top of the peers `uz kube` delivered. A delivered peer
//! whose node left is let go too: the module remembers which delivered
//! peers it has seen as nodes ([`crate::firewall::STATE_PATH`]), and one
//! of those that's no node any more drops out. One never seen is a node
//! on its way in, and stays for a day ([`kube::PEER_WAIT_SECS`]): one that
//! hasn't come by then was replaced before this host saw it.
//!
//! Every port anyone may reach - the edge's sites, mail and DNS, git over
//! SSH and whatever else the cluster publishes through a `LoadBalancer`
//! (read every tick, like the Nodes) - is held to per-address connection
//! and rate limits ([`crate::firewall::Settings::limits`], #29), so one
//! address flooding an ingress node is slowed down there, and the rest
//! still get in.
//!
//! On the edge (an ingress node), the `staff` zone's port, where Envoy
//! serves the staff routes to the bastions alone (ADR-0001, #185), takes
//! nobody else either (#187): the edge's Service says the port and the
//! bastions' Floating IPs (read every tick with the other Services), and
//! the module drops a new connection to it from anyone but those, the
//! nodes, the pods and the mesh. It says so on its node
//! ([`crate::kube::STAFF_FROM_ANNOTATION`]), for `uz kube sync -C`.
//!
//! A host behind a bastion lets SSH in from the bastion only: `uz net
//! mesh apply` puts the bastion's address in the settings
//! ([`crate::firewall::Settings::ssh_via`]) when its gateway passes SSH
//! on to the host.
//!
//! Sources may be DNS names (a home router's DDNS name): every tick the
//! module resolves them again, and when what they point at moved, the
//! rules follow within a minute. A name that doesn't resolve for a while
//! keeps the addresses it had, so a DNS hiccup doesn't lock anyone out.
//!
//! The module also makes sure nothing else on the host will flush the
//! rules out from under it: because iptables here is the nftables
//! backend, an enabled `nftables.service` (which loads a config that
//! usually starts with `flush ruleset`) would wipe them, so it is
//! disabled. The daemon is the firewall's owner now, and reapplies on
//! every boot.
//!
//! When the daemon stops, the module takes its chain away, so a host
//! whose daemon won't come back can't lock anyone out - unless the
//! settings keep it ([`crate::firewall::Settings::keep_on_stop`], for a
//! bastion): then the rules stay in force, as iptables state, through a
//! crash or the restart of `uz daemon install`, and the daemon rebuilds
//! them when it starts again. The mesh module keeps the tunnel up with
//! them, so SSH over the mesh still works.
//!
//! On a node of a cluster with untrusted zones (workspaces, CI), the module
//! also keeps those zones' pods off the nodes: the pod guard
//! ([`crate::firewall::guard_pods`]), two chains in the `mangle` table
//! from the pod ranges `uz kube` delivers. It is on whether the inbound
//! policy is or not, and stays when the daemon stops: it can't lock
//! anyone out, and a stopped daemon is no reason to let the pods in.
//!
//! A reboot clears iptables, so until the daemon's first pass after one
//! the host has no rules. That window is left open on purpose: it is the
//! seconds between the network coming up and the daemon starting, nothing
//! listens on the WireGuard port before the daemon brings the tunnel up,
//! and SSH takes keys only (the ssh module's drop-in is on disk). Closing
//! it would mean starting the daemon before the network, where the mesh
//! and the DNS names among the sources can't converge.

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::callhome;
use crate::config::{self, Config};
use crate::daemon::{Module, host};
use crate::error::{Context, Result};
use crate::firewall::{self as fw, Settings};
use crate::kube;

#[derive(Default)]
pub struct Firewall {
    /// The settings and config as they were when the firewall last
    /// converged; `None` while it hasn't, so every tick tries again.
    converged: Option<Stamp>,
    /// The addresses each DNS name among the sources had when it last
    /// resolved.
    resolved: BTreeMap<String, Vec<String>>,
    /// Whether the settings kept the rules on stop when last read.
    keep: bool,
    /// The cluster's nodes when they were last read (#92); kept while k3s
    /// doesn't answer, so a hiccup doesn't lock the other nodes out.
    members: Option<kube::Members>,
    /// The delivered peers seen as nodes ([`kube::seen_peers`]), kept in
    /// [`fw::STATE_PATH`]; `None` until read from there.
    seen: Option<Vec<String>>,
    /// The delivered peers that are no nodes yet, and since when they're
    /// waited for ([`kube::waiting_peers`]), kept there too.
    waiting: BTreeMap<String, u64>,
    /// The ports the cluster publishes ([`kube::published_ports`]) when
    /// last read, which the limits cover (#29); kept while k3s doesn't
    /// answer.
    published: Vec<String>,
    /// The edge's staff port as its Service says ([`kube::staff_of`]) when
    /// last read (#187), which an edge node keeps to the bastions; kept
    /// while k3s doesn't answer.
    staff: Option<kube::Staff>,
    /// What this node should say of its staff port
    /// ([`kube::STAFF_FROM_ANNOTATION`]), when it's the edge, and what it
    /// last said.
    staff_state: Option<&'static str>,
    staff_noted: Option<&'static str>,
    /// Noting it failed, and the journal said so.
    staff_note_failed: bool,
}

/// [`fw::STATE_PATH`]'s content.
#[derive(Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    nodes_seen: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    waiting_since: BTreeMap<String, u64>,
}

impl State {
    fn load() -> State {
        let Ok(body) = fs::read_to_string(fw::STATE_PATH) else {
            return State::default();
        };
        toml::from_str(&body).unwrap_or_else(|e| {
            eprintln!(
                "firewall: {} unreadable ({e}); starting afresh",
                fw::STATE_PATH
            );
            State::default()
        })
    }

    fn save(&self) -> Result<()> {
        let body = toml::to_string(self).ctx("encode the firewall's state")?;
        host::ensure_dir(callhome::STATE_DIR, 0o700)?;
        host::put(
            fw::STATE_PATH,
            format!(
                "# The uzcode daemon's firewall: the peers `uz kube` delivered that it\n\
                 # has seen as nodes. One that's no node any more is let go, as is\n\
                 # one waited for since longer than a day.\n\n{body}"
            )
            .as_bytes(),
            0o600,
        )?;
        Ok(())
    }
}

impl Module for Firewall {
    fn name(&self) -> &'static str {
        "firewall"
    }

    fn reconcile(&mut self, force: bool) -> Result<()> {
        let settings = Settings::load(fw::SETTINGS_PATH)?;
        self.keep = settings.kept_on_stop();
        let cfg = Config::load(config::DEFAULT_PATH)?;
        self.resolve(&settings.names(&cfg));
        let delivered = kube::Settings::load(kube::SETTINGS_PATH)?;
        self.follow(&delivered)?;
        self.note_staff(&delivered);
        let seen = self.seen.clone().unwrap_or_default();
        let stamp = Stamp::now(
            self.resolved.clone(),
            self.members.clone(),
            seen.clone(),
            self.published.clone(),
            self.staff.clone(),
        );
        if !force && self.converged.as_ref() == Some(&stamp) {
            return Ok(());
        }
        self.converged = None;
        // The edge keeps the staff port to the bastions (#187).
        let edge = delivered.enabled && self.members.as_ref().is_some_and(|m| m.edge);
        let staff = self.staff.clone().filter(|_| edge);

        // The pod guard goes with k3s, firewall on or off. The nodes are
        // the ones `uz kube` delivered (but for those whose node left) and
        // the ones the cluster has now.
        let kube = match &self.members {
            Some(members) => delivered.with_members(members, &seen),
            None => delivered,
        };
        if !kube.untrusted_pods.is_empty() {
            fw::prepare()?;
        }
        let guarded = fw::guard_pods(&kube)?;
        if guarded > 0 {
            eprintln!(
                "firewall: pods of the untrusted zones ({}) kept off the nodes and the metadata address, {guarded} rule(s)",
                kube.untrusted_pods.join(", ")
            );
        }

        if !settings.enabled {
            fw::flush()?;
            self.converged = Some(stamp);
            self.staff_state = edge.then_some(kube::API_OPEN);
            self.note_staff(&kube);
            if force {
                eprintln!("firewall: off");
            }
            return Ok(());
        }

        fw::prepare()?;
        yield_conflicting_managers()?;
        let ssh = fw::ssh_port(&settings);
        let concrete = settings.concrete(&cfg, |name| {
            self.resolved.get(name).cloned().unwrap_or_default()
        });
        fw::apply(&concrete, ssh, &cfg, &kube, &self.published, staff.as_ref())?;

        self.converged = Some(stamp);
        let state = match &staff {
            Some(_) => kube::API_LOCKED,
            None => kube::API_OPEN,
        };
        if edge && self.staff_state != Some(state) {
            match &staff {
                Some(s) if s.from.is_empty() => eprintln!(
                    "firewall: the staff port {} takes the cluster only (no bastion)",
                    s.port
                ),
                Some(s) => eprintln!(
                    "firewall: the staff port {} takes the cluster and the bastions {} only",
                    s.port,
                    s.from.join(", ")
                ),
                None => eprintln!(
                    "firewall: the edge's Service names no staff port yet; Envoy alone guards it"
                ),
            }
        }
        self.staff_state = edge.then_some(state);
        self.note_staff(&kube);
        let from = match settings.ssh_sources() {
            None => "anyone".to_string(),
            Some(_) if !settings.ssh_via.is_empty() => {
                format!("the bastion {} only", settings.ssh_via.join(", "))
            }
            Some([]) => "the mesh and the nodes only".to_string(),
            Some(sources) => sources.join(", "),
        };
        let wg = match (&settings.wg_from, cfg.mesh_enabled()) {
            (Some(sources), true) => {
                format!(", wireguard from {}", described(sources, &self.resolved))
            }
            _ => String::new(),
        };
        let kept = if settings.keep_on_stop {
            ", kept when the daemon stops"
        } else {
            ""
        };
        eprintln!(
            "firewall: default-deny inbound (ipv4+ipv6), ssh {ssh} from {from}{wg}, {} extra rule(s){kept}",
            settings.allow.len()
        );
        let limited = fw::limited_ports(&concrete, ssh, &self.published)?;
        if settings.limits.enabled && !limited.is_empty() {
            let ports: Vec<String> = limited.iter().map(|(p, n)| format!("{p}:{n}")).collect();
            eprintln!(
                "firewall: limits on {}: {}",
                ports.join(" "),
                settings.limits.describe()
            );
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        // A bastion keeps its rules: opening it to anyone while the daemon
        // is away is the wrong way round there.
        if Settings::keep_on_stop_at(fw::SETTINGS_PATH, self.keep) {
            eprintln!("firewall: rules kept in force (keep_on_stop)");
            return Ok(());
        }
        // Else leave the host reachable if the daemon goes away: the
        // daemon is what keeps the rules current, and a stale
        // default-deny can lock you out of a host whose daemon will not
        // come back.
        fw::flush()
    }
}

impl Firewall {
    /// Read the cluster's nodes again, saying who came and who went, and
    /// which delivered peers have been nodes.
    fn follow(&mut self, kube: &kube::Settings) -> Result<()> {
        if !kube.enabled {
            self.members = None;
            self.published.clear();
            self.staff = None;
            return Ok(());
        }
        if let Some((published, staff)) = crate::daemon::kube::live_published(kube) {
            self.published = published;
            self.staff = staff;
        }
        let seen = match self.seen.take() {
            Some(seen) => seen,
            None => {
                let state = State::load();
                self.waiting = state.waiting_since;
                state.nodes_seen
            }
        };
        let Some(now) = crate::daemon::kube::live_members(kube) else {
            self.seen = Some(seen);
            return Ok(());
        };
        let mut fresh = kube::seen_peers(&seen, &kube.peers, &now);
        // One that never came counts as one that left: let go from now on.
        let clock = crate::daemon::kube::now();
        let mut waiting = kube::waiting_peers(&self.waiting, &kube.peers, &fresh, &now, clock);
        for peer in kube::overdue_peers(&waiting, clock) {
            waiting.remove(&peer);
            fresh.push(peer);
        }
        let let_go = kube.gone_peers(&now, &fresh);
        let before_gone = self
            .members
            .as_ref()
            .map(|m| kube.gone_peers(m, &seen))
            .unwrap_or_default();
        let newly: Vec<&String> = let_go.iter().filter(|p| !before_gone.contains(p)).collect();
        if !newly.is_empty() {
            eprintln!(
                "firewall: delivered by uz kube but no longer nodes of the cluster, let go: {}",
                join(&newly)
            );
        }
        if fresh != seen || waiting != self.waiting {
            State {
                nodes_seen: fresh.clone(),
                waiting_since: waiting.clone(),
            }
            .save()?;
        }
        self.waiting = waiting;
        self.seen = Some(fresh);
        let before = self
            .members
            .as_ref()
            .map(|m| m.peers.clone())
            .unwrap_or_default();
        let came: Vec<&String> = now.peers.iter().filter(|p| !before.contains(p)).collect();
        let went: Vec<&String> = before.iter().filter(|p| !now.peers.contains(p)).collect();
        if !came.is_empty() && self.members.is_some() {
            eprintln!("firewall: the cluster's nodes let in: {}", join(&came));
        }
        if !went.is_empty() {
            eprintln!("firewall: no longer nodes of the cluster: {}", join(&went));
        }
        self.members = Some(now);
        Ok(())
    }

    /// Put what this edge node says of its staff port on its node
    /// ([`kube::STAFF_FROM_ANNOTATION`]) when that changed, trying again
    /// every tick until k3s takes it.
    fn note_staff(&mut self, kube: &kube::Settings) {
        let Some(state) = self.staff_state else {
            return;
        };
        if self.staff_noted == Some(state) || !kube.enabled {
            return;
        }
        let node = crate::daemon::kube::node_name(kube);
        match crate::daemon::kube::note(&node, &[(kube::STAFF_FROM_ANNOTATION, state.into())]) {
            Ok(_) => {
                eprintln!(
                    "firewall: node {node} says {}={state}",
                    kube::STAFF_FROM_ANNOTATION
                );
                self.staff_noted = Some(state);
                self.staff_note_failed = false;
            }
            Err(e) if !self.staff_note_failed => {
                eprintln!(
                    "firewall: noting {}={state} once k3s answers ({e})",
                    kube::STAFF_FROM_ANNOTATION
                );
                self.staff_note_failed = true;
            }
            Err(_) => {}
        }
    }

    /// Look `names` up again, keeping the last answer of one that has
    /// none now, and forgetting names no longer asked for.
    fn resolve(&mut self, names: &[String]) {
        self.resolved.retain(|name, _| names.contains(name));
        for name in names {
            let now = fw::resolve(name);
            match (now.is_empty(), self.resolved.get(name)) {
                (true, Some(last)) => {
                    eprintln!(
                        "firewall: {name} doesn't resolve now; keeping {}",
                        last.join(", ")
                    );
                }
                (true, None) => {
                    eprintln!("firewall: {name} doesn't resolve; it lets nobody in yet")
                }
                (false, Some(last)) if *last == now => {}
                (false, last) => {
                    if let Some(last) = last {
                        eprintln!(
                            "firewall: {name} moved from {} to {}",
                            last.join(", "),
                            now.join(", ")
                        );
                    }
                    self.resolved.insert(name.clone(), now);
                }
            }
        }
    }
}

fn join(items: &[&String]) -> String {
    items
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Sources as the journal tells them: a name with the addresses it has.
fn described(sources: &[String], resolved: &BTreeMap<String, Vec<String>>) -> String {
    if sources.is_empty() {
        return "the mesh's members only".into();
    }
    sources
        .iter()
        .map(|s| match resolved.get(s) {
            Some(addrs) => format!("{s} ({})", addrs.join(", ")),
            None => s.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Units that would load a ruleset of their own and wipe this module's
/// chains at boot or on restart (the canonical `nftables.conf` starts with
/// `flush ruleset`). The daemon owns the firewall now, so turn them off.
/// Nothing to do when they aren't enabled, which is the usual case.
fn yield_conflicting_managers() -> Result<()> {
    for unit in ["nftables", "netfilter-persistent", "iptables"] {
        if !enabled(unit) {
            continue;
        }
        host::systemctl(&["disable", unit])?;
        eprintln!("firewall: disabled {unit} (the daemon owns the rules now)");
    }
    Ok(())
}

fn enabled(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-enabled", unit])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// When the files the firewall depends on last changed, what the names
/// among its sources resolved to, the cluster's nodes, the delivered
/// peers seen as nodes, the ports the cluster publishes and the staff port.
#[derive(PartialEq, Eq)]
struct Stamp(
    [Option<SystemTime>; 3],
    BTreeMap<String, Vec<String>>,
    Option<kube::Members>,
    Vec<String>,
    Vec<String>,
    Option<kube::Staff>,
);

impl Stamp {
    fn now(
        resolved: BTreeMap<String, Vec<String>>,
        members: Option<kube::Members>,
        seen: Vec<String>,
        published: Vec<String>,
        staff: Option<kube::Staff>,
    ) -> Stamp {
        let mtime = |p: &str| fs::metadata(p).and_then(|m| m.modified()).ok();
        Stamp(
            [
                mtime(fw::SETTINGS_PATH),
                mtime(config::DEFAULT_PATH),
                mtime(kube::SETTINGS_PATH),
            ],
            resolved,
            members,
            seen,
            published,
            staff,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_module_is_called_firewall() {
        assert_eq!(Firewall::default().name(), "firewall");
    }
}
