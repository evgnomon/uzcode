// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Egress Floating IPs, as a daemon module (ADR-0002, #113): chosen pods'
//! traffic leaves the cluster from one address, wherever the pods run.
//!
//! The autoscaler puts [`ANNOTATION`] on the node holding an egress IP: the
//! IP and, for each of its rules, the pods it picks now (their addresses),
//! the ports and the destinations. Every node reads the Nodes (with
//! kube-proxy's credentials) and:
//!
//! * on a node that doesn't hold the IP, marks what the picked pods send
//!   from this node (in on `cni0`) and routes it through [`DEV`], an IPIP
//!   tunnel on the pod network, to the holder's pod network address. It
//!   isn't masqueraded on its way, so the holder sees the pod's address;
//! * on the holder, takes what comes out of the tunnel only when it's
//!   picked traffic, sends it, and what its own picked pods send, from the
//!   IP (SNAT); the replies go back through the tunnel to the node the pod
//!   is on (by a connection mark), since the pod network's WireGuard only
//!   lets a node's own addresses out of it.
//!
//! Everything else leaves as before. The rules live in chains of their
//! own ([`CHAIN`], ...), rewritten at once with `iptables-restore`; the
//! policy routes in tables [`REPLY_TABLE`] and up. A watch on the Nodes
//! brings a change in within a second or two (an IP moved, a pod
//! restarted); every minute it's all checked again. Stopping the daemon
//! leaves it, like the address module: an upgrade shouldn't cut mail off.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use super::kube::{K3S_BIN, KUBEPROXY_KUBECONFIG, kubectl, node_name};
use crate::daemon::Module;
use crate::error::{Context, Result};
use crate::kube;

/// On the node holding egress IPs, what goes out through them (JSON). The
/// same name as `uz::kube::groups::EGRESS_ANNOTATION`.
pub const ANNOTATION: &str = "uzcode.ai/egress";

/// The tunnel to the holder and back: IPIP in external mode, each route
/// saying where its packets go.
pub const DEV: &str = "uzegress";
/// The tunnel's own address: an interface without one fails the kernel's
/// reverse path check, so nothing would come out of it.
const DEV_ADDR: &str = "169.254.113.1/32";
/// The packet mark bits an egress IP's traffic carries: (index + 1) << 24.
const MASK: u32 = 0x0f00_0000;
/// The connection and packet mark of what comes back to the holder for
/// traffic it got through the tunnel.
const REPLY: u32 = 0x1000_0000;
/// The routes back through the tunnel, on the holder.
pub const REPLY_TABLE: u32 = 1129;
/// The routes to each egress IP's holder: this plus its index.
const TABLE: u32 = 1130;
/// How many egress IPs a cluster can have: the mark's room.
const MAX_IPS: usize = 15;

/// mangle/PREROUTING: marks the picked traffic.
pub const CHAIN: &str = "UZ_EGRESS";
/// mangle/POSTROUTING: TCP into the tunnel fits its MTU.
const MSS_CHAIN: &str = "UZ_EGRESS_MSS";
/// nat/POSTROUTING, before flannel's: SNAT on the holder, none on the way.
const NAT_CHAIN: &str = "UZ_EGRESS_NAT";
/// filter/FORWARD: only picked traffic comes out of the tunnel.
const FWD_CHAIN: &str = "UZ_EGRESS_FWD";

/// Destinations that never leave through an egress IP: the pod and
/// service networks, the nodes' own, and nothing that isn't on the
/// internet.
const PRIVATE: [&str; 8] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/3",
];

/// One egress IP a node holds, as the annotation lists them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Entry {
    pub ip: String,
    #[serde(default)]
    pub traffic: Vec<Rule>,
}

/// What leaves from it: from these pods, to these ports (TCP and UDP;
/// any when none), at these destinations (anywhere outside when none).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub to: Vec<String>,
}

impl Rule {
    /// Only what's well formed: it goes into iptables rules.
    fn clean(&self) -> Rule {
        Rule {
            sources: self
                .sources
                .iter()
                .filter(|s| s.parse::<Ipv4Addr>().is_ok())
                .cloned()
                .collect(),
            ports: self.ports.iter().copied().filter(|p| *p != 0).collect(),
            to: self
                .to
                .iter()
                .filter(|t| cidr(t).is_some())
                .cloned()
                .collect(),
        }
    }
}

/// An IPv4 address or CIDR, as (network, bits).
fn cidr(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (addr, bits) = text.split_once('/').unwrap_or((text, "32"));
    let addr: Ipv4Addr = addr.parse().ok()?;
    let bits: u8 = bits.parse().ok().filter(|b| *b <= 32)?;
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    Some((Ipv4Addr::from(u32::from(addr) & mask), bits))
}

/// Traffic of an egress IP this node sends to the holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Send {
    pub ip: String,
    pub mark: u32,
    pub table: u32,
    /// The holder's address on the pod network: where the tunnel goes.
    pub gateway: String,
    pub holder: String,
    pub rules: Vec<Rule>,
}

/// An egress IP this node holds: what it sends from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    pub ip: String,
    pub mark: u32,
    pub rules: Vec<Rule>,
}

/// What this node does for the cluster's egress IPs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub sends: Vec<Send>,
    pub holds: Vec<Hold>,
    /// On a holder: the other nodes' pod networks and their gateways, for
    /// the replies.
    pub peers: Vec<(String, String)>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.sends.is_empty() && self.holds.is_empty()
    }

    /// For the log: "sends 203.0.113.9's traffic to w-2 (10.42.1.0)".
    pub fn describe(&self) -> String {
        let mut parts: Vec<String> = self
            .holds
            .iter()
            .map(|h| format!("holds {}", h.ip))
            .collect();
        parts.extend(
            self.sends
                .iter()
                .map(|s| format!("sends {}'s traffic to {} ({})", s.ip, s.holder, s.gateway)),
        );
        if parts.is_empty() {
            "no egress IP".into()
        } else {
            parts.join(", ")
        }
    }
}

/// A node's pod network (its first IPv4 podCIDR) and its gateway, the
/// network's first address: flannel's address on the node.
fn pod_network(node: &Value) -> Option<(String, String)> {
    let cidrs = node["spec"]["podCIDRs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .chain(node["spec"]["podCIDR"].as_str());
    for text in cidrs {
        if let Some((net, bits)) = cidr(text)
            && bits < 32
        {
            return Some((format!("{net}/{bits}"), net.to_string()));
        }
    }
    None
}

fn ready(node: &Value) -> bool {
    node["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["type"] == "Ready" && c["status"] == "True")
}

/// What node `me` does, from the cluster's Nodes (a `kubectl get nodes -o
/// json` list).
pub fn plan(nodes: &Value, me: &str) -> Plan {
    let items: Vec<&Value> = nodes["items"].as_array().into_iter().flatten().collect();
    let name = |n: &Value| {
        n["metadata"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    // Each IP once: on a Ready node first, should two say they hold it.
    let mut by_ip: BTreeMap<String, (bool, String, String, Entry)> = BTreeMap::new();
    for node in &items {
        let Some(text) = node["metadata"]["annotations"][ANNOTATION].as_str() else {
            continue;
        };
        let Ok(entries) = serde_json::from_str::<Vec<Entry>>(text) else {
            continue;
        };
        let Some((_, gateway)) = pod_network(node) else {
            continue;
        };
        for e in entries {
            if e.ip.parse::<Ipv4Addr>().is_err() {
                continue;
            }
            let up = ready(node);
            if by_ip.get(&e.ip).is_some_and(|(was_up, ..)| *was_up || !up) {
                continue;
            }
            by_ip.insert(e.ip.clone(), (up, name(node), gateway.clone(), e));
        }
    }
    let mut out = Plan::default();
    for (i, (ip, (_, holder, gateway, entry))) in by_ip.into_iter().take(MAX_IPS).enumerate() {
        let mark = ((i as u32) + 1) << 24;
        let rules: Vec<Rule> = entry.traffic.iter().map(Rule::clean).collect();
        if holder == me {
            out.holds.push(Hold { ip, mark, rules });
        } else {
            out.sends.push(Send {
                ip,
                mark,
                table: TABLE + i as u32,
                gateway,
                holder,
                rules,
            });
        }
    }
    if !out.holds.is_empty() {
        out.peers = items
            .iter()
            .filter(|n| name(n) != me)
            .filter_map(|n| pod_network(n))
            .collect();
        out.peers.sort();
        out.peers.dedup();
    }
    out
}

/// The iptables rules that mark `rule`'s traffic coming in on `iface`.
fn marks(iface: &str, rule: &Rule, mark: u32) -> Vec<String> {
    let mut out = Vec::new();
    let to: Vec<Option<&str>> = if rule.to.is_empty() {
        vec![None]
    } else {
        rule.to.iter().map(|t| Some(t.as_str())).collect()
    };
    let ports: Vec<String> = rule
        .ports
        .chunks(15)
        .map(|c| c.iter().map(u16::to_string).collect::<Vec<_>>().join(","))
        .collect();
    for source in &rule.sources {
        for dest in &to {
            let mut base = format!("-A {CHAIN} -i {iface} -s {source}/32");
            if let Some(d) = dest {
                base.push_str(&format!(" -d {d}"));
            }
            let set = format!("-j MARK --set-xmark {mark:#x}/{MASK:#x}");
            if ports.is_empty() {
                out.push(format!("{base} {set}"));
            }
            for p in &ports {
                for proto in ["tcp", "udp"] {
                    out.push(format!("{base} -p {proto} -m multiport --dports {p} {set}"));
                }
            }
        }
    }
    out
}

/// The rules, as `iptables-restore --noflush` takes them: each chain of
/// this module emptied and filled again at once.
pub fn render(plan: &Plan) -> String {
    let mut mangle = Vec::new();
    let mut nat = Vec::new();
    let mut filter = Vec::new();
    if !plan.holds.is_empty() {
        // Replies to what came through the tunnel go back through it.
        mangle.push(format!(
            "-A {CHAIN} -m connmark --mark {REPLY:#x}/{REPLY:#x} -m conntrack --ctdir REPLY \
             -j MARK --set-xmark {REPLY:#x}/{REPLY:#x}"
        ));
    }
    if !plan.is_empty() {
        for p in PRIVATE {
            mangle.push(format!("-A {CHAIN} -d {p} -j RETURN"));
        }
        mangle.push(format!("-A {CHAIN} -m addrtype --dst-type LOCAL -j RETURN"));
    }
    for s in &plan.sends {
        for r in &s.rules {
            mangle.extend(marks("cni0", r, s.mark));
        }
        // On its way to the holder it keeps the pod's address.
        nat.push(format!(
            "-A {NAT_CHAIN} -m mark --mark {:#x}/{MASK:#x} -j ACCEPT",
            s.mark
        ));
    }
    for h in &plan.holds {
        for r in &h.rules {
            mangle.extend(marks("cni0", r, h.mark));
            mangle.extend(marks(DEV, r, h.mark));
        }
        nat.push(format!(
            "-A {NAT_CHAIN} -m mark --mark {:#x}/{MASK:#x} -j SNAT --to-source {}",
            h.mark, h.ip
        ));
    }
    if !plan.holds.is_empty() {
        mangle.push(format!(
            "-A {CHAIN} -i {DEV} -m mark ! --mark 0x0/{MASK:#x} -j CONNMARK --set-xmark \
             {REPLY:#x}/{REPLY:#x}"
        ));
        filter.push(format!(
            "-A {FWD_CHAIN} -i {DEV} -m conntrack --ctstate NEW -m mark --mark 0x0/{MASK:#x} -j DROP"
        ));
    }
    let mut mss = Vec::new();
    if !plan.is_empty() {
        mss.push(format!(
            "-A {MSS_CHAIN} -o {DEV} -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS \
             --clamp-mss-to-pmtu"
        ));
    }
    let mut out = String::new();
    out.push_str(&format!(
        "*mangle\n:{CHAIN} - [0:0]\n:{MSS_CHAIN} - [0:0]\n"
    ));
    for line in mangle.iter().chain(&mss) {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!("COMMIT\n*nat\n:{NAT_CHAIN} - [0:0]\n"));
    for line in &nat {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!("COMMIT\n*filter\n:{FWD_CHAIN} - [0:0]\n"));
    for line in &filter {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("COMMIT\n");
    out
}

/// A policy rule: (priority, mark, mask, table).
type IpRule = (u32, u32, u32, u32);

fn wanted_rules(plan: &Plan) -> BTreeSet<IpRule> {
    let mut out: BTreeSet<IpRule> = plan
        .sends
        .iter()
        .map(|s| (s.table, s.mark, MASK, s.table))
        .collect();
    if !plan.holds.is_empty() {
        out.insert((REPLY_TABLE, REPLY, REPLY, REPLY_TABLE));
    }
    out
}

/// Each table's routes, as `ip route replace` arguments (table not
/// included), keyed the way [`route_key`] reads them back.
fn wanted_routes(plan: &Plan) -> BTreeMap<u32, BTreeMap<String, Vec<String>>> {
    let words = |s: &[&str]| s.iter().map(|w| w.to_string()).collect::<Vec<_>>();
    let mut out: BTreeMap<u32, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    for s in &plan.sends {
        let t = out.entry(s.table).or_default();
        t.insert(
            "default".into(),
            words(&["default", "encap", "ip", "dst", &s.gateway, "dev", DEV]),
        );
        // The tunnel's own packets, and anything a service turned toward
        // the cluster, take the usual way.
        for p in PRIVATE {
            t.insert(format!("throw {p}"), words(&["throw", p]));
        }
    }
    if !plan.holds.is_empty() {
        let t = out.entry(REPLY_TABLE).or_default();
        for (net, gateway) in &plan.peers {
            t.insert(
                net.clone(),
                words(&[net, "encap", "ip", "dst", gateway, "dev", DEV]),
            );
            t.insert(
                format!("throw {gateway}/32"),
                words(&["throw", &format!("{gateway}/32")]),
            );
        }
    }
    out
}

/// How a route of `ip -j route show` is keyed in [`wanted_routes`].
fn route_key(r: &Value) -> String {
    let dst = r["dst"].as_str().unwrap_or_default();
    let dst = if dst.contains('/') || dst == "default" {
        dst.to_string()
    } else {
        format!("{dst}/32")
    };
    match r["type"].as_str() {
        Some(t) if t != "unicast" => format!("{t} {dst}"),
        _ => dst,
    }
}

fn run(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .with_ctx(|| format!("run {program}"))?;
    if !out.status.success() {
        bail!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn restore(rules: &str) -> Result<()> {
    let mut child = Command::new("iptables-restore")
        .arg("--noflush")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .ctx("run iptables-restore")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(rules.as_bytes())
            .ctx("write to iptables-restore")?;
    }
    let out = child.wait_with_output().ctx("run iptables-restore")?;
    if !out.status.success() {
        bail!(
            "iptables-restore: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// The pod network's interface, whose MTU the tunnel takes 20 bytes off.
fn pod_mtu() -> Option<u32> {
    ["flannel-wg", "flannel.1"].iter().find_map(|dev| {
        std::fs::read_to_string(format!("/sys/class/net/{dev}/mtu"))
            .ok()?
            .trim()
            .parse()
            .ok()
    })
}

/// The tunnel, up, with its address and a loose reverse path check (the
/// replies come in on it from anywhere).
fn tunnel() -> Result<()> {
    let Some(mtu) = pod_mtu() else {
        bail!("no pod network (flannel-wg or flannel.1) to run the egress tunnel on yet");
    };
    if !Path::new(&format!("/sys/class/net/{DEV}")).exists() {
        run("ip", &["link", "add", DEV, "type", "ipip", "external"])?;
        eprintln!("egress: made the tunnel {DEV}");
    }
    let mtu = (mtu - 20).to_string();
    run("ip", &["link", "set", DEV, "mtu", &mtu, "up"])?;
    let addrs = run("ip", &["-j", "addr", "show", "dev", DEV])?;
    let (want, _) = DEV_ADDR.split_once('/').unwrap_or((DEV_ADDR, ""));
    if !addrs.contains(&format!("\"{want}\"")) {
        run(
            "ip",
            &["addr", "add", DEV_ADDR, "dev", DEV, "scope", "link"],
        )?;
    }
    std::fs::write(format!("/proc/sys/net/ipv4/conf/{DEV}/rp_filter"), "2")
        .ctx("set the tunnel's reverse path check")?;
    Ok(())
}

/// Each of this module's chains jumped to from its hook; nat's before
/// flannel's masquerade, which would hide the pod's address.
fn jumps() -> Result<()> {
    for (table, hook, chain) in [
        ("mangle", "PREROUTING", CHAIN),
        ("mangle", "POSTROUTING", MSS_CHAIN),
        ("filter", "FORWARD", FWD_CHAIN),
    ] {
        if run("iptables", &["-t", table, "-C", hook, "-j", chain]).is_err() {
            run("iptables", &["-t", table, "-I", hook, "1", "-j", chain])?;
        }
    }
    let rules = run("iptables", &["-t", "nat", "-S", "POSTROUTING"])?;
    let lines: Vec<&str> = rules.lines().collect();
    let ours = lines
        .iter()
        .position(|l| l.ends_with(&format!("-j {NAT_CHAIN}")));
    let flannel = lines.iter().position(|l| l.contains("FLANNEL-POSTRTG"));
    let first = match (ours, flannel) {
        (Some(o), Some(f)) => o < f,
        (Some(_), None) => true,
        (None, _) => false,
    };
    if !first {
        if ours.is_some() {
            run(
                "iptables",
                &["-t", "nat", "-D", "POSTROUTING", "-j", NAT_CHAIN],
            )?;
        }
        run(
            "iptables",
            &["-t", "nat", "-I", "POSTROUTING", "1", "-j", NAT_CHAIN],
        )?;
    }
    Ok(())
}

fn hex(v: &Value) -> Option<u32> {
    let s = v.as_str()?;
    u32::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

/// The policy rules in this module's range made what `plan` wants.
fn sync_rules(plan: &Plan) -> Result<()> {
    let want = wanted_rules(plan);
    let have: Value =
        serde_json::from_str(&run("ip", &["-j", "-4", "rule", "show"])?).ctx("parse ip rule")?;
    let range = REPLY_TABLE..=TABLE + MAX_IPS as u32;
    let mut there = BTreeSet::new();
    for r in have.as_array().into_iter().flatten() {
        let Some(prio) = r["priority"].as_u64().map(|p| p as u32) else {
            continue;
        };
        if !range.contains(&prio) {
            continue;
        }
        let rule = (
            prio,
            hex(&r["fwmark"]).unwrap_or_default(),
            hex(&r["fwmask"]).unwrap_or(u32::MAX),
            r["table"]
                .as_str()
                .and_then(|t| t.parse().ok())
                .unwrap_or_default(),
        );
        if want.contains(&rule) {
            there.insert(rule);
        } else {
            run("ip", &["-4", "rule", "del", "priority", &prio.to_string()])?;
        }
    }
    for (prio, mark, mask, table) in want.difference(&there) {
        run(
            "ip",
            &[
                "-4",
                "rule",
                "add",
                "fwmark",
                &format!("{mark:#x}/{mask:#x}"),
                "lookup",
                &table.to_string(),
                "priority",
                &prio.to_string(),
            ],
        )?;
    }
    Ok(())
}

/// The routes in this module's tables made what `plan` wants.
fn sync_routes(plan: &Plan) -> Result<()> {
    let want = wanted_routes(plan);
    let all: Value =
        serde_json::from_str(&run("ip", &["-j", "-4", "route", "show", "table", "all"])?)
            .ctx("parse ip route")?;
    let range = REPLY_TABLE..=TABLE + MAX_IPS as u32;
    for r in all.as_array().into_iter().flatten() {
        let Some(table) = r["table"].as_str().and_then(|t| t.parse::<u32>().ok()) else {
            continue;
        };
        if !range.contains(&table) {
            continue;
        }
        let key = route_key(r);
        if want.get(&table).is_some_and(|t| t.contains_key(&key)) {
            continue;
        }
        let mut args = vec!["-4".to_string(), "route".into(), "del".into()];
        args.extend(key.split_whitespace().map(str::to_string));
        args.extend(["table".into(), table.to_string()]);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run("ip", &args)?;
    }
    for (table, routes) in &want {
        for words in routes.values() {
            let mut args = vec!["-4", "route", "replace"];
            args.extend(words.iter().map(String::as_str));
            let t = table.to_string();
            args.extend(["table", t.as_str()]);
            run("ip", &args)?;
        }
    }
    Ok(())
}

/// Makes the host do what `plan` says. With nothing to do and nothing
/// done before, it touches no firewall table.
fn apply(plan: &Plan) -> Result<()> {
    let ours = run("iptables", &["-t", "mangle", "-S", CHAIN]).is_ok();
    if !plan.is_empty() {
        tunnel()?;
    }
    if !plan.is_empty() || ours {
        restore(&render(plan))?;
    }
    if !plan.is_empty() {
        jumps()?;
    }
    sync_rules(plan)?;
    sync_routes(plan)
}

/// What the module thread shares with the daemon: how its last try went.
type Status = Arc<Mutex<Option<String>>>;

#[derive(Default)]
pub struct Egress {
    status: Status,
    /// Wakes the thread up; none until it's started.
    wake: Option<Sender<()>>,
}

impl Module for Egress {
    fn name(&self) -> &'static str {
        "egress"
    }

    fn reconcile(&mut self, force: bool) -> Result<()> {
        let settings = kube::Settings::load(kube::SETTINGS_PATH)?;
        if !settings.enabled {
            return Ok(());
        }
        match &self.wake {
            Some(wake) if force => {
                let _ = wake.send(());
            }
            Some(_) => {}
            None => {
                let (tx, rx) = mpsc::channel();
                let me = node_name(&settings);
                let status = self.status.clone();
                let watch = tx.clone();
                std::thread::Builder::new()
                    .name("egress".into())
                    .spawn(move || converge_loop(&me, &status, &rx))
                    .ctx("start the egress thread")?;
                std::thread::Builder::new()
                    .name("egress-watch".into())
                    .spawn(move || watch_nodes(&watch))
                    .ctx("start the egress watch")?;
                self.wake = Some(tx);
            }
        }
        match self.status.lock().ok().and_then(|s| s.clone()) {
            Some(e) => bail!("{e}"),
            None => Ok(()),
        }
    }

    fn stop(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Converges on every change of the Nodes and every minute.
fn converge_loop(me: &str, status: &Status, wake: &mpsc::Receiver<()>) {
    let mut done: Option<Plan> = None;
    let mut said: Option<String> = None;
    let mut full = true;
    loop {
        let result = converge(me, &mut done, full);
        let now = result.as_ref().err().map(|e| e.to_string());
        if now != said {
            if let Some(e) = &now {
                eprintln!("egress: {e}");
            }
            said = now.clone();
        }
        if let Ok(mut s) = status.lock() {
            *s = now;
        }
        full = match wake.recv_timeout(Duration::from_secs(60)) {
            Ok(()) => {
                // Let a burst of changes settle.
                std::thread::sleep(Duration::from_millis(300));
                while wake.try_recv().is_ok() {}
                false
            }
            Err(mpsc::RecvTimeoutError::Timeout) => true,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
    }
}

fn converge(me: &str, done: &mut Option<Plan>, full: bool) -> Result<()> {
    if !Path::new(KUBEPROXY_KUBECONFIG).exists() {
        return Ok(());
    }
    let out = match kubectl(KUBEPROXY_KUBECONFIG, &["get", "nodes", "-o", "json"]) {
        Ok(out) => out,
        // k3s isn't up yet; the kube module says so.
        Err(_) if done.is_none() => return Ok(()),
        Err(e) => return Err(e),
    };
    let nodes: Value = serde_json::from_str(&out).ctx("parse the nodes")?;
    let plan = plan(&nodes, me);
    if !full && done.as_ref() == Some(&plan) {
        return Ok(());
    }
    let changed = done.as_ref().map(Plan::describe) != Some(plan.describe());
    apply(&plan)?;
    if changed && (done.is_some() || !plan.is_empty()) {
        eprintln!("egress: {}", plan.describe());
    }
    *done = Some(plan);
    Ok(())
}

/// Wakes the converge loop on every change of a Node, for as long as the
/// loop runs.
fn watch_nodes(wake: &Sender<()>) {
    loop {
        if Path::new(KUBEPROXY_KUBECONFIG).exists()
            && let Ok(mut child) = Command::new(K3S_BIN)
                .args([
                    "kubectl",
                    "--kubeconfig",
                    KUBEPROXY_KUBECONFIG,
                    "--request-timeout=0",
                    "get",
                    "nodes",
                    "--watch-only",
                    "-o",
                    "name",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
        {
            if let Some(out) = child.stdout.take() {
                for _ in BufReader::new(out).lines().map_while(std::io::Result::ok) {
                    if wake.send(()).is_err() {
                        let _ = child.kill();
                        return;
                    }
                }
            }
            let _ = child.wait();
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn nodes() -> Value {
        let egress = r#"[{"ip":"198.51.100.9","traffic":[{"sources":["10.42.3.65","x; rm"],"ports":[25]}]}]"#;
        json!({"items": [
            {"metadata": {"name": "w-1"}, "spec": {"podCIDR": "10.42.3.0/24"},
             "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
            {"metadata": {"name": "w-2", "annotations": {ANNOTATION: egress}},
             "spec": {"podCIDR": "10.42.1.0/24"},
             "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
            {"metadata": {"name": "cp-1"}, "spec": {"podCIDR": "10.42.0.0/24"}},
        ]})
    }

    #[test]
    fn a_node_sends_the_picked_traffic_to_the_holder() {
        let p = plan(&nodes(), "w-1");
        assert!(p.holds.is_empty());
        assert_eq!(p.sends.len(), 1);
        let s = &p.sends[0];
        assert_eq!(
            (s.mark, s.table, s.gateway.as_str()),
            (0x0100_0000, 1130, "10.42.1.0")
        );
        assert_eq!(
            s.rules[0].sources,
            ["10.42.3.65"],
            "what isn't an address is dropped"
        );
        let rules = render(&p);
        assert!(
            rules.contains(
                "-A UZ_EGRESS -i cni0 -s 10.42.3.65/32 -p tcp -m multiport --dports 25 -j MARK \
             --set-xmark 0x1000000/0xf000000"
            ),
            "{rules}"
        );
        assert!(rules.contains("-A UZ_EGRESS_NAT -m mark --mark 0x1000000/0xf000000 -j ACCEPT"));
        assert!(!rules.contains("SNAT"));
        let routes = wanted_routes(&p);
        assert_eq!(
            routes[&1130]["default"].join(" "),
            "default encap ip dst 10.42.1.0 dev uzegress"
        );
        assert!(routes[&1130].contains_key("throw 10.0.0.0/8"));
        assert_eq!(
            wanted_rules(&p).into_iter().collect::<Vec<_>>(),
            [(1130, 0x0100_0000, MASK, 1130)]
        );
    }

    #[test]
    fn the_holder_sends_it_from_the_ip_and_the_replies_back_through_the_tunnel() {
        let p = plan(&nodes(), "w-2");
        assert!(p.sends.is_empty());
        assert_eq!(p.holds[0].ip, "198.51.100.9");
        assert_eq!(
            p.peers,
            [
                ("10.42.0.0/24".to_string(), "10.42.0.0".to_string()),
                ("10.42.3.0/24".to_string(), "10.42.3.0".to_string())
            ]
        );
        let rules = render(&p);
        assert!(
            rules.contains("-j SNAT --to-source 198.51.100.9"),
            "{rules}"
        );
        assert!(rules.contains("-A UZ_EGRESS -i uzegress -s 10.42.3.65/32 -p udp"));
        assert!(rules.contains("--ctstate NEW -m mark --mark 0x0/0xf000000 -j DROP"));
        let routes = wanted_routes(&p);
        assert_eq!(
            routes[&REPLY_TABLE]["10.42.3.0/24"].join(" "),
            "10.42.3.0/24 encap ip dst 10.42.3.0 dev uzegress"
        );
        // The tunnel's own packets to the gateway mustn't loop into it.
        assert!(routes[&REPLY_TABLE].contains_key("throw 10.42.3.0/32"));
    }

    #[test]
    fn no_egress_ip_is_nothing_to_do() {
        let mut n = nodes();
        n["items"][1]["metadata"]["annotations"] = json!({});
        let p = plan(&n, "w-1");
        assert!(p.is_empty());
        assert!(wanted_routes(&p).is_empty());
        assert!(!render(&p).contains("-A "));
    }

    #[test]
    fn routes_read_back_key_like_the_wanted_ones() {
        assert_eq!(
            route_key(&json!({"dst": "default", "dev": "uzegress"})),
            "default"
        );
        assert_eq!(
            route_key(&json!({"type": "throw", "dst": "10.0.0.0/8"})),
            "throw 10.0.0.0/8"
        );
        assert_eq!(
            route_key(&json!({"type": "throw", "dst": "10.42.3.0"})),
            "throw 10.42.3.0/32"
        );
        assert_eq!(route_key(&json!({"dst": "10.42.3.0/24"})), "10.42.3.0/24");
    }
}
