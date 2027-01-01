// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz net forget`: a server's address is forgotten on this machine once
//! the server left its cluster.
//!
//! The autoscaler replaces servers by itself, and the provider gives their
//! addresses to others. What uz wrote here for the old server would then
//! steer traffic for the new one: an ssh entry, a mesh route into a tunnel
//! that doesn't pass it on any more, a node's part in the inventory.
//!
//! What left is never a guess. The autoscaler keeps the addresses of its
//! cluster's servers, and when each left ([`ADDRESSES_KEY`] in the
//! [`STATUS`] ConfigMap); only an address in that book, and on no server
//! of any cluster now, is one to forget ([`Known::whose`]).
//!
//! And only what uz wrote itself goes: an ssh entry that is to the letter
//! what uz writes ([`uz_wrote`]) and older than the server's leaving, the
//! routes of a config `uz net mesh apply` delivered, the inventory's
//! `uzcode_kube`. Everything else that names such an address stays and is
//! said. The ssh settings are copied before one is touched.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::Value;

use crate::config::{self, Config};
use crate::error::{Context, Result};
use crate::inventory::{self, Inventory};
use crate::kube_groups::{CONFIG, CONFIG_KEY, NAMESPACE};

/// Where the autoscaler says how its groups are (`uz::kube::groups::STATUS`),
/// and the key there of the addresses its cluster has and had
/// (`uz::kube::groups::ADDRESSES_KEY`).
pub const STATUS: &str = "node-groups-status";
pub const ADDRESSES_KEY: &str = "addresses.json";

/// The first line of a config `uz net mesh apply` delivered.
pub const DELIVERED: &str = "# Written by `uz net mesh apply` for ";

/// One address in the autoscaler's book.
#[derive(Debug, Clone, Deserialize)]
struct Booked {
    name: String,
    #[serde(default)]
    left: Option<i64>,
}

/// A server that left its cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    pub name: String,
    /// When, in seconds since the epoch.
    pub at: i64,
}

/// Whose an address is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Whose {
    /// A cluster's now: which server or Floating IP, in words.
    Ours(String),
    /// A server's that left, and nobody's here since.
    Left(Left),
    /// No cluster knows it.
    Nobodys,
}

/// What the clusters here say of their addresses.
#[derive(Debug, Default)]
pub struct Known {
    ours: BTreeMap<IpAddr, String>,
    left: BTreeMap<IpAddr, Left>,
    /// The kubeconfig contexts that answered, and those that didn't.
    pub asked: Vec<String>,
    pub silent: Vec<String>,
}

impl Known {
    /// Ask every cluster of the kubeconfig.
    pub fn gather() -> Known {
        let mut known = Known::default();
        let contexts = kubectl(&["config", "get-contexts", "-o", "name"]).unwrap_or_default();
        for context in contexts.lines().map(str::trim).filter(|c| !c.is_empty()) {
            let ask = |args: &[&str]| -> Option<Value> {
                let mut all = vec!["--context", context, "--request-timeout=15s"];
                all.extend(args);
                let out = kubectl(&all)?;
                match out.trim() {
                    "" => Some(Value::Null),
                    text => serde_json::from_str(text).ok(),
                }
            };
            let config = |name: &str| {
                let missing = "--ignore-not-found";
                ask(&[
                    "-n",
                    NAMESPACE,
                    "get",
                    "configmap",
                    name,
                    missing,
                    "-o",
                    "json",
                ])
            };
            let answers = ask(&["get", "nodes", "-o", "json"])
                .and_then(|nodes| Some((nodes, config(CONFIG)?, config(STATUS)?)));
            match answers {
                Some((nodes, groups, status)) => {
                    known.take(
                        context,
                        &nodes,
                        groups["data"][CONFIG_KEY].as_str().unwrap_or_default(),
                        status["data"][ADDRESSES_KEY].as_str().unwrap_or_default(),
                    );
                    known.asked.push(context.to_string());
                }
                None => known.silent.push(context.to_string()),
            }
        }
        known
    }

    /// What the cluster of `context` says: its `nodes` (`kubectl get nodes
    /// -o json`), its node `groups` and the autoscaler's `book`, both JSON
    /// (empty for a cluster that has none).
    pub fn take(&mut self, context: &str, nodes: &Value, groups: &str, book: &str) {
        let mut ours = |address: &str, what: String| {
            if let Ok(ip) = address.parse::<IpAddr>() {
                self.ours.entry(ip).or_insert(what);
            }
        };
        for node in nodes["items"].as_array().into_iter().flatten() {
            let name = node["metadata"]["name"].as_str().unwrap_or_default();
            for address in node["status"]["addresses"].as_array().into_iter().flatten() {
                let address = address["address"].as_str().unwrap_or_default();
                ours(address, format!("{name}, a node of {context}"));
            }
        }
        let groups: Value = serde_json::from_str(groups).unwrap_or_default();
        for (group, spec) in groups.as_object().into_iter().flatten() {
            for ip in spec["floating_ips"].as_array().into_iter().flatten() {
                let purpose = ip["for"].as_str().unwrap_or("no purpose");
                ours(
                    ip["ip"].as_str().unwrap_or_default(),
                    format!("the Floating IP of {group} in {context} ({purpose})"),
                );
            }
        }
        let book: BTreeMap<String, Booked> = serde_json::from_str(book).unwrap_or_default();
        for (address, booked) in book {
            match booked.left {
                None => ours(&address, format!("{}, a server of {context}", booked.name)),
                Some(at) => {
                    if let Ok(ip) = address.parse::<IpAddr>() {
                        let name = booked.name;
                        self.left.entry(ip).or_insert(Left { name, at });
                    }
                }
            }
        }
    }

    pub fn whose(&self, ip: IpAddr) -> Whose {
        if let Some(what) = self.ours.get(&ip) {
            return Whose::Ours(what.clone());
        }
        match self.left.get(&ip) {
            Some(left) => Whose::Left(left.clone()),
            None => Whose::Nobodys,
        }
    }

    /// The addresses to forget: of servers that left, on none now.
    pub fn gone(&self) -> BTreeMap<IpAddr, Left> {
        self.left
            .iter()
            .filter(|(ip, _)| !self.ours.contains_key(ip))
            .map(|(ip, left)| (*ip, left.clone()))
            .collect()
    }
}

/// kubectl's output, `None` when it failed. It never asks anything: the
/// login it runs has no terminal here.
fn kubectl(args: &[&str]) -> Option<String> {
    let out = Command::new("kubectl")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The addresses outside the tunnel's own network that `cfg` sends into
/// the tunnel, or passes on: what a server that left must not be among. A
/// range is no server's, so it isn't one of them.
pub fn steered(cfg: &Config) -> BTreeSet<IpAddr> {
    let own = crate::net::Prefix::parse(&cfg.interface.address).ok();
    let gateways = cfg
        .peers
        .iter()
        .flat_map(|p| &p.gateway)
        .chain(&cfg.gateway)
        .filter_map(|g| config::parse_gateway(g).ok())
        .map(|g| g.cidr());
    cfg.peers
        .iter()
        .flat_map(|p| p.allowed_ips.iter().cloned())
        .chain(gateways)
        .filter_map(|cidr| one_address(&cidr))
        .filter(|ip| match ip {
            IpAddr::V4(v4) => !own.is_some_and(|o| o.contains(*v4)),
            IpAddr::V6(_) => true,
        })
        .collect()
}

/// The address a CIDR of one address (or a bare address) is.
fn one_address(cidr: &str) -> Option<IpAddr> {
    let (ip, bits) = cidr.split_once('/').unwrap_or((cidr, ""));
    let ip: IpAddr = ip.parse().ok()?;
    let whole = if ip.is_ipv4() { "32" } else { "128" };
    (bits.is_empty() || bits == whole).then_some(ip)
}

/// Take `gone` out of what `cfg` steers and passes on. Returns what went;
/// a peer's last address stays, as WireGuard wants one.
pub fn unsteer(cfg: &mut Config, gone: &BTreeSet<IpAddr>) -> BTreeSet<IpAddr> {
    let before = steered(cfg);
    let goes = |cidr: &str| one_address(cidr).is_some_and(|ip| gone.contains(&ip));
    let passes_on = |g: &String| config::parse_gateway(g).is_ok_and(|g| goes(&g.cidr()));
    for peer in &mut cfg.peers {
        if peer.allowed_ips.iter().any(|c| !goes(c)) {
            peer.allowed_ips.retain(|c| !goes(c));
        }
        peer.gateway.retain(|g| !passes_on(g));
    }
    cfg.gateway.retain(|g| !passes_on(g));
    let after = steered(cfg);
    before.difference(&after).copied().collect()
}

/// `uz net mesh forget ADDRESS...`, as root on the host: take the
/// addresses out of a config `uz net mesh apply` delivered. The daemon
/// there follows the file within a minute. One driven by hand is its
/// owner's, and stays as it is.
pub fn forget_routes(path: &str, gone: &BTreeSet<IpAddr>) -> Result<BTreeSet<IpAddr>> {
    let text = fs::read_to_string(path).with_ctx(|| format!("read {path}"))?;
    if !text.starts_with(DELIVERED) {
        bail!("{path} wasn't delivered by `uz net mesh apply`, so it's yours to change");
    }
    let mut cfg = Config::load(path)?;
    let went = unsteer(&mut cfg, gone);
    if !went.is_empty() {
        let header: String = text
            .lines()
            .take_while(|l| l.starts_with('#'))
            .map(|l| format!("{l}\n"))
            .collect();
        cfg.save_under(&format!("{header}\n"), path)?;
    }
    Ok(went)
}

/// An ssh `Host` block with an address of its own.
#[derive(Debug, PartialEq, Eq)]
pub struct SshEntry {
    pub hosts: String,
    pub address: IpAddr,
}

/// The `Host` blocks of an ssh config whose `HostName` is an address.
pub fn ssh_entries(text: &str) -> Vec<SshEntry> {
    let mut out = Vec::new();
    let mut hosts: Option<String> = None;
    for line in text.lines().map(str::trim) {
        let Some((key, value)) = line.split_once(|c: char| c.is_whitespace() || c == '=') else {
            continue;
        };
        let value = value.trim_matches(|c: char| c.is_whitespace() || c == '=' || c == '"');
        match key.to_ascii_lowercase().as_str() {
            "host" => hosts = Some(value.to_string()),
            "match" => hosts = None,
            "hostname" => {
                if let (Some(hosts), Ok(address)) = (&hosts, value.parse()) {
                    let hosts = hosts.clone();
                    out.push(SshEntry { hosts, address });
                }
            }
            _ => {}
        }
    }
    out
}

/// Whether `text` is, to the letter, an ssh entry uz writes: the
/// assistant's server tools (`lib/bot`, under its old name too) or `uz vm`.
/// A line more, less or different is someone's own, and so is the file.
pub fn uz_wrote(text: &str) -> bool {
    let Some((first, rest)) = text.split_once('\n') else {
        return false;
    };
    let word = |s: &str| !s.is_empty() && !s.contains(char::is_whitespace);
    // The lines' starts, in order; the last one may be left out.
    let lines = |keys: &[&str], optional: &str| {
        let mut lines = rest.lines().peekable();
        keys.iter().all(|key| {
            lines
                .next()
                .and_then(|l| l.strip_prefix(key))
                .is_some_and(word)
        }) && (lines.peek().is_none()
            || (!optional.is_empty()
                && lines
                    .next()
                    .and_then(|l| l.strip_prefix(optional))
                    .is_some_and(word)
                && lines.next().is_none()))
    };
    let tools = [("uz", "uzcode"), ("uc", "usecode")]
        .iter()
        .any(|(short, long)| {
            first
                .strip_prefix(&format!("# Written by {short}-agent-mcp"))
                .is_some_and(|rest| {
                    rest.is_empty()
                        || rest
                            .strip_prefix(&format!(" for {long} server "))
                            .is_some_and(word)
                })
        });
    if tools {
        let keys = ["Host ", "  Hostname ", "  IdentityFile ", "  User "];
        return lines(&keys, "  ProxyJump ");
    }
    let keys = [
        "Host ",
        "    HostName ",
        "    User ",
        "    Port ",
        "    IdentityFile ",
    ];
    first == "# Written by uz vm" && lines(&keys, "")
}

/// The addresses a line names, in any spelling around them
/// (`tcp:22:1.2.3.4`, `1.2.3.4:51820`, `[2001:db8::1]:6443`).
fn named(line: &str) -> Vec<IpAddr> {
    let v4 = line
        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .filter_map(|w| w.parse::<Ipv4Addr>().ok())
        .map(IpAddr::V4);
    let v6 = line
        .split(|c: char| !(c.is_ascii_hexdigit() || c == ':'))
        .filter_map(|w| w.parse::<Ipv6Addr>().ok())
        .map(IpAddr::V6);
    v4.chain(v6).collect()
}

/// What a run does and where.
pub struct Options {
    pub home: PathBuf,
    /// Say what would go, and touch nothing.
    pub dry_run: bool,
    /// Say only what went and what failed, for the timer.
    pub quiet: bool,
}

/// What a run found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// What uz wrote, and is gone (or would be).
    pub forgotten: Vec<String>,
    /// What names such an address and stays: a person's, or unclear.
    pub stays: Vec<String>,
    /// What should have gone and couldn't.
    pub failed: Vec<String>,
}

/// Forget the servers that left on this machine.
pub fn run(options: &Options) -> Result<()> {
    let known = Known::gather();
    if known.asked.is_empty() {
        if options.quiet && known.silent.is_empty() {
            return Ok(());
        }
        bail!("no cluster answered, so nothing is known to have left; nothing was touched");
    }
    let mut report = Report::default();
    if known.silent.is_empty() {
        forget_nodes(options, &known, &mut report);
        forget_mesh(options, &known, &mut report);
    } else {
        // The address may be on that cluster now.
        report.stays.push(format!(
            "mesh routes and the inventory, whatever they name: {} doesn't answer",
            known.silent.join(", ")
        ));
    }
    forget_ssh(options, &known, &mut report);
    told_hosts(options, &known, &mut report);
    told_lists(options, &known, &mut report);

    let went = if options.dry_run {
        "would forget"
    } else {
        "forgot"
    };
    for line in &report.forgotten {
        println!("{went} {line}");
    }
    if !options.quiet {
        for line in &report.stays {
            println!("stays: {line}");
        }
        if report == Report::default() {
            println!(
                "nothing here names a server that left ({} known to have left {})",
                known.gone().len(),
                known.asked.join(", ")
            );
        }
    }
    if !report.failed.is_empty() {
        bail!("{}", report.failed.join("; "));
    }
    Ok(())
}

/// The ssh entries for servers that left: those uz wrote go, once the ssh
/// settings are copied.
pub fn forget_ssh(options: &Options, known: &Known, report: &mut Report) {
    let gone = known.gone();
    let ssh = options.home.join(".ssh");
    let mut files = vec![ssh.join("config")];
    for dir in [ssh.join("config.d"), "/etc/ssh/ssh_config.d".into()] {
        let mut found: Vec<PathBuf> = fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|f| f.path())
            .filter(|p| p.is_file())
            .collect();
        found.sort();
        files.extend(found);
    }
    let mut goes: Vec<(PathBuf, String)> = Vec::new();
    for file in files {
        let Ok(text) = fs::read_to_string(&file) else {
            continue;
        };
        let shown = file.display();
        for entry in ssh_entries(&text) {
            let SshEntry { hosts, address } = &entry;
            if let Some(left) = gone.get(address) {
                let what = format!(
                    "{shown}: ssh {hosts} goes to {address}, which {}",
                    said(left)
                );
                if !uz_wrote(&text) {
                    report
                        .stays
                        .push(format!("{what}; it isn't as uz writes one"));
                } else if changed_at(&file).is_none_or(|at| at > left.at) {
                    report
                        .stays
                        .push(format!("{what}; it was written after that"));
                } else {
                    goes.push((file.clone(), what));
                }
            } else if uz_wrote(&text) {
                match known.whose(*address) {
                    Whose::Ours(what) if !what.starts_with(&format!("{hosts},")) => {
                        report.stays.push(format!(
                            "{shown}: ssh {hosts} goes to {address}, {what} now"
                        ))
                    }
                    Whose::Nobodys => report.stays.push(format!(
                        "{shown}: ssh {hosts} goes to {address}, which no cluster here knows"
                    )),
                    _ => {}
                }
            }
        }
    }
    if goes.is_empty() {
        return;
    }
    if options.dry_run {
        report
            .forgotten
            .extend(goes.into_iter().map(|(_, what)| what));
        return;
    }
    let copy = match copy_ssh(&options.home) {
        Ok(copy) => copy,
        Err(e) => {
            report.failed.push(format!(
                "ssh entries stay, as copying them first failed: {e}"
            ));
            return;
        }
    };
    for (file, what) in goes {
        let removed = fs::remove_file(&file).map_err(|e| e.to_string());
        // One `uz vm` wrote as root, for everyone here.
        let removed = removed.or_else(|e| match file.starts_with("/etc") {
            true => as_root(&["rm".into(), file.display().to_string()])
                .map(drop)
                .map_err(|e| e.to_string()),
            false => Err(e),
        });
        match removed {
            Ok(()) => report
                .forgotten
                .push(format!("{what} (a copy is in {})", copy.display())),
            Err(e) => report
                .failed
                .push(format!("removing {}: {e}", file.display())),
        }
    }
}

fn said(left: &Left) -> String {
    format!("{} left on {}", left.name, day(left.at))
}

/// When a file was last written, in seconds since the epoch.
fn changed_at(file: &Path) -> Option<i64> {
    let at = fs::metadata(file).ok()?.modified().ok()?;
    Some(at.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64)
}

/// Copy the ssh settings (no keys) to a new directory of uz's state.
fn copy_ssh(home: &Path) -> Result<PathBuf> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let to = home.join(format!(
        ".local/state/uzcode/ssh-copies/{}-{now}",
        day(now as i64)
    ));
    let mut private = fs::DirBuilder::new();
    private.recursive(true).mode(0o700);
    for (from, to) in [
        (home.join(".ssh/config.d"), to.join("config.d")),
        ("/etc/ssh/ssh_config.d".into(), to.join("etc-ssh_config.d")),
    ] {
        private
            .create(&to)
            .with_ctx(|| format!("create {}", to.display()))?;
        for file in fs::read_dir(&from).into_iter().flatten().flatten() {
            let path = file.path();
            if path.is_file() {
                fs::copy(&path, to.join(file.file_name()))
                    .with_ctx(|| format!("copy {}", path.display()))?;
            }
        }
    }
    for name in ["config", "known_hosts"] {
        let from = home.join(".ssh").join(name);
        if from.is_file() {
            fs::copy(&from, to.join(name)).with_ctx(|| format!("copy {}", from.display()))?;
        }
    }
    Ok(to)
}

/// A host key known for an address that left: ssh wrote it, for uz or for
/// you, so it stays. Whoever has the address next has another key, and ssh
/// will refuse it until this one is gone.
fn told_hosts(options: &Options, known: &Known, report: &mut Report) {
    let file = options.home.join(".ssh/known_hosts");
    if options.quiet || !file.is_file() {
        return;
    }
    for (ip, left) in known.gone() {
        let found = Command::new("ssh-keygen")
            .args(["-F", &ip.to_string(), "-f"])
            .arg(&file)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .is_ok_and(|out| out.status.success() && !out.stdout.is_empty());
        if found {
            report.stays.push(format!(
                "{}: the host key of {ip}, which {}; ssh wrote it, and `ssh-keygen -R {ip}` \
                 takes it out",
                file.display(),
                said(&left)
            ));
        }
    }
}

/// The user config's settings that name an address that left: allow-lists,
/// gateways, hosts. They were given by hand, so they stay.
fn told_lists(options: &Options, known: &Known, report: &mut Report) {
    if options.quiet {
        return;
    }
    let gone = known.gone();
    let config = options.home.join(".config/uzcode");
    let mut files: Vec<PathBuf> = fs::read_dir(config.join("inventory/host_vars"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|f| f.path())
        .collect();
    files.extend(
        fs::read_dir(config.join("kube"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|d| d.path().join("groups.yaml")),
    );
    files.sort();
    for file in files {
        let text = fs::read_to_string(&file).unwrap_or_default();
        for (i, line) in text.lines().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            for ip in named(line) {
                if let Some(left) = gone.get(&ip) {
                    report.stays.push(format!(
                        "{}:{}: names {ip}, which {}",
                        file.display(),
                        i + 1,
                        said(left)
                    ));
                }
            }
        }
    }
}

/// The inventory's Kubernetes hosts that left: `uzcode_kube`, which `uz
/// kube` keeps, goes, so the next `uz net mesh apply` doesn't steer their
/// addresses again. The hosts themselves stay.
fn forget_nodes(options: &Options, known: &Known, report: &mut Report) {
    let Some(mut inv) = inventory::find()
        .ok()
        .and_then(|d| Inventory::load(&d).ok())
    else {
        return;
    };
    let nodes: Vec<_> = inv
        .hosts
        .iter()
        .filter(|h| !h.kube.is_empty())
        .cloned()
        .collect();
    for host in nodes {
        let Some(ip) = crate::apply::public_ipv4(&host) else {
            continue;
        };
        let Whose::Left(left) = known.whose(ip.into()) else {
            continue;
        };
        let what = format!(
            "that {} is a Kubernetes node, in the inventory: its address {ip} is the one {}",
            host.name,
            said(&left)
        );
        if options.dry_run {
            report.forgotten.push(what);
            continue;
        }
        match inv.set_kube(&host.name, "") {
            Ok(_) => report.forgotten.push(what),
            Err(e) => report.failed.push(e.to_string()),
        }
    }
}

/// This machine's mesh routes to servers that left.
fn forget_mesh(options: &Options, known: &Known, report: &mut Report) {
    let text = match read_as_root(config::DEFAULT_PATH) {
        Ok(Some(text)) => text,
        Ok(None) => return,
        Err(e) => {
            report.failed.push(format!("the mesh's routes: {e}"));
            return;
        }
    };
    let Ok(cfg) = toml::from_str::<Config>(&text) else {
        report
            .failed
            .push(format!("{} doesn't read", config::DEFAULT_PATH));
        return;
    };
    // A gateway that names the address itself was written by hand.
    let by_hand: BTreeSet<IpAddr> = inventory::find()
        .ok()
        .and_then(|d| Inventory::load(&d).ok())
        .into_iter()
        .flat_map(|inv| inv.hosts)
        .flat_map(|h| h.gateway)
        .filter_map(|g| config::parse_gateway(&g).ok())
        .filter_map(|g| one_address(&g.cidr()))
        .collect();
    let delivered = text.starts_with(DELIVERED);
    let mut goes = Vec::new();
    for ip in steered(&cfg) {
        let Whose::Left(left) = known.whose(ip) else {
            continue;
        };
        let what = format!("the mesh's route to {ip}, which {}", said(&left));
        if by_hand.contains(&ip) {
            report
                .stays
                .push(format!("{what}; a gateway in the inventory names it"));
        } else if !delivered {
            let path = config::DEFAULT_PATH;
            report
                .stays
                .push(format!("{what}; {path} was written by hand"));
        } else {
            goes.push((ip.to_string(), what));
        }
    }
    if goes.is_empty() {
        return;
    }
    if !options.dry_run {
        let mesh = std::env::current_exe()
            .ok()
            .map(|exe| exe.with_file_name("uz-net-mesh"))
            .filter(|exe| exe.is_file())
            .unwrap_or_else(|| "uz-net-mesh".into());
        let mut args = vec![mesh.display().to_string(), "forget".to_string()];
        args.extend(goes.iter().map(|(ip, _)| ip.clone()));
        if let Err(e) = as_root(&args) {
            report.failed.push(format!("the mesh's routes: {e}"));
            return;
        }
    }
    report
        .forgotten
        .extend(goes.into_iter().map(|(_, what)| what));
}

/// The output of a command run as root: itself, else through `sudo -n`.
pub fn as_root(args: &[String]) -> Result<String> {
    // SAFETY: geteuid is always safe to call and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    let mut command = Command::new(if root { args[0].as_str() } else { "sudo" });
    if root {
        command.args(&args[1..]);
    } else {
        command.arg("-n").args(args);
    }
    let out = command
        .stdin(Stdio::null())
        .output()
        .with_ctx(|| format!("run {}", args[0]))?;
    if !out.status.success() {
        let said = String::from_utf8_lossy(&out.stderr);
        bail!("{} as root: {}", args[0], said.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// A root-only file's text, `None` when there is none.
fn read_as_root(path: &str) -> Result<Option<String>> {
    let script = format!("if [ -e {path} ]; then cat {path}; fi");
    let text = as_root(&["sh".into(), "-c".into(), script])?;
    Ok((!text.is_empty()).then_some(text))
}

/// What `uz net mesh status` says of the addresses `cfg` steers: whose
/// each is, and that one of no cluster's shouldn't be there.
pub fn status(cfg: &Config, known: &Known) -> String {
    let steered = steered(cfg);
    if steered.is_empty() {
        return String::new();
    }
    let mut out = String::from("\naddresses it steers:\n");
    if known.asked.is_empty() {
        out.push_str("  not checked: no cluster answered (run it as yourself, not as root)\n");
    }
    for ip in steered {
        let whose = match known.whose(ip) {
            Whose::Ours(what) => what,
            Whose::Left(left) => {
                format!("NO CLUSTER'S: {}; `uz net forget`", said(&left))
            }
            Whose::Nobodys if known.asked.is_empty() => String::new(),
            Whose::Nobodys => "NO CLUSTER'S: none here knows it".to_string(),
        };
        out.push_str(format!("  {ip}  {whose}").trim_end());
        out.push('\n');
    }
    if !known.silent.is_empty() {
        out.push_str(&format!("  not asked: {}\n", known.silent.join(", ")));
    }
    out
}

/// The config [`status`] is about, read as root when it takes that.
pub fn config_as_root(path: &str) -> Result<Config> {
    match read_as_root(path)? {
        Some(text) => toml::from_str(&text).with_ctx(|| format!("parse {path}")),
        None => Ok(Config::default()),
    }
}

/// The day `at` (seconds since the epoch) is, in UTC: `2026-12-20`.
fn day(at: i64) -> String {
    // Howard Hinnant's civil_from_days.
    let z = at.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const AT: i64 = 1_797_768_085; // 2026-12-20

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn known() -> Known {
        let nodes = json!({"items": [{
            "metadata": {"name": "workers-a"},
            "status": {"addresses": [
                {"type": "InternalIP", "address": "192.0.2.10"},
                {"type": "Hostname", "address": "workers-a"},
            ]},
        }]});
        let groups = json!({"controllers": {"floating_ips": [
            {"ip": "192.0.2.1", "for": "api"}, {"for": "egress"},
        ]}});
        let book = json!({
            "192.0.2.10": {"name": "workers-a"},
            "192.0.2.20": {"name": "bastion-x"},
            "198.51.100.3": {"name": "cp-3", "left": AT},
            "2001:db8::3": {"name": "cp-3", "left": AT},
            // Given to the cluster again: it's the node's now.
            "192.0.2.1": {"name": "cp-old", "left": AT},
        });
        let mut known = Known::default();
        known.take("core", &nodes, &groups.to_string(), &book.to_string());
        known.asked.push("core".into());
        known
    }

    #[test]
    fn an_address_is_gone_only_when_the_book_says_so_and_no_cluster_has_it() {
        let known = known();
        let ours = |a: &str| matches!(known.whose(ip(a)), Whose::Ours(_));
        assert!(ours("192.0.2.10") && ours("192.0.2.20") && ours("192.0.2.1"));
        assert_eq!(known.whose(ip("203.0.113.9")), Whose::Nobodys);
        let gone: Vec<IpAddr> = known.gone().into_keys().collect();
        assert_eq!(gone, [ip("198.51.100.3"), ip("2001:db8::3")]);
        // A cluster without groups or a book has nothing that left.
        let mut bare = Known::default();
        bare.take("home", &json!({"items": []}), "", "");
        assert!(bare.gone().is_empty());
    }

    fn mesh() -> Config {
        toml::from_str(
            r#"
            [wireguard]
            interface = "wg-uzcode"
            address = "10.10.0.2/24"
            [[peer]]
            name = "bastion"
            public_key = "k"
            allowed_ips = ["10.10.0.1/32", "192.0.2.1/32", "198.51.100.3/32", "203.0.113.0/24"]
            gateway = ["tcp:6443:192.0.2.1", "tcp:22:198.51.100.3"]
            "#,
        )
        .unwrap()
    }

    #[test]
    fn the_status_says_whose_each_steered_address_is() {
        let text = status(&mesh(), &known());
        assert!(text.contains("192.0.2.1  the Floating IP of controllers in core (api)"));
        assert!(text.contains("198.51.100.3  NO CLUSTER'S: cp-3 left on 2026-12-20"));
        assert!(!text.contains("10.10.0.1") && !text.contains("203.0.113.0"));
        let unasked = status(&mesh(), &Known::default());
        assert!(unasked.contains("not checked") && !unasked.contains("NO CLUSTER"));
        assert_eq!(status(&Config::default(), &known()), "");
    }

    #[test]
    fn a_route_to_a_server_that_left_goes_and_the_others_stay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let path = path.to_str().unwrap();
        let write = |header: &str| {
            mesh().save_under(header, path).unwrap();
        };
        let gone = [ip("198.51.100.3")].into();

        // Written by hand: refused, and as it was.
        write("# my own\n");
        assert!(forget_routes(path, &gone).is_err());
        assert_eq!(Config::load(path).unwrap().peers[0].gateway.len(), 2);

        write(&format!("{DELIVERED}laptop.\n"));
        assert_eq!(forget_routes(path, &gone).unwrap(), gone);
        let peer = &Config::load(path).unwrap().peers[0];
        assert_eq!(peer.gateway, ["tcp:6443:192.0.2.1"]);
        assert_eq!(
            peer.allowed_ips,
            ["10.10.0.1/32", "192.0.2.1/32", "203.0.113.0/24"]
        );
        assert!(fs::read_to_string(path).unwrap().starts_with(DELIVERED));
        assert!(forget_routes(path, &gone).unwrap().is_empty());
    }

    const OURS: &str = "# Written by uc-agent-mcp for usecode server 6ce4-c6\nHost cp-3\n  \
                        Hostname 198.51.100.3\n  IdentityFile ~/.ssh/id_ed25519\n  User root\n";

    #[test]
    fn only_an_entry_to_the_letter_is_uzs() {
        assert!(uz_wrote(OURS));
        assert!(uz_wrote(&format!("{OURS}  ProxyJump shadow\n")));
        assert!(uz_wrote(&OURS.replace(
            "uc-agent-mcp for usecode server 6ce4-c6",
            "uz-agent-mcp"
        )));
        let vm = "# Written by uz vm\nHost a\n    HostName 1.2.3.4\n    User vm\n    Port 22\n    \
                  IdentityFile ~/.ssh/id_ed25519\n";
        assert!(uz_wrote(vm));
        for other in [
            // No marker, no server, a line more, one changed, two hosts.
            OURS.split_once('\n').unwrap().1.to_string(),
            OURS.replace(" 6ce4-c6", ""),
            format!("{OURS}  Port 2222\n"),
            format!("{OURS}# mine now\n"),
            OURS.replace("  User root\n", "  User root\n  ForwardAgent yes\n"),
            OURS.replace("Host cp-3", "Host cp-3 three"),
            format!("{OURS}{OURS}"),
            format!("{vm}    Compression yes\n"),
            String::new(),
        ] {
            assert!(!uz_wrote(&other), "{other}");
        }
    }

    #[test]
    fn ssh_entries_uz_wrote_go_and_a_persons_stay() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".ssh/config.d");
        fs::create_dir_all(&dir).unwrap();
        let by_hand = "Host three\n  HostName 198.51.100.3\n  User me\n";
        let old = UNIX_EPOCH + std::time::Duration::from_secs(AT as u64 - 1000);
        let put = |name: &str, text: &str, old_one: bool| {
            let file = fs::File::create(dir.join(name)).unwrap();
            fs::write(dir.join(name), text).unwrap();
            if old_one {
                file.set_modified(old).unwrap();
            }
        };
        put("cp-3", OURS, true);
        put("three", by_hand, true);
        put("again", &OURS.replace("cp-3", "again"), false);
        put(
            "workers-a",
            &OURS
                .replace("cp-3", "workers-a")
                .replace("198.51.100.3", "192.0.2.10"),
            true,
        );
        fs::write(home.path().join(".ssh/config"), "Include config.d/*\n").unwrap();
        let options = |dry_run| Options {
            home: home.path().into(),
            dry_run,
            quiet: false,
        };

        let mut dry = Report::default();
        forget_ssh(&options(true), &known(), &mut dry);
        assert_eq!(dry.forgotten.len(), 1);
        assert!(dir.join("cp-3").exists());
        assert!(!home.path().join(".local").exists());

        let mut report = Report::default();
        forget_ssh(&options(false), &known(), &mut report);
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(report.forgotten[0].contains("ssh cp-3 goes to 198.51.100.3"));
        assert_eq!(report.stays.len(), 2, "{report:?}");
        assert!(!dir.join("cp-3").exists());
        assert_eq!(fs::read_to_string(dir.join("three")).unwrap(), by_hand);
        assert!(dir.join("again").exists() && dir.join("workers-a").exists());
        let copies = home.path().join(".local/state/uzcode/ssh-copies");
        let copy = fs::read_dir(copies).unwrap().next().unwrap().unwrap();
        let kept = copy.path().join("config.d/cp-3");
        assert_eq!(fs::read_to_string(kept).unwrap(), OURS);
        assert!(copy.path().join("config").exists());
    }

    #[test]
    fn a_line_names_addresses_however_they_are_spelled() {
        assert_eq!(named("  - tcp:22:198.51.100.3"), [ip("198.51.100.3")]);
        assert_eq!(named("endpoint: 198.51.100.3:51820"), [ip("198.51.100.3")]);
        assert_eq!(named("- 2001:db8::3"), [ip("2001:db8::3")]);
        assert!(named("size: 3 # at 12:30").is_empty());
        assert_eq!(day(AT), "2026-12-20");
        assert_eq!(day(0), "1970-01-01");
    }
}
