// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz net firewall`: sets a host's inbound firewall policy from the
//! control node. See [`uz_daemon::firewall`] for the policy itself.
//!
//! Every change is worked out against the settings kept in the inventory
//! (`uzcode_firewall` in the host's host_vars; the host's current
//! /etc/uz/firewall.toml the first time), kept there, and delivered as a
//! [`Bundle`] the daemon on the host joins (so it writes the file itself
//! and reloads). It never touches a rule the daemon does not own.

use std::collections::HashMap;
use std::fs;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use uz_daemon::bundle::Bundle;
use uz_daemon::config::{self, Config};
use uz_daemon::error::{Context, Result};
use uz_daemon::firewall::{self, Settings, report};
use uz_daemon::flags::{usage_of, wants_help};
use uz_daemon::inventory::{self, Inventory};
use uz_daemon::kube;
use uz_daemon::remote::Target;
use uz_daemon::setup::BINARY_PATH;
use uz_daemon::{bail, err};

const USAGE: &str = "usage: uz net firewall COMMAND HOST [ARGS...]

Default-deny inbound firewall on a host, IPv4 and IPv6: everything but SSH
is closed unless allowed. Changes are kept in the inventory first
(uzcode_firewall in host_vars/HOST.yml of ~/.config/uzcode/inventory),
then written to /etc/uz/firewall.toml on the host and the daemon there
reloads, so the host never holds the only copy. On a Kubernetes node it
also closes the NodePorts (30000-32767) to all but the cluster; allow one
to open it.

  status [HOST...] [--raw]    what the live rules let in, from where and why;
                              without HOST, for every host of the inventory,
                              what they all share first and then what is
                              particular to some (--raw adds the iptables
                              rules themselves)
  allow HOST RULE...          add inbound exceptions; RULE is
                              \"<tcp|udp>:<port>[:<source>]\" (e.g. tcp:443,
                              udp:8000-8100:10.0.0.0/8, tcp:443:2001:db8::/32;
                              source defaults to any host, and an IPv4 or IPv6
                              source limits the rule to that family)
  unallow HOST RULE...        remove exceptions (matched as written)
  ssh-port HOST PORT          keep this port open for SSH (default: what
                              sshd reports, or 22)
  ssh-from HOST SOURCE...     only let these reach SSH: addresses, CIDRs,
                              host names (their public address) or DNS
                              names (looked up again every minute), e.g. a
                              bastion and your own; the list replaces the
                              last one. The mesh and the other Kubernetes
                              nodes get in either way
  ssh-from HOST --mesh        SSH from the mesh only (and, on a Kubernetes
                              node, the other nodes): closed on the public
                              address, as a bastion wants it (ADR-0001).
                              Only once this machine reaches HOST's SSH
                              over the tunnel; HOST's ssh alias then points
                              at its mesh address
  ssh-from HOST --anyone      let anyone reach SSH again (the default)
  wg-from HOST SOURCE...      only let these reach the WireGuard mesh's
                              port: the bastion's allow-list. Addresses,
                              CIDRs, host names or DNS names, e.g. your
                              home router's DDNS name, which the daemon on
                              HOST looks up again every minute, so a new
                              address at home gets in within one. The
                              list replaces the last one; the mesh's
                              members with an endpoint get in either way
  wg-from HOST --anyone       let anyone reach it again (the default)
  keep-on-stop HOST           keep the rules in force, and the mesh's
                              tunnel up, when the daemon stops (a crash,
                              a restart), instead of opening every port:
                              for a bastion, whose break-glass is moving
                              its address to a new host
  keep-on-stop HOST --off     open the host when the daemon stops again
                              (the default)
  limits HOST [KEY=VALUE...]  per-address limits on every port anyone may
                              reach (the sites, mail, DNS, the open allow
                              entries and whatever the cluster publishes,
                              git over SSH among them): connections=N at
                              once (TCP), rate=N new ones a second after a
                              burst=N, ports=tcp:8443,... more ports to
                              limit. On by default (128 at once, 32 a
                              second, bursts of 128); without KEY, shows
                              them
  limits HOST --off|--on      turn the limits off, or on again
  limits HOST --default       back to the defaults
  enable HOST                 turn the default-deny policy on
  disable HOST                turn it off (open the host)
  save [HOST...]              keep what the hosts have now in the
                              inventory (settings made by hand, or before
                              the inventory kept them); without HOST,
                              every host of the inventory
  apply [HOST...]             deliver the settings kept in the inventory
                              to the hosts again; without HOST, every
                              host that has some kept

HOST is an inventory name or any ssh destination ([USER@]HOST or an alias
from ~/.ssh/config).";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("uz net firewall: error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    let (cmd, rest) = match args.split_first() {
        Some(pair) => pair,
        None => {
            eprintln!("{USAGE}");
            return Ok(());
        }
    };

    match cmd.as_str() {
        "help" | "-h" | "--help" => {
            println!("{USAGE}");
            Ok(())
        }
        "status" | "allow" | "unallow" | "ssh-port" | "ssh-from" | "wg-from" | "keep-on-stop"
        | "limits" | "enable" | "disable" | "save" | "apply"
            if wants_help(rest) =>
        {
            let section = usage_of(USAGE, &format!("  {cmd} "));
            let host = USAGE.rsplit("\n\n").next().unwrap_or_default();
            println!("usage: uz net firewall {cmd} ...\n\n{section}\n{host}");
            Ok(())
        }
        "status" => status(rest),
        "allow" => edit_list(rest, true),
        "unallow" => edit_list(rest, false),
        "ssh-port" => ssh_port(rest),
        "ssh-from" => ssh_from(rest),
        "wg-from" => wg_from(rest),
        "keep-on-stop" => keep_on_stop(rest),
        "limits" => limits(rest),
        "enable" => set_enabled(rest, true),
        "disable" => set_enabled(rest, false),
        "save" => save(rest),
        "apply" => apply(rest),
        other => bail!("{USAGE}\n\nunknown command {other:?}"),
    }
}

/// The first argument plus the rest, or the usage error.
fn split<'a>(args: &'a [String], usage: &str) -> Result<(&'a str, &'a [String])> {
    match args.split_first() {
        Some((host, rest)) if !host.is_empty() => Ok((host, rest)),
        _ => bail!("{usage}"),
    }
}

/// Marks the sections of what [`gather`] reads on a host in one go.
const SECTION: &str = "@@uz-section ";

/// How long the cluster view waits for a host to let it in before it
/// counts it as unreachable.
const DEADLINE: Duration = Duration::from_secs(30);

fn status(args: &[String]) -> Result<()> {
    let raw = args.iter().any(|arg| arg == "--raw");
    let hosts: Vec<&str> = args
        .iter()
        .filter(|arg| *arg != "--raw")
        .map(String::as_str)
        .collect();
    if let Some(flag) = hosts.iter().find(|host| host.starts_with('-')) {
        bail!("usage: uz net firewall status [HOST...] [--raw]\n\nunknown option {flag:?}");
    }
    let names = inventory_names();

    // One host: its own report, with a table header.
    if let [name] = hosts.as_slice() {
        let target = reach(name)?;
        let found = gather(&target, name, &names)?;
        print!("{}", report::render(&found.host, &found.live));
        println!("limits: {}", found.limits);
        if raw {
            print!("{}", found.raw);
        }
        return Ok(());
    }

    // Many: every host of the inventory unless named, asked side by side.
    let hosts: Vec<String> = if hosts.is_empty() {
        let dir = inventory::find()
            .map_err(|e| err!("{e} (or name the hosts: uz net firewall status HOST...)"))?;
        Inventory::load(&dir)?
            .hosts
            .into_iter()
            .map(|host| host.name)
            .collect()
    } else {
        hosts.iter().map(|host| host.to_string()).collect()
    };
    let results: Vec<(String, Result<Gathered>)> = std::thread::scope(|scope| {
        let jobs: Vec<_> = hosts
            .iter()
            .map(|name| {
                let names = &names;
                scope.spawn(move || {
                    let found = Target::reach_unattended(name, DEADLINE)
                        .and_then(|target| gather(&target, name, names));
                    (name.clone(), found)
                })
            })
            .collect();
        jobs.into_iter()
            .map(|job| job.join().expect("a status thread panicked"))
            .collect()
    });
    let views: Vec<report::View> = results
        .iter()
        .map(|(name, found)| match found {
            Ok(found) => report::view(&found.host, &found.live),
            Err(e) => report::View::unreachable(name, e.to_string()),
        })
        .collect();
    print!("{}", report::render_cluster(&views));
    if raw {
        for (name, found) in &results {
            if let Ok(found) = found {
                print!("\n{name}:{}", found.raw);
            }
        }
    }
    Ok(())
}

/// What [`gather`] learned about a host.
struct Gathered {
    host: report::Host,
    live: Vec<report::Live>,
    /// The chain as iptables prints it, for `--raw`.
    raw: String,
    /// The per-address limits in words, and whether they're in force.
    limits: String,
}

/// Read a host's firewall in one trip, as root: the settings, the live
/// rules of both families and whether INPUT jumps to them, the port sshd
/// listens on and the mesh and Kubernetes settings.
fn gather(target: &Target, name: &str, names: &HashMap<String, String>) -> Result<Gathered> {
    let mut script = format!(
        "echo '{SECTION}settings'; cat {} 2>/dev/null; ",
        firewall::SETTINGS_PATH
    );
    for family in firewall::FAMILIES {
        let tool = family.command();
        let chain = firewall::CHAIN;
        script.push_str(&format!(
            "echo '{SECTION}{tool}'; \
             if out=$({tool} -S {chain} 2>&1); then printf '%s\\n' \"$out\"; \
             else printf '{SECTION}error %s\\n' \"$out\"; fi; \
             if {tool} -C INPUT -j {chain} 2>/dev/null; then echo '{SECTION}hooked'; fi; \
             if {tool} -t mangle -C PREROUTING -j {nodeports} 2>/dev/null \
                && {tool} -t mangle -S {nodeports} 2>/dev/null | grep -q -- '-j DROP'; \
             then echo '{SECTION}nodeports'; fi; \
             if {tool} -t mangle -C PREROUTING -j {limits} 2>/dev/null; then \
             echo '{SECTION}limited'; {tool} -t mangle -S {limits} 2>/dev/null; fi; ",
            nodeports = firewall::NODEPORT_CHAIN,
            limits = firewall::LIMIT_CHAIN,
        ));
    }
    script.push_str(&format!(
        "echo '{SECTION}sshd'; sshd -T 2>/dev/null | awk '$1==\"port\"{{print $2; exit}}'; \
         echo '{SECTION}mesh'; cat {} 2>/dev/null; \
         echo '{SECTION}kube'; cat {} 2>/dev/null; true",
        config::DEFAULT_PATH,
        kube::SETTINGS_PATH
    ));
    let out = target.output_as_root(&["sh".into(), "-c".into(), script])?;
    let sections = sections(&out);
    let section = |key: &str| sections.get(key).map(String::as_str).unwrap_or_default();

    // An empty or missing settings file is the default policy.
    let settings = match section("settings").trim() {
        "" => Settings::default(),
        body => Settings::parse(body)?,
    };
    let mesh: Option<Config> = toml::from_str(section("mesh")).ok();
    let kube = kube::Settings::parse(section("kube")).unwrap_or_default();
    let ssh_port = settings
        .ssh_port
        .or_else(|| section("sshd").trim().parse().ok())
        .unwrap_or(22);

    let mut raw = String::new();
    let live: Vec<report::Live> = firewall::FAMILIES
        .iter()
        .map(|family| {
            let body = section(family.command());
            raw.push_str(&format!("\n{} -S {}:\n", family.command(), firewall::CHAIN));
            for line in body.lines().filter(|line| !line.starts_with(SECTION)) {
                raw.push_str(line);
                raw.push('\n');
            }
            let rules = match body
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{SECTION}error ")))
            {
                Some(error) => Err(error.trim().to_string()),
                None => Ok(report::parse_chain(body)),
            };
            report::Live {
                family: *family,
                rules,
                hooked: body.contains(&format!("{SECTION}hooked")),
                nodeports: body.contains(&format!("{SECTION}nodeports")),
            }
        })
        .collect();

    let mut names = names.clone();
    if let Some(cfg) = &mesh {
        names.extend(mesh_names(cfg));
    }
    // The DNS names among the sources, by what they resolve to here.
    for dns in settings.names(&Config::default()) {
        for addr in firewall::resolve(&dns) {
            names.entry(addr).or_insert_with(|| dns.clone());
        }
    }
    let host = report::Host {
        name: name.to_string(),
        enabled: settings.enabled,
        keep_on_stop: settings.keep_on_stop,
        ssh_port,
        allow: settings.allow.clone(),
        kube_node: kube.enabled,
        kube_api: kube.enabled && !kube.agent,
        kube_peers: if kube.enabled {
            kube.peers.clone()
        } else {
            Vec::new()
        },
        mesh: mesh.as_ref().filter(|cfg| cfg.mesh_enabled()).map(|cfg| {
            let port = u16::try_from(cfg.interface.listen_port).unwrap_or(0);
            (cfg.interface.name.clone(), port)
        }),
        names,
    };
    let limited = firewall::FAMILIES
        .iter()
        .all(|family| section(family.command()).contains(&format!("{SECTION}limited")));
    let limits = match (settings.enabled && settings.limits.enabled, limited) {
        (true, true) => settings.limits.describe(),
        (true, false) => format!(
            "{}, but not in force (the daemon hasn't applied them yet, or is older than this)",
            settings.limits.describe()
        ),
        (false, _) => "off".into(),
    };
    Ok(Gathered {
        host,
        live,
        raw,
        limits,
    })
}

/// What a script printed, split at the [`SECTION`] markers. The family
/// sections keep their own `error`, `hooked` and `nodeports` markers.
fn sections(out: &str) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut current = String::new();
    for line in out.lines() {
        if let Some(key) = line.strip_prefix(SECTION)
            && !key.starts_with("error ")
            && key != "hooked"
            && key != "nodeports"
        {
            current = key.to_string();
            map.entry(current.clone()).or_default();
            continue;
        }
        let body = map.entry(current.clone()).or_default();
        body.push_str(line);
        body.push('\n');
    }
    map
}

fn bare(addr: &str) -> String {
    addr.split('/').next().unwrap_or_default().to_string()
}

/// A host's mesh peers by name, from their endpoints and mesh addresses.
fn mesh_names(cfg: &Config) -> HashMap<String, String> {
    let mut names = HashMap::new();
    for peer in &cfg.peers {
        if let Some((host, _)) = peer.endpoint.rsplit_once(':') {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            names.insert(host.to_string(), peer.name.clone());
        }
        for ip in &peer.allowed_ips {
            names.insert(bare(ip), peer.name.clone());
        }
    }
    names
}

/// Host names by address, to name the sources of rules: the inventory's
/// hosts, by what they are reached at (their ssh_config `HostName` too)
/// and their mesh address.
fn inventory_names() -> HashMap<String, String> {
    let mut names = HashMap::new();
    let hosts = inventory::find()
        .ok()
        .and_then(|dir| Inventory::load(&dir).ok())
        .map(|inv| inv.hosts)
        .unwrap_or_default();
    for host in hosts {
        let reached = match host.ansible_host.as_str() {
            "" => host.name.as_str(),
            addr => addr,
        };
        if let Some(addr) = ssh_hostname(reached) {
            names.insert(addr, host.name.clone());
        }
        for addr in [&host.ansible_host, &host.address] {
            if !addr.is_empty() {
                names.insert(bare(addr), host.name.clone());
            }
        }
    }
    names
}

/// The `HostName` ssh_config gives `host`, as `ssh -G` works it out
/// (without connecting).
fn ssh_hostname(host: &str) -> Option<String> {
    ssh_option(host, "hostname")
}

/// The value ssh's config gives `key` (lowercase) for `host`, if any.
fn ssh_option(host: &str, key: &str) -> Option<String> {
    let out = Command::new("ssh")
        .args(["-G", host])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
        .map(|value| value.trim().to_string())
}

fn edit_list(args: &[String], add: bool) -> Result<()> {
    let usage = if add {
        "usage: uz net firewall allow HOST RULE..."
    } else {
        "usage: uz net firewall unallow HOST RULE..."
    };
    let (name, specs) = split(args, usage)?;
    if specs.is_empty() {
        bail!("{usage}");
    }
    // Check every spec before touching the host.
    for spec in specs {
        firewall::parse_allow(spec)?;
    }

    update(name, |settings| {
        for spec in specs {
            if add {
                if !settings.allow.contains(spec) {
                    settings.allow.push(spec.clone());
                }
            } else if let Some(i) = settings.allow.iter().position(|s| s == spec) {
                settings.allow.remove(i);
            }
        }
        settings.allow.sort();
        Ok(())
    })
}

fn ssh_port(args: &[String]) -> Result<()> {
    let (name, rest) = split(args, "usage: uz net firewall ssh-port HOST PORT")?;
    let port = rest
        .first()
        .ok_or_else(|| err!("usage: uz net firewall ssh-port HOST PORT"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| err!("{port:?} is not a port number"))?;
    if port == 0 {
        bail!("{port:?} is not a port number");
    }

    update(name, |settings| {
        settings.ssh_port = Some(port);
        Ok(())
    })
}

const SSH_FROM_USAGE: &str = "usage: uz net firewall ssh-from HOST (SOURCE... | --mesh | --anyone)";

/// Who may reach SSH on a host: the sources given (addresses, CIDRs or
/// host names, taken by their public address), the mesh only, or anyone
/// again.
fn ssh_from(args: &[String]) -> Result<()> {
    let (name, rest) = split(args, SSH_FROM_USAGE)?;
    let anyone = rest.iter().any(|a| a == "--anyone");
    let mesh = rest.iter().any(|a| a == "--mesh");
    let given: Vec<&String> = rest
        .iter()
        .filter(|a| *a != "--anyone" && *a != "--mesh")
        .collect();
    if let Some(flag) = given.iter().find(|a| a.starts_with("--")) {
        bail!("{SSH_FROM_USAGE}\n\nunknown option {flag:?}");
    }
    let sources = match (anyone, mesh, given.is_empty()) {
        (true, false, true) => None,
        // The mesh's interface takes everything, so no source is the
        // mesh only (and the nodes, by their own rules).
        (false, true, true) => Some(Vec::new()),
        (false, false, false) => {
            let mut sources = Vec::new();
            for from in given {
                let addr = source_address(from)?;
                if !sources.contains(&addr) {
                    sources.push(addr);
                }
            }
            Some(sources)
        }
        _ => bail!("{SSH_FROM_USAGE}"),
    };
    let tunnel = if mesh {
        Some(over_the_mesh(name)?)
    } else {
        None
    };
    update(name, |settings| {
        settings.ssh_from = sources;
        if !settings.ssh_via.is_empty() {
            eprintln!(
                "{name}: kept, but SSH comes in through the bastion {} only, as `uz net mesh \
                 apply` set it; ssh-from counts again once no bastion passes SSH on",
                settings.ssh_via.join(", ")
            );
        }
        Ok(())
    })?;
    if let Some(addr) = tunnel {
        point_alias(name, &addr);
    }
    Ok(())
}

/// The mesh address SSH on `name` is reached by once it takes the mesh
/// only - after making sure it is: `name` is in the mesh, and this
/// machine gets into its SSH over the tunnel now. Anything less would
/// lock everyone out.
fn over_the_mesh(name: &str) -> Result<String> {
    let host = uz_daemon::remote::inventory_host(name)
        .filter(|h| h.mesh_enabled && !h.address.is_empty())
        .ok_or_else(|| {
            err!(
                "{name} isn't in the mesh (no uzcode_mesh_enabled and uzcode_address in \
                 the inventory), so SSH from the mesh only would let nobody in"
            )
        })?;
    let addr = host.address.clone();
    let dest = match host.ansible_user.as_str() {
        "" => name.to_string(),
        user => format!("{user}@{name}"),
    };
    // Its host key is known by the name it's reached by now: check the
    // key under the tunnel against that one, so it's the same host.
    let known = ssh_option(name, "hostkeyalias")
        .or_else(|| ssh_hostname(name))
        .unwrap_or_else(|| name.to_string());
    let ok = Command::new("ssh")
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"])
        .args(["-o", &format!("HostName={addr}")])
        .args(["-o", &format!("HostKeyAlias={known}")])
        .args([&dest, "true"])
        .stdin(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        bail!(
            "can't reach {name}'s SSH over the tunnel ({addr}) from here, so SSH from the \
             mesh only would lock you out: is this machine in the mesh? `uz net mesh add \
             <this host>`, `uz net mesh apply`, then try `ssh -o HostName={addr} -o \
             HostKeyAlias={known} {dest}`"
        );
    }
    println!("{name}: SSH answers over the tunnel at {addr}");
    Ok(addr)
}

/// Point the ssh alias `uz vm` wrote for `name` at its mesh address
/// `addr`, keeping its public one in a comment for break-glass; or say
/// what to change when there is none to edit.
fn point_alias(name: &str, addr: &str) {
    let home = std::env::var("HOME").unwrap_or_default();
    let files = [
        format!("{home}/.ssh/config.d/{name}.conf"),
        format!("/etc/ssh/ssh_config.d/{name}.conf"),
    ];
    for file in &files {
        let Ok(body) = fs::read_to_string(file) else {
            continue;
        };
        let Some(new) = alias_at(&body, name, addr) else {
            continue;
        };
        if new == body {
            return;
        }
        match fs::write(file, new) {
            Ok(()) => println!("{name}: ssh {name} goes over the tunnel now ({file})"),
            Err(e) => eprintln!("note: can't write {file} ({e}); set HostName {addr} there"),
        }
        return;
    }
    if ssh_hostname(name).as_deref() != Some(addr) {
        eprintln!(
            "note: {name}'s SSH takes the mesh only now: reach it at {addr} (HostName {addr} \
             in its ssh alias, or ansible_host: {addr} in its host_vars)"
        );
    }
}

/// `body`, an ssh config file with `Host name`, with its HostName
/// pointed at `addr` and the address it had kept in a comment, and as
/// the name its host key is known by (unless it has one). `None` when
/// the file isn't `name`'s.
fn alias_at(body: &str, name: &str, addr: &str) -> Option<String> {
    let mut words = body
        .lines()
        .map(str::trim)
        .find(|l| l.to_ascii_lowercase().starts_with("host "))?
        .split_whitespace()
        .skip(1);
    if !words.any(|w| w == name) {
        return None;
    }
    let aliased = body.lines().any(|l| {
        l.trim_start()
            .to_ascii_lowercase()
            .starts_with("hostkeyalias")
    });
    let mut out = String::new();
    for line in body.lines() {
        let trimmed = line.trim_start();
        let mut parts = trimmed.split_whitespace();
        let key = parts.next().unwrap_or_default();
        match parts.next() {
            Some(old) if key.eq_ignore_ascii_case("hostname") && old != addr => {
                let indent = &line[..line.len() - trimmed.len()];
                out.push_str(&format!(
                    "{indent}# SSH takes the mesh only (uz net firewall ssh-from {name} --mesh);\n\
                     {indent}# its public address, for break-glass: {old}\n\
                     {indent}HostName {addr}\n"
                ));
                if !aliased {
                    out.push_str(&format!("{indent}HostKeyAlias {old}\n"));
                }
            }
            _ => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    Some(out)
}

const WG_FROM_USAGE: &str = "usage: uz net firewall wg-from HOST (SOURCE... | --anyone)";

/// Who may reach the WireGuard mesh's port on a host (a bastion): the
/// sources given, DNS names kept as names for the daemon to resolve
/// again every minute, or anyone again.
fn wg_from(args: &[String]) -> Result<()> {
    let (name, rest) = split(args, WG_FROM_USAGE)?;
    let anyone = rest.iter().any(|a| a == "--anyone");
    let given: Vec<&String> = rest.iter().filter(|a| *a != "--anyone").collect();
    let sources = match (anyone, given.is_empty()) {
        (true, true) => None,
        (false, false) => {
            let mut sources = Vec::new();
            for from in given {
                let source = source_address(from)?;
                if !sources.contains(&source) {
                    sources.push(source);
                }
            }
            Some(sources)
        }
        _ => bail!("{WG_FROM_USAGE}"),
    };
    update(name, |settings| {
        settings.wg_from = sources;
        Ok(())
    })
}

/// A source as a host sees it: an address or CIDR as given; a host's
/// public address - from the inventory, else what ssh resolves it to -
/// never its mesh address; or a DNS name of its own (a home router's
/// DDNS name), kept as the name, which the daemon resolves again every
/// minute.
fn source_address(from: &str) -> Result<String> {
    use std::net::{IpAddr, ToSocketAddrs};
    if from.parse::<IpAddr>().is_ok() || uz_daemon::net::parse_cidr(from).is_ok() {
        return Ok(from.to_string());
    }
    let inventory_host = inventory::find()
        .ok()
        .and_then(|dir| Inventory::load(&dir).ok())
        .and_then(|inv| inv.host(from).map(|h| h.ansible_host.clone()))
        .filter(|h| !h.is_empty());
    let alias = ssh_hostname(from).filter(|h| h != from);
    if inventory_host.is_none() && alias.is_none() && firewall::is_name(from) {
        let now = firewall::resolve(from);
        if now.is_empty() {
            bail!("{from} doesn't resolve to an address; is the name right?");
        }
        println!(
            "{from} is {} now; the daemon looks it up again every minute",
            now.join(", ")
        );
        return Ok(from.to_string());
    }
    let public = inventory_host.or(alias).unwrap_or_else(|| from.to_string());
    if public.parse::<IpAddr>().is_ok() {
        return Ok(public);
    }
    (public.as_str(), 0)
        .to_socket_addrs()
        .ok()
        .and_then(|mut addrs| addrs.find(|a| a.is_ipv4()))
        .map(|a| a.ip().to_string())
        .ok_or_else(|| err!("can't resolve {public} ({from}) to an address"))
}

const KEEP_ON_STOP_USAGE: &str = "usage: uz net firewall keep-on-stop HOST [--off]";

/// Whether the host keeps its rules (and tunnel) when its daemon stops.
fn keep_on_stop(args: &[String]) -> Result<()> {
    let (name, rest) = split(args, KEEP_ON_STOP_USAGE)?;
    let keep = match rest {
        [] => true,
        [off] if off == "--off" => false,
        _ => bail!("{KEEP_ON_STOP_USAGE}"),
    };
    update(name, |settings| {
        settings.keep_on_stop = keep;
        Ok(())
    })?;
    if keep {
        println!(
            "{name}: the rules stay in force when the daemon stops; after a reboot they are back \
             once it starts"
        );
    } else {
        println!("{name}: every port opens when the daemon stops");
    }
    Ok(())
}

const LIMITS_USAGE: &str = "usage: uz net firewall limits HOST \
    [connections=N] [rate=N] [burst=N] [ports=RULE,...] | --off | --on | --default";

/// The per-address limits on a host's public ports: shown, changed, off
/// or on, or back to the defaults.
fn limits(args: &[String]) -> Result<()> {
    let (name, rest) = split(args, LIMITS_USAGE)?;
    if rest.is_empty() {
        let target = reach(name)?;
        let settings = match stored_inventory(name)?
            .as_ref()
            .and_then(|inv| inv.host(name)?.firewall.clone())
        {
            Some(stored) => stored,
            None => read_settings(&target)?,
        };
        println!("{name}: limits {}", settings.limits.describe());
        if !settings.limits.ports.is_empty() {
            println!("{name}: also on {}", settings.limits.ports.join(", "));
        }
        return Ok(());
    }
    // Try the change on the defaults first, so a bad one stops before any
    // host is touched.
    let mut trial = firewall::Limits::default();
    change_limits(&mut trial, rest)?;
    trial.validate()?;
    update(name, |settings| {
        change_limits(&mut settings.limits, rest)?;
        settings.limits.validate()
    })?;
    Ok(())
}

/// What `limits`'s arguments (`--off`, `--on`, `--default` or
/// `KEY=VALUE`s) do to `limits`.
fn change_limits(limits: &mut firewall::Limits, args: &[String]) -> Result<()> {
    match args {
        [flag] if flag == "--off" => limits.enabled = false,
        [flag] if flag == "--on" => limits.enabled = true,
        [flag] if flag == "--default" => *limits = firewall::Limits::default(),
        sets => {
            for arg in sets {
                let Some((key, value)) = arg.split_once('=') else {
                    bail!("{LIMITS_USAGE}\n\nwant KEY=VALUE, not {arg:?}");
                };
                let number = || {
                    value
                        .parse::<u32>()
                        .map_err(|_| err!("{key}={value:?}: not a number"))
                };
                match key {
                    "connections" => limits.connections = number()?,
                    "rate" => limits.rate = number()?,
                    "burst" => limits.burst = number()?,
                    "ports" => {
                        limits.ports = value
                            .split(',')
                            .map(str::trim)
                            .filter(|p| !p.is_empty())
                            .map(String::from)
                            .collect();
                    }
                    other => bail!("{LIMITS_USAGE}\n\nunknown key {other:?}"),
                }
            }
        }
    }
    Ok(())
}

fn set_enabled(args: &[String], enabled: bool) -> Result<()> {
    let name = if enabled {
        split(args, "usage: uz net firewall enable HOST")?.0
    } else {
        split(args, "usage: uz net firewall disable HOST")?.0
    };
    update(name, |settings| {
        settings.enabled = enabled;
        Ok(())
    })
}

/// Change a host's settings: starting from the copy kept in the
/// inventory (`uzcode_firewall` in its host_vars), else from what the
/// host has now, keep the result there first and then have the daemon
/// pick it up. The host never holds the only copy. The host is how `uz
/// daemon reload` reaches one: through the inventory if it is there, as
/// an ssh destination if not.
fn update(name: &str, f: impl FnOnce(&mut Settings) -> Result<()>) -> Result<()> {
    let target = reach(name)?;
    let current = read_settings(&target)?;
    let mut inv = stored_inventory(name)?;
    let mut settings = match inv
        .as_ref()
        .and_then(|inv| inv.host(name)?.firewall.clone())
    {
        Some(mut stored) => {
            stored.ssh_via = current.ssh_via.clone();
            stored
        }
        None => current,
    };
    f(&mut settings)?;
    match inv.as_mut() {
        Some(inv) => {
            inv.set_firewall(name, &settings)?;
            println!("{name}: kept in {}", inv.host_vars_file(name).display());
        }
        None => eprintln!(
            "note: {name} is not in the inventory, so its settings are only on the host; \
             `uz daemon install {name}` adds it, then `uz net firewall save {name}`"
        ),
    }
    deliver(&target, name, &settings).map_err(|e| {
        err!("{e}\n\nthe settings are kept; `uz net firewall apply {name}` delivers them again")
    })?;
    println!("{name}: firewall settings updated");
    Ok(())
}

/// The inventory, when `name` is one of its hosts.
fn stored_inventory(name: &str) -> Result<Option<Inventory>> {
    let Ok(dir) = inventory::find() else {
        return Ok(None);
    };
    let inv = Inventory::load(&dir)?;
    Ok(inv.host(name).is_some().then_some(inv))
}

/// The hosts named, or every host of the inventory.
fn hosts_or_all(args: &[String], usage: &str) -> Result<(Inventory, Vec<String>)> {
    if let Some(flag) = args.iter().find(|a| a.starts_with('-')) {
        bail!("{usage}\n\nunknown option {flag:?}");
    }
    let dir = inventory::find()?;
    let inv = Inventory::load(&dir)?;
    let names = match args {
        [] => inv.hosts.iter().map(|h| h.name.clone()).collect(),
        named => {
            for name in named {
                if inv.host(name).is_none() {
                    bail!("{name} is not in the inventory; `uz daemon install {name}` adds it");
                }
            }
            named.to_vec()
        }
    };
    Ok((inv, names))
}

const SAVE_USAGE: &str = "usage: uz net firewall save [HOST...]";

/// Keep what the hosts have now in the inventory: for settings made
/// before the inventory kept them, or by hand on a host.
fn save(args: &[String]) -> Result<()> {
    let (mut inv, names) = hosts_or_all(args, SAVE_USAGE)?;
    let mut failed = 0;
    for name in &names {
        let current = match reach(name).and_then(|target| read_settings(&target)) {
            Ok(current) => current,
            Err(e) => {
                eprintln!("{name}: {e}");
                failed += 1;
                continue;
            }
        };
        match inv.set_firewall(name, &current)? {
            true => println!("{name}: kept in {}", inv.host_vars_file(name).display()),
            false => println!("{name}: already kept as it is"),
        }
    }
    if failed > 0 {
        bail!("{failed} of {} hosts not saved", names.len());
    }
    Ok(())
}

const APPLY_USAGE: &str = "usage: uz net firewall apply [HOST...]";

/// Deliver the settings kept in the inventory to the hosts, keeping the
/// `ssh_via` `uz net mesh apply` set on each.
fn apply(args: &[String]) -> Result<()> {
    let (inv, names) = hosts_or_all(args, APPLY_USAGE)?;
    let named = !args.is_empty();
    let mut failed = 0;
    for name in &names {
        let Some(stored) = inv.host(name).and_then(|h| h.firewall.clone()) else {
            if named {
                eprintln!(
                    "{name}: no firewall kept in the inventory; `uz net firewall save {name}` \
                     keeps what it has now"
                );
                failed += 1;
            }
            continue;
        };
        let result = reach(name).and_then(|target| {
            let current = read_settings(&target)?;
            let mut settings = stored;
            settings.ssh_via = current.ssh_via.clone();
            if settings.encode()? == current.encode()? {
                println!("{name}: already as kept");
                return Ok(());
            }
            deliver(&target, name, &settings)?;
            println!("{name}: firewall settings applied");
            Ok(())
        });
        if let Err(e) = result {
            eprintln!("{name}: {e}");
            failed += 1;
        }
    }
    if failed > 0 {
        bail!("{failed} of {} hosts not applied", names.len());
    }
    Ok(())
}

fn reach(name: &str) -> Result<Target> {
    Target::reach(name)
}

/// The host's current settings; an empty or missing file is the default
/// (default-deny, SSH only). Read as root: /etc/uz isn't the ssh user's to
/// read, and a file it can't read must not pass for a missing one - the
/// change would start from the default and drop every other setting.
fn read_settings(target: &Target) -> Result<Settings> {
    let body = target
        .output_as_root(&[
            "sh".into(),
            "-c".into(),
            format!("cat {} 2>/dev/null || true", firewall::SETTINGS_PATH),
        ])
        .ctx("read the firewall settings (root, through sudo -n)")?;
    if body.trim().is_empty() {
        return Ok(Settings::default());
    }
    Settings::parse(&body)
}

/// Hand the settings to the host's daemon through `uzcoded join`, the
/// same path `uz net mesh apply` uses, so the daemon writes the file and
/// reloads with an answer.
fn deliver(target: &Target, name: &str, settings: &Settings) -> Result<()> {
    let bundle = Bundle {
        host: name.to_string(),
        firewall: Some(settings.clone()),
        ..Bundle::default()
    };

    let local = tempfile::Builder::new()
        .prefix("uz-net-firewall-")
        .tempdir()
        .ctx("create a staging directory")?;
    let path = local.path().join("bundle.toml");
    fs::write(&path, bundle.encode()?).ctx("write the bundle")?;

    let dir = target.stage(&[("bundle.toml", path.as_path())])?;
    let result = target
        .run_as_root(&[
            BINARY_PATH.to_string(),
            "join".to_string(),
            format!("{dir}/bundle.toml"),
        ])
        .with_ctx(|| {
            format!(
                "join (if the daemon is missing or older than this, `uz daemon install {name}` \
                 first)"
            )
        });
    target.remove_all(&dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_take_flags_and_settings() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let mut l = firewall::Limits::default();
        change_limits(
            &mut l,
            &args(&["connections=64", "ports=tcp:2222, tcp:8443"]),
        )
        .unwrap();
        assert_eq!(l.connections, 64);
        assert_eq!(l.ports, ["tcp:2222", "tcp:8443"]);
        change_limits(&mut l, &args(&["--off"])).unwrap();
        assert!(!l.enabled);
        change_limits(&mut l, &args(&["--default"])).unwrap();
        assert!(l.is_default());
        for bad in [&["rate"][..], &["rate=fast"], &["speed=1"]] {
            assert!(change_limits(&mut l, &args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_alias_is_pointed_at_the_mesh_keeping_the_public_address() {
        let body = "Host bastion\n    HostName 81.27.109.188\n    User vm\n    Port 22\n";
        let new = alias_at(body, "bastion", "10.10.0.1").unwrap();
        assert!(new.contains("    HostName 10.10.0.1\n"), "{new}");
        assert!(new.contains("break-glass: 81.27.109.188"), "{new}");
        assert!(new.contains("    User vm\n"), "{new}");
        assert!(new.contains("    HostKeyAlias 81.27.109.188\n"), "{new}");
        assert!(!new.contains("HostName 81.27.109.188"), "{new}");
        // Again, nothing changes.
        assert_eq!(alias_at(&new, "bastion", "10.10.0.1").unwrap(), new);
        // Another host's file is left alone.
        assert!(alias_at(body, "cp-1", "10.10.0.2").is_none());
    }
}
