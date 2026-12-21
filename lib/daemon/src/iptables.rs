// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Manages the DNAT/forwarding rules for the `[[service]]` entries that
//! are forward rules ([`crate::config::Service::is_forward`]). All rules
//! live in three dedicated chains, jumped to from the built-in ones, so
//! they can be applied and torn down without touching any other firewall
//! rules on the host.

use std::process::Command;

use crate::config::{Config, Service};
use crate::error::{Context, Result};
use crate::net::{join_host_port, split_host_port};
use crate::wg::run;

/// Chain names uz net mesh owns exclusively, one per hook it needs.
const PRE_CHAIN: &str = "UZ_DAEMON_PRE"; // nat/PREROUTING: DNAT forward rules
const POST_CHAIN: &str = "UZ_DAEMON_POST"; // nat/POSTROUTING: masquerade
const FWD_CHAIN: &str = "UZ_DAEMON_FWD"; // filter/FORWARD: accept tunnel traffic

/// A (table, builtin chain, owned chain) hookpoint.
const JUMPS: [(&str, &str, &str); 3] = [
    ("nat", "PREROUTING", PRE_CHAIN),
    ("nat", "POSTROUTING", POST_CHAIN),
    ("filter", "FORWARD", FWD_CHAIN),
];

/// (Re)build uz net mesh's chains from `cfg`. Safe to call repeatedly; it
/// replaces any previous uz net mesh ruleset atomically-enough (flush, then
/// rebuild) for a rarely-changed forwarding table.
pub fn apply(cfg: &Config) -> Result<()> {
    flush()?;

    for (table, builtin, owned) in JUMPS {
        run("iptables", &["-t", table, "-N", owned])
            .with_ctx(|| format!("create chain {owned}"))?;
        run("iptables", &["-t", table, "-A", builtin, "-j", owned])
            .with_ctx(|| format!("hook {owned} into {table}/{builtin}"))?;
    }

    for s in cfg.forwards() {
        let rule = preroute(s).with_ctx(|| format!("service {:?}", s.name))?;
        let argv: Vec<&str> = rule.iter().map(String::as_str).collect();
        run("iptables", &argv).with_ctx(|| format!("service {:?}: apply DNAT rule", s.name))?;
    }

    let iface = &cfg.interface.name;
    run(
        "iptables",
        &[
            "-t",
            "nat",
            "-A",
            POST_CHAIN,
            "-o",
            iface,
            "-j",
            "MASQUERADE",
        ],
    )
    .ctx("masquerade")?;
    let source = gateway_source(cfg);
    for rule in gateway_rules(cfg, source.as_deref())? {
        let argv: Vec<&str> = rule.iter().map(String::as_str).collect();
        run("iptables", &argv).ctx("gateway rule")?;
    }
    if cfg.gateway.is_empty() {
        run("iptables", &["-A", FWD_CHAIN, "-i", iface, "-j", "ACCEPT"])
            .ctx("forward accept (in)")?;
    }
    run("iptables", &["-A", FWD_CHAIN, "-o", iface, "-j", "ACCEPT"]).ctx("forward accept (out)")?;

    Ok(())
}

/// The address a bastion's passed-on traffic leaves with
/// ([`Config::gateway_source`]), when it's one of this host's: on an
/// interface now, or one of the Floating IPs the address module puts
/// there (it runs right after the mesh). `None` for the outgoing
/// interface's own address.
fn gateway_source(cfg: &Config) -> Option<String> {
    let source = cfg.gateway_source.as_str();
    if source.is_empty() {
        return None;
    }
    let floating = crate::address::Settings::load(crate::address::SETTINGS_PATH)
        .map(|s| s.floating_ips)
        .unwrap_or_default();
    let on_interfaces = Command::new("ip")
        .args(["-o", "-4", "addr", "show"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mine = floating.iter().any(|ip| ip == source) || has_address(&on_interfaces, source);
    if !mine {
        eprintln!(
            "mesh: gateway_source {source} isn't an address of this host; what it passes on \
             leaves with the interface's own address"
        );
    }
    mine.then(|| source.to_string())
}

/// Whether `ip -o -4 addr show` lists `ip`.
fn has_address(listing: &str, ip: &str) -> bool {
    listing.lines().any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        words
            .iter()
            .position(|w| *w == "inet")
            .and_then(|i| words.get(i + 1))
            .and_then(|a| a.split('/').next())
            == Some(ip)
    })
}

/// A bastion's rules: what comes in through the tunnel is passed on to
/// its gateway destinations only, and everything else from the tunnel is
/// dropped - so a member can't use the bastion to reach anywhere else.
/// What it passes on leaves with `source` (SNAT), its Floating IP, so the
/// allow-lists naming that address match whichever server holds it; with
/// none, with the outgoing interface's own address (MASQUERADE). Empty
/// without a gateway.
fn gateway_rules(cfg: &Config, source: Option<&str>) -> Result<Vec<Vec<String>>> {
    let gateways = cfg.gateways()?;
    if gateways.is_empty() {
        return Ok(Vec::new());
    }
    let iface = cfg.interface.name.as_str();
    let tunnel = cfg.interface.address.as_str();
    let words = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut rules = vec![words(&[
        "-A",
        FWD_CHAIN,
        "-i",
        iface,
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ])];
    for g in &gateways {
        let comment = format!("uz-daemon:gateway:{}:{}", g.destination, g.port);
        rules.push(words(&[
            "-A",
            FWD_CHAIN,
            "-i",
            iface,
            "-p",
            &g.proto,
            "-d",
            &g.destination,
            "--dport",
            &g.port,
            "-j",
            "ACCEPT",
            "-m",
            "comment",
            "--comment",
            &comment,
        ]));
        rules.push(words(&[
            "-t",
            "nat",
            "-A",
            POST_CHAIN,
            "-s",
            tunnel,
            "-p",
            &g.proto,
            "-d",
            &g.destination,
            "--dport",
            &g.port,
        ]));
        let last = rules.last_mut().expect("just pushed");
        match source {
            Some(ip) => last.extend(words(&["-j", "SNAT", "--to-source", ip])),
            None => last.extend(words(&["-j", "MASQUERADE"])),
        }
        last.extend(words(&["-m", "comment", "--comment", &comment]));
        // What the bastion itself sends there (kubectl in an admin shell,
        // #140) leaves from the same address, the one let in.
        if let Some(ip) = source {
            rules.push(words(&[
                "-t",
                "nat",
                "-A",
                POST_CHAIN,
                "-m",
                "addrtype",
                "--src-type",
                "LOCAL",
                "-p",
                &g.proto,
                "-d",
                &g.destination,
                "--dport",
                &g.port,
                "-j",
                "SNAT",
                "--to-source",
                ip,
                "-m",
                "comment",
                "--comment",
                &comment,
            ]));
        }
    }
    rules.push(words(&["-A", FWD_CHAIN, "-i", iface, "-j", "DROP"]));
    Ok(rules)
}

/// Remove uz net mesh's jump rules and chains, if present. A no-op (not an
/// error) if nothing was ever applied.
pub fn flush() -> Result<()> {
    for (table, builtin, owned) in JUMPS {
        let _ = run("iptables", &["-t", table, "-D", builtin, "-j", owned]); // may not exist
        let _ = run("iptables", &["-t", table, "-F", owned]); // must be empty before -X
        let _ = run("iptables", &["-t", table, "-X", owned]);
    }
    Ok(())
}

/// uz net mesh's chains as text, for `uz net mesh status`.
pub fn ruleset() -> Result<String> {
    let mut b = String::new();
    for (table, _, owned) in JUMPS {
        let out = match Command::new("iptables")
            .args(["-t", table, "-L", owned, "-n", "-v"])
            .output()
        {
            Ok(out) if out.status.success() => out,
            _ => continue, // chain doesn't exist yet - nothing forwarded
        };
        b.push_str(&String::from_utf8_lossy(&out.stdout));
        b.push('\n');
    }
    if b.is_empty() {
        bail!("no uz-daemon iptables chains found");
    }
    Ok(b)
}

fn preroute(s: &Service) -> Result<Vec<String>> {
    let (host, port) =
        split_host_port(&s.remote_bind).with_ctx(|| format!("remote_bind {:?}", s.remote_bind))?;

    let mut args: Vec<String> = ["-t", "nat", "-A", PRE_CHAIN, "-p", s.protocol_or_default()]
        .iter()
        .map(|s| s.to_string())
        .collect();
    if !host.is_empty() && host != "0.0.0.0" && host != "*" {
        args.push("-d".into());
        args.push(host);
    }
    args.extend([
        "--dport".to_string(),
        port,
        "-j".into(),
        "DNAT".into(),
        "--to-destination".into(),
        join_host_port(&s.client_address, s.local_port as u16),
        "-m".into(),
        "comment".into(),
        "--comment".into(),
        format!("uz-daemon:{}", s.name),
    ]);
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wildcard_bind_gets_no_destination_match() {
        let rule = preroute(&Service {
            name: "web".into(),
            protocol: String::new(),
            remote_bind: "0.0.0.0:443".into(),
            client_address: "10.10.0.3".into(),
            local_port: 8443,
        })
        .unwrap();

        assert!(!rule.contains(&"-d".to_string()), "{rule:?}");
        assert_eq!(rule[5], "tcp", "protocol defaults to tcp: {rule:?}");
        assert!(rule.contains(&"10.10.0.3:8443".to_string()), "{rule:?}");
        assert!(rule.contains(&"uz-daemon:web".to_string()), "{rule:?}");
    }

    #[test]
    fn a_bastion_passes_on_its_destinations_only() {
        let mut cfg = Config::default();
        cfg.interface.name = "wg-uz".into();
        cfg.interface.address = "10.10.0.1/24".into();
        assert!(gateway_rules(&cfg, None).unwrap().is_empty());

        cfg.gateway = vec!["tcp:6443:203.0.113.5".into()];
        let rules: Vec<String> = gateway_rules(&cfg, None)
            .unwrap()
            .iter()
            .map(|r| r.join(" "))
            .collect();
        assert!(
            rules[1].starts_with(
                "-A UZ_DAEMON_FWD -i wg-uz -p tcp -d 203.0.113.5 --dport 6443 -j ACCEPT"
            )
        );
        assert!(rules[2].starts_with(
            "-t nat -A UZ_DAEMON_POST -s 10.10.0.1/24 -p tcp -d 203.0.113.5 --dport 6443 -j \
             MASQUERADE"
        ));
        assert_eq!(rules.last().unwrap(), "-A UZ_DAEMON_FWD -i wg-uz -j DROP");

        // On its Floating IP, what it passes on leaves from that IP, so
        // the allow-lists naming it match after a replacement (#111).
        let rules: Vec<String> = gateway_rules(&cfg, Some("198.51.100.7"))
            .unwrap()
            .iter()
            .map(|r| r.join(" "))
            .collect();
        assert!(
            rules[2].starts_with(
                "-t nat -A UZ_DAEMON_POST -s 10.10.0.1/24 -p tcp -d 203.0.113.5 --dport 6443 -j \
                 SNAT --to-source 198.51.100.7 -m comment"
            ),
            "{rules:?}"
        );
        assert!(
            rules[3].starts_with(
                "-t nat -A UZ_DAEMON_POST -m addrtype --src-type LOCAL -p tcp -d 203.0.113.5 \
                 --dport 6443 -j SNAT --to-source 198.51.100.7"
            ),
            "{rules:?}"
        );
    }

    #[test]
    fn the_source_is_one_of_the_hosts_addresses() {
        let listing = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0    inet 81.27.109.188/22 brd 81.27.111.255 scope global eth0\\       valid_lft forever
2: eth0    inet 198.51.100.7/32 scope global eth0\\       valid_lft forever
";
        assert!(has_address(listing, "81.27.109.188"));
        assert!(has_address(listing, "198.51.100.7"));
        assert!(!has_address(listing, "198.51.100.70"));
        assert!(!has_address(listing, "81.27.111.255"));
    }

    #[test]
    fn a_specific_bind_address_is_matched_on() {
        let rule = preroute(&Service {
            name: "db".into(),
            protocol: "udp".into(),
            remote_bind: "203.0.113.10:5432".into(),
            client_address: "10.10.0.4".into(),
            local_port: 5432,
        })
        .unwrap();

        let d = rule.iter().position(|a| a == "-d").expect("-d missing");
        assert_eq!(rule[d + 1], "203.0.113.10");
    }
}
