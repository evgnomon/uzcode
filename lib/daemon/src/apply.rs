// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz net mesh apply [NAME...]`: hands every mesh member (or just the
//! ones named) what the topology says it should have - its keypair and a
//! config.toml with every other member as a peer - by running
//! `uzcoded join` on it. The daemon there reloads and its mesh module
//! sets the mesh up; this only delivers.
//!
//! Then the hosts behind a bastion (a member's `uzcode_gateway` covers
//! their address), in the mesh or not: when the bastion passes SSH on to
//! one, its firewall settings get the bastion as the only way in to SSH
//! ([`Settings::ssh_via`]), and its daemon closes SSH to everyone else.
//! When the bastion stops passing SSH on, the host gets SSH back as its
//! own settings say.
//!
//! A member that can't be reached doesn't stop the others: it is
//! reported at the end, and picks the topology up on the next apply.

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::process::{Command, Stdio};

use crate::bundle::Bundle;
use crate::error::{Context, Result};
use crate::firewall::{self, Settings};
use crate::inventory::{self, Host, Inventory, Vault};
use crate::remote::Target;

pub fn run(args: &[String]) -> Result<()> {
    if args.iter().any(|a| a.starts_with('-')) {
        bail!("usage: uz net mesh apply [NAME...]");
    }
    let mut inv = Inventory::load(&inventory::find()?)?;
    inv.check_addresses()?;
    inv.expand_gateways(
        public_ipv4,
        &crate::kube_groups::user_api_ips(),
        &crate::kube_groups::user_edge_ips(),
    )?;

    for name in args {
        if inv.host(name).is_none() {
            bail!("{name} is not in the inventory");
        }
    }
    // A host named that is not in the mesh only gets its SSH locked to
    // the bastion in front of it, below.
    let names: Vec<String> = inv
        .members()
        .filter(|h| args.is_empty() || args.contains(&h.name))
        .map(|h| h.name.clone())
        .collect();
    if inv.members().next().is_none() {
        println!("no host has the mesh on yet; `uz net mesh add NAME` adds one");
        return Ok(());
    }

    // Every bundle is worked out before any host is touched, so a
    // topology problem stops the run before half the mesh has it.
    let bundles = if names.is_empty() {
        Vec::new()
    } else {
        let private_keys = Vault::new(&inv, "").private_keys()?;
        names
            .iter()
            .map(|n| Bundle::mesh_for_host(&inv, &private_keys, n))
            .collect::<Result<Vec<_>>>()?
    };

    let mut failed = Vec::new();
    for bundle in &bundles {
        println!("\n== {} ==", bundle.host);
        if let Err(e) = deliver(&inv, bundle) {
            eprintln!("{}: {e}", bundle.host);
            failed.push(bundle.host.clone());
        }
    }

    // Then the hosts behind a bastion: SSH only through it.
    let behind: Vec<&Host> = inv
        .hosts
        .iter()
        .filter(|h| args.is_empty() || args.contains(&h.name))
        .filter(|h| h.ansible_connection != "local")
        .filter(|h| public_ipv4(h).is_some_and(|ip| inv.behind_a_bastion(ip).unwrap_or(false)))
        .collect();
    for host in behind {
        println!("\n== {} (behind a bastion) ==", host.name);
        if let Err(e) = ssh_through_bastion(&inv, host) {
            eprintln!("{}: {e}", host.name);
            failed.push(host.name.clone());
        }
    }
    if !failed.is_empty() {
        bail!(
            "not applied on {}; the others have the new topology. Run `uz net mesh apply {}` \
             again once they are reachable",
            failed.join(", "),
            failed.join(" ")
        );
    }
    Ok(())
}

fn deliver(inv: &Inventory, bundle: &Bundle) -> Result<()> {
    let host = inv
        .host(&bundle.host)
        .expect("bundles are for inventory hosts");
    bundle.deliver(&Target::for_host(host)?)
}

/// Let SSH into `host` in only from the bastions that pass it on
/// ([`Settings::ssh_via`]), or hand SSH back to the host's own settings
/// when none does any more. The daemon there applies it. It only locks
/// once this machine itself comes in through a bastion, so a run can't
/// shut its own way in.
fn ssh_through_bastion(inv: &Inventory, host: &Host) -> Result<()> {
    let name = host.name.as_str();
    let public = public_ipv4(host).ok_or_else(|| err!("can't tell its public address"))?;
    let target = Target::for_host(host)?;

    // "client_ip client_port server_ip server_port", as sshd sees us.
    let conn = target.output("echo $SSH_CONNECTION")?;
    let words: Vec<&str> = conn.split_whitespace().collect();
    let [client, _, _, port] = words.as_slice() else {
        bail!("can't tell how this machine reaches it (no SSH_CONNECTION)");
    };
    let port: u16 = port
        .parse()
        .map_err(|_| err!("bad SSH_CONNECTION {conn:?}"))?;
    let mut want = inv.ssh_bastions(public, port)?;

    let mut settings = read_firewall(&target)?;
    if !settings.enabled && !want.is_empty() {
        eprintln!(
            "{name}: its firewall is off, so SSH stays open; `uz net firewall enable {name}`"
        );
    }
    let old = !want.is_empty()
        && !want.iter().any(|b| b == client)
        && settings.ssh_via.iter().any(|b| b == client);
    if old {
        // The bastion moved (onto its Floating IP, #122) and this machine
        // still comes through it at the old address: that stays let in
        // too, until a run comes through the new one and drops it.
        want.push(client.to_string());
    }
    if settings.ssh_via == want {
        match want.is_empty() {
            true => println!("{name}: no bastion passes SSH on to it"),
            false => println!("{name}: SSH only through {}", want.join(", ")),
        }
        return Ok(());
    }
    if !want.is_empty() && !want.iter().any(|b| b == client) {
        bail!(
            "not locking SSH to {}: this machine reaches {name} from {client}, not through the \
             bastion. Put it in the mesh (`uz net mesh add`), apply, and run this again",
            want.join(", ")
        );
    }
    if old {
        println!(
            "{name}: SSH from {client} too, where this machine still comes through the bastion, \
             until it comes through {}: apply again then",
            want[..want.len() - 1].join(", ")
        );
    }

    settings.ssh_via = want;
    Bundle {
        host: name.to_string(),
        firewall: Some(settings.clone()),
        ..Bundle::default()
    }
    .deliver(&target)?;
    match settings.ssh_via.is_empty() {
        true => println!("{name}: no bastion passes SSH on any more; SSH as its settings say"),
        false => println!("{name}: SSH only through {}", settings.ssh_via.join(", ")),
    }
    Ok(())
}

/// A host's firewall settings; none written yet is the default. Read as
/// root: /etc/uz isn't the ssh user's to read, and a file it can't read
/// must not pass for a missing one, or every other setting is dropped.
fn read_firewall(target: &Target) -> Result<Settings> {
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

/// After `uz kube` changed the cluster: record each host's part in it
/// (`roles`, as `(name, role)`, an empty role for a host that left) in
/// the inventory, and when a bastion follows the cluster (a
/// `kube-nodes` / `kube-controllers` gateway), apply, so it passes SSH
/// and the API on to the nodes as they are now and their SSH is let in
/// from it only. A host that left gets SSH back the usual way first,
/// while the bastion still reaches it. Hosts outside the inventory are
/// only noted.
pub fn follow_kube(roles: &[(&str, &str)]) -> Result<()> {
    let Ok(dir) = inventory::find() else {
        return Ok(());
    };
    let mut inv = Inventory::load(&dir)?;
    let mut changed = false;
    for (name, role) in roles {
        let Some(host) = inv.host(name).cloned() else {
            if !role.is_empty() && inv.follows_kube() {
                eprintln!(
                    "note: {name} is not in the inventory, so the bastion doesn't cover it; \
                     `uz daemon install {name}` adds it, then `uz net mesh apply`"
                );
            }
            continue;
        };
        if role.is_empty()
            && !host.kube.is_empty()
            && let Err(e) = release_ssh(&host)
        {
            eprintln!("{name}: couldn't hand SSH back to its own settings: {e}");
        }
        changed |= inv.set_kube(name, role)?;
    }
    if !changed || !inv.follows_kube() {
        return Ok(());
    }
    println!("\nThe bastion follows the cluster: uz net mesh apply");
    run(&[]).ctx("putting the bastion in front of the nodes (`uz net mesh apply` retries)")
}

/// Let SSH into `host` in the usual way again, its own settings, before
/// the bastion stops passing SSH on to it.
fn release_ssh(host: &Host) -> Result<()> {
    let target = Target::for_host(host)?;
    let mut settings = read_firewall(&target)?;
    if settings.ssh_via.is_empty() {
        return Ok(());
    }
    settings.ssh_via.clear();
    Bundle {
        host: host.name.clone(),
        firewall: Some(settings),
        ..Bundle::default()
    }
    .deliver(&target)?;
    println!("{}: SSH no longer only through the bastion", host.name);
    Ok(())
}

/// A host's public IPv4 address: its `ansible_host`, else what ssh
/// connects to for its name, resolved.
pub fn public_ipv4(host: &Host) -> Option<Ipv4Addr> {
    let addr = match host.ansible_host.as_str() {
        "" => ssh_hostname(&host.name).unwrap_or_else(|| host.name.clone()),
        a => a.to_string(),
    };
    if let Ok(ip) = addr.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    (addr.as_str(), 0)
        .to_socket_addrs()
        .ok()?
        .find_map(|a| match a.ip() {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        })
}

/// The `HostName` ssh connects to for `name`, from `ssh -G`.
fn ssh_hostname(name: &str) -> Option<String> {
    let out = Command::new("ssh")
        .args(["-G", name])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("hostname "))
        .map(|addr| addr.trim().to_string())
}
