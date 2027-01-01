// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! uz net mesh sets up a WireGuard mesh and configures DNAT rules so that
//! traffic to a public address lands on a port running elsewhere in the
//! mesh. There is no client/server distinction at the command level:
//! every host runs the same commands, and what a host actually does
//! (accept inbound connections, forward traffic) follows from its
//! config.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use uz_daemon::{app, apply, bail, config, err, error, flags, forget, inventory, keys, net};

use config::{Config, Descriptor, Interface, Peer, Service};
use error::{Context, Result};
use flags::FlagSet;
use inventory::{Inventory, NewHost, Vault};
use net::{join_host_port, parse_cidr};

const VERSION: &str = env!("UZCODE_VERSION");
const SUMMARY: &str = "apply WireGuard mesh and port-forwarding config on this host";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("uz-daemon: error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    if args.first().map(String::as_str) == Some("--summary") {
        println!("{SUMMARY}");
        return Ok(());
    }

    let Some((cmd, rest)) = args.split_first() else {
        usage();
        return Ok(());
    };

    if flags::wants_help(rest) {
        let section = flags::usage_of(&usage_text(), &format!("  uz net mesh {cmd} "));
        if !section.is_empty() {
            let config = usage_text();
            let config = config.trim_end().rsplit("\n\n").next().unwrap_or_default();
            println!("{section}\n{config}");
            return Ok(());
        }
    }

    match cmd.as_str() {
        "up" => with_config(rest, REQUIRE_ROOT, app::up),
        "down" => with_config(rest, REQUIRE_ROOT, app::down),
        "reload" => with_config(rest, REQUIRE_ROOT, app::reload),
        "status" => status(rest),
        "validate" => with_config(rest, NO_ROOT_REQUIRED, |cfg| {
            if cfg.mesh_enabled() {
                println!(
                    "{}: OK (interface={}, peers={}, services={})",
                    config_path(rest),
                    cfg.interface.name,
                    cfg.peers.len(),
                    cfg.services.len()
                );
            } else {
                println!("{}: OK (mesh off)", config_path(rest));
            }
            Ok(())
        }),
        "add" => add(rest),
        "export" => export(rest),
        "import" => import_peer(rest),
        "forward" => forward(rest),
        "unforward" => unforward(rest),
        "forget" => forget_addresses(rest),
        "apply" => apply::run(rest),
        "pubkey" => pubkey(),
        "genkey" => genkey(rest),
        "version" | "-v" | "--version" => {
            println!("uz-net-mesh {VERSION}");
            Ok(())
        }
        "help" | "-h" | "--help" => {
            usage();
            Ok(())
        }
        other => {
            usage();
            bail!("unknown command {other:?}")
        }
    }
}

fn usage() {
    eprint!("{}", usage_text());
}

fn usage_text() -> String {
    format!(
        r#"uz net mesh - WireGuard mesh + DNAT port forwarding manager

Every host runs the same commands. What a host does (accept inbound
connections, forward traffic to a peer) follows from its config, not
from a mode you pick up front.

Fleet (run on the control node, in a checkout of this repo):
  uz net mesh add NAME [-endpoint HOST:PORT] [-ansible-host HOST]
                                       put a host into the mesh topology, or turn
                                       the mesh on for one `uz daemon install` put
                                       there: allocate the next free tunnel
                                       address, mint its keypair, record it in the
                                       Ansible inventory (private key into the
                                       vault)
  uz net mesh apply [NAME...]          hand every member (or those named) its
                                       key and config; the uzcode daemon
                                       there sets the mesh up. A host a
                                       bastion passes SSH on to (its
                                       uzcode_gateway) lets SSH in from
                                       the bastion only

Setup (run on the host itself, for a mesh you drive by hand instead):
  uz net mesh export  [-out FILE] [-address CIDR] [-endpoint HOST:PORT]
                                       generate this host's keypair if needed and
                                       write its descriptor - hand FILE to any host
                                       that should peer with this one
  uz net mesh import  DESCRIPTOR_FILE add the host behind a descriptor as a peer
  uz net mesh forward NAME PROTO PORT
  uz net mesh forward NAME PROTO [BIND:]PORT:PEER:PEER_PORT
                                       declare a service: with just a PORT, "I run
                                       this here"; with :PEER:PEER_PORT, "forward
                                       PORT to that peer's PEER_PORT"
  uz net mesh unforward NAME          remove a forward/service declaration
  uz net mesh forget ADDRESS...       take addresses out of what goes through
                                       the tunnel, in a config `uz net mesh
                                       apply` delivered (`uz net forget` finds
                                       them and runs this)

Apply:
  uz net mesh up       [-config PATH] bring up the tunnel, and DNAT rules for any
                                       forward declarations in this host's config
  uz net mesh down     [-config PATH] tear down the tunnel and any DNAT rules
  uz net mesh reload   [-config PATH] reapply the config to a running tunnel
  uz net mesh status   [-config PATH] show WireGuard and DNAT state, and
                                       whose each address is that goes through
                                       the tunnel: one of no cluster's is a
                                       leftover (`uz net forget`). Run it as
                                       yourself; it goes through sudo for the
                                       rest
  uz net mesh validate [-config PATH] check the config file without applying it

Low-level:
  uz net mesh pubkey                  print this host's WireGuard public key
  uz net mesh genkey [-force]         (re)generate this host's WireGuard keypair
  uz net mesh version               print the uz net mesh version

uz net mesh manages its own WireGuard private key; it is never read from or
written to the config file. Keys live root-only under {keys_dir}.

Config defaults to {config_path} and must be mode 0600, owned by root.
"#,
        keys_dir = keys::DIR,
        config_path = config::DEFAULT_PATH,
    )
}

fn config_path(args: &[String]) -> String {
    let mut fs = FlagSet::new("uz-net-mesh");
    fs.string("config", config::DEFAULT_PATH);
    let _ = fs.parse(args);
    fs.get_str("config")
}

const REQUIRE_ROOT: bool = true;
const NO_ROOT_REQUIRED: bool = false;

fn with_config(
    args: &[String],
    must_be_root: bool,
    f: impl FnOnce(&Config) -> Result<()>,
) -> Result<()> {
    let mut fs = FlagSet::new("uz-net-mesh");
    fs.string("config", config::DEFAULT_PATH);
    fs.parse(args)?;

    if must_be_root {
        require_root()?;
    }

    let cfg = Config::load(&fs.get_str("config"))?;
    f(&cfg)
}

/// The tunnel as it is, then whose the addresses are that go through it.
/// The first takes root, the second your kubeconfig, so for you it runs
/// the first through sudo.
fn status(args: &[String]) -> Result<()> {
    let mut fs = FlagSet::new("status");
    fs.string("config", config::DEFAULT_PATH)
        .bool("tunnel", false);
    fs.parse(args)?;
    let path = fs.get_str("config");

    // SAFETY: geteuid is always safe to call and cannot fail.
    if unsafe { libc::geteuid() } == 0 || Path::new(&path).metadata().is_ok() {
        let cfg = Config::load(&path)?;
        let (out, res) = app::status(&cfg);
        print!("{out}");
        res?;
        if !fs.get_bool("tunnel") {
            print!("{}", forget::status(&cfg, &forget::Known::gather()));
        }
        return Ok(());
    }
    let exe = std::env::current_exe().ctx("find uz-net-mesh")?;
    let tunnel = [
        exe.to_string_lossy().into_owned(),
        "status".into(),
        "-tunnel".into(),
        "-config".into(),
        path.clone(),
    ];
    print!("{}", forget::as_root(&tunnel)?);
    let cfg = forget::config_as_root(&path)?;
    print!("{}", forget::status(&cfg, &forget::Known::gather()));
    Ok(())
}

/// Takes addresses out of a delivered config: [`forget::forget_routes`].
fn forget_addresses(args: &[String]) -> Result<()> {
    let mut fs = FlagSet::new("forget");
    fs.string("config", config::DEFAULT_PATH);
    fs.parse(args)?;
    if fs.nargs() == 0 {
        bail!("usage: uz net mesh forget ADDRESS...");
    }
    let gone = (0..fs.nargs())
        .map(|i| fs.arg(i))
        .map(|a| a.parse().map_err(|_| err!("{a:?} is not an address")))
        .collect::<Result<_>>()?;
    require_root()?;
    for ip in forget::forget_routes(&fs.get_str("config"), &gone)? {
        println!("{ip} no longer goes through the tunnel");
    }
    Ok(())
}

fn require_root() -> Result<()> {
    // SAFETY: geteuid is always safe to call and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        bail!("this command must be run as root");
    }
    Ok(())
}

/// Puts a host into the mesh topology. Addresses are the reason this
/// exists: they cannot be picked safely on the host being added, because
/// "free" is a fact about every other host. So the topology lives in one
/// place - the Ansible inventory - and add is the thing that reads all
/// of it, allocates the lowest unused address, and records the new
/// member. Nothing is configured on the host here; `uz net mesh apply`
/// delivers the topology afterwards.
fn add(args: &[String]) -> Result<()> {
    let mut fs = FlagSet::new("add");
    fs.string("inventory", "")
        .string("endpoint", "")
        .string("address", "")
        .string("ansible-host", "")
        .string("ansible-user", "root")
        .string("vault-password-file", "");

    // `uz net mesh add NAME -endpoint ...` is how anyone would write this,
    // but parsing stops at the first non-flag argument - so lift the
    // name off the front ourselves when it leads, and accept it trailing
    // the flags too.
    let (name, rest, leading) = match args.first() {
        Some(first) if !first.starts_with('-') => (first.clone(), &args[1..], true),
        _ => (String::new(), args, false),
    };
    fs.parse(rest)?;

    let name = if leading { name } else { fs.arg(0) };
    let leftover = fs.nargs();
    if (leading && leftover > 0) || (!leading && leftover != 1) {
        bail!("usage: uz net mesh add NAME [flags]");
    }

    let dir = match fs.get_str("inventory") {
        s if s.is_empty() => inventory::find()?,
        s => PathBuf::from(s),
    };
    inventory::init(&dir)?;

    let mut inv = Inventory::load(&dir)?;
    let vault = Vault::new(&inv, &fs.get_str("vault-password-file"));

    let host = inv.add(
        NewHost {
            name,
            address: fs.get_str("address"),
            endpoint: fs.get_str("endpoint"),
            ansible_host: fs.get_str("ansible-host"),
            ansible_user: fs.get_str("ansible-user"),
        },
        &vault,
    )?;

    let prefix = inv.prefix()?;

    println!("added {} to the mesh", host.name);
    println!(
        "  address    {}/{prefix} (allocated from {})",
        host.address, inv.settings.network
    );
    println!("  public key {}", host.public_key);
    if host.endpoint.is_empty() {
        println!("  endpoint   none - dials out only");
    } else {
        println!("  endpoint   {}", host.endpoint);
    }
    println!("\nHand every member the new topology:");
    println!("  uz net mesh apply");
    Ok(())
}

/// Generates this host's persistent keypair if needed and writes a
/// small, non-secret descriptor (name, public key, address, endpoint)
/// that another host can hand to `uz net mesh import` to add this host as a
/// peer. If no config exists yet, -address creates a minimal one first.
fn export(args: &[String]) -> Result<()> {
    let mut fs = FlagSet::new("export");
    fs.string("config", config::DEFAULT_PATH)
        .string("out", "")
        .string("name", "")
        .string("address", "")
        .string("endpoint", "")
        .string("interface", "wg-uz")
        .int("listen-port", 51820);
    fs.parse(args)?;

    require_root()?;

    let path = fs.get_str("config");
    let mut cfg = Config::load(&path)?;
    if !cfg.mesh_enabled() {
        // No config, or one from `uz daemon install` with the mesh off:
        // this is what turns it on.
        let address = fs.get_str("address");
        if address.is_empty() {
            bail!(
                "the mesh is off in {path}; pass -address (e.g. -address 10.10.0.2/24) to turn it on"
            );
        }
        parse_cidr(&address)
            .with_ctx(|| format!("address {address:?} must be a CIDR (e.g. 10.10.0.2/24)"))?;
        cfg.interface = Interface {
            name: fs.get_str("interface"),
            address,
            listen_port: fs.get_int("listen-port"),
            mtu: 0,
        };
        cfg.save(&path)?;
    }

    let public_key = keys::public_key()?;
    let address = cfg.address()?;

    let hostname = match fs.get_str("name") {
        s if !s.is_empty() => s,
        _ => this_hostname()?,
    };

    let desc = Descriptor {
        name: hostname.clone(),
        public_key,
        address,
        endpoint: fs.get_str("endpoint"),
    };
    let body = toml::to_string(&desc).ctx("encode descriptor")?;

    let out = fs.get_str("out");
    if out.is_empty() {
        print!("{body}");
    } else {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&out)
            .with_ctx(|| format!("write {out}"))?;
        f.write_all(body.as_bytes())
            .with_ctx(|| format!("write {out}"))?;
        eprintln!("wrote {out} - hand it to any host that should peer with {hostname:?}");
    }
    Ok(())
}

fn this_hostname() -> Result<String> {
    let name =
        fs::read_to_string("/proc/sys/kernel/hostname").ctx("determine hostname (pass -name)")?;
    let name = name.trim().to_string();
    if name.is_empty() {
        bail!("determine hostname (pass -name): the system reports no hostname");
    }
    Ok(name)
}

/// Reads a descriptor written by `uz net mesh export` on another host and
/// adds (or updates) it as a `[[peer]]` in this host's config.
fn import_peer(args: &[String]) -> Result<()> {
    let mut fs = FlagSet::new("import");
    fs.string("config", config::DEFAULT_PATH)
        .string("allowed-ips", "")
        .int("persistent-keepalive", 25)
        .string("preshared-key", "");
    fs.parse(args)?;
    if fs.nargs() != 1 {
        bail!("usage: uz net mesh import DESCRIPTOR_FILE");
    }
    let desc_path = fs.arg(0);

    require_root()?;

    let body = std::fs::read_to_string(&desc_path).with_ctx(|| format!("parse {desc_path}"))?;
    let desc: Descriptor = toml::from_str(&body).with_ctx(|| format!("parse {desc_path}"))?;
    if desc.name.is_empty() || desc.public_key.is_empty() || desc.address.is_empty() {
        bail!(
            "{desc_path} is not a valid uz-net-mesh descriptor (missing name/public_key/address)"
        );
    }

    let path = fs.get_str("config");
    let mut cfg = Config::load(&path)?;

    let allowed_ips = fs.get_str("allowed-ips");
    let ips: Vec<String> = if allowed_ips.is_empty() {
        vec![format!("{}/32", desc.address)]
    } else {
        allowed_ips.split(',').map(str::to_string).collect()
    };

    cfg.add_or_replace_peer(Peer {
        name: desc.name.clone(),
        public_key: desc.public_key,
        preshared_key: fs.get_str("preshared-key"),
        endpoint: desc.endpoint,
        allowed_ips: ips,
        persistent_keepalive: fs.get_int("persistent-keepalive"),
        gateway: Vec::new(),
    });
    cfg.save(&path)?;

    println!(
        "imported peer {:?} ({}) into {path}",
        desc.name, desc.address
    );
    println!("run `sudo uz net mesh up` (or `reload` if already running) to apply");
    Ok(())
}

/// Adds or replaces a `[[service]]` declaration: a bare port is a local
/// declaration ("I run this here"); PORT:PEER:PEER_PORT (optionally
/// prefixed with BIND:) is a forward rule to an already-imported peer.
fn forward(args: &[String]) -> Result<()> {
    let mut fs = FlagSet::new("forward");
    fs.string("config", config::DEFAULT_PATH);
    fs.parse(args)?;
    if fs.nargs() != 3 {
        bail!(
            "usage: uz net mesh forward NAME PROTO PORT | uz net mesh forward NAME PROTO \
             [BIND:]PORT:PEER:PEER_PORT"
        );
    }
    let (name, proto, spec) = (fs.arg(0), fs.arg(1), fs.arg(2));

    require_root()?;

    let path = fs.get_str("config");
    let mut cfg = Config::load(&path)?;

    let svc = build_service(&cfg, &name, &proto, &spec)?;
    let is_forward = svc.is_forward();
    let (remote_bind, target, local_port) = (
        svc.remote_bind.clone(),
        join_host_port(&svc.client_address, svc.local_port as u16),
        svc.local_port,
    );

    cfg.add_or_replace_service(svc);
    cfg.save(&path)?;

    if is_forward {
        println!("saved service {name:?}: forward {remote_bind} -> {target}");
    } else {
        println!("saved service {name:?}: local port {local_port}");
    }
    println!("run `sudo uz net mesh up` (or `reload` if already running) to apply");
    Ok(())
}

fn build_service(cfg: &Config, name: &str, proto: &str, spec: &str) -> Result<Service> {
    let parts: Vec<&str> = spec.split(':').collect();

    match parts.len() {
        1 => {
            let port: i64 = parts[0].parse().unwrap_or(0);
            if port <= 0 {
                bail!("invalid port {:?}", parts[0]);
            }
            Ok(Service {
                name: name.to_string(),
                protocol: proto.to_string(),
                local_port: port,
                ..Service::default()
            })
        }

        3 | 4 => {
            let (bind_host, bind_port, peer_name, peer_port) = if parts.len() == 4 {
                (parts[0], parts[1], parts[2], parts[3])
            } else {
                ("0.0.0.0", parts[0], parts[1], parts[2])
            };
            if bind_port.parse::<u16>().is_err() {
                bail!("invalid port {bind_port:?}");
            }
            let peer_port: i64 = peer_port.parse().unwrap_or(0);
            if peer_port <= 0 {
                bail!("invalid peer port {:?}", parts[parts.len() - 1]);
            }

            let peer = cfg.peer_by_name(peer_name).ok_or_else(|| {
                err!("no peer named {peer_name:?}; run `uz net mesh import` first")
            })?;
            let addr = peer_address(peer).with_ctx(|| format!("peer {peer_name:?}"))?;

            Ok(Service {
                name: name.to_string(),
                protocol: proto.to_string(),
                remote_bind: format!("{bind_host}:{bind_port}"),
                client_address: addr,
                local_port: peer_port,
            })
        }

        _ => bail!(
            "invalid forward spec {spec:?}: want PORT, or PORT:PEER:PEER_PORT, or \
             BIND:PORT:PEER:PEER_PORT"
        ),
    }
}

/// Extracts a single host address from a peer's allowed_ips, as set by
/// `uz net mesh import` (descriptor address + "/32").
fn peer_address(p: &Peer) -> Result<String> {
    if p.allowed_ips.len() != 1 {
        bail!(
            "has {} allowed_ips, not a single address; set client_address by editing the config \
             directly",
            p.allowed_ips.len()
        );
    }
    let entry = &p.allowed_ips[0];
    if let Ok((ip, _)) = net::parse_cidr(entry) {
        return Ok(ip.to_string());
    }
    if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string());
    }
    bail!("allowed_ips {entry:?} is not a single host address")
}

/// Removes a service declaration by name.
fn unforward(args: &[String]) -> Result<()> {
    let mut fs = FlagSet::new("unforward");
    fs.string("config", config::DEFAULT_PATH);
    fs.parse(args)?;
    if fs.nargs() != 1 {
        bail!("usage: uz net mesh unforward NAME");
    }
    let name = fs.arg(0);

    require_root()?;

    let path = fs.get_str("config");
    let mut cfg = Config::load(&path)?;
    if !cfg.remove_service(&name) {
        bail!("no service named {name:?}");
    }
    cfg.save(&path)?;

    println!("removed service {name:?}");
    println!("run `sudo uz net mesh up` (or `reload` if already running) to apply");
    Ok(())
}

/// Prints this host's persistent WireGuard public key, generating a
/// keypair on first use if none exists yet. The private key never leaves
/// the host; only this value needs to be shared with a peer.
fn pubkey() -> Result<()> {
    require_root()?;
    println!("{}", keys::public_key()?);
    Ok(())
}

/// (Re)generates this host's WireGuard keypair. Regenerating an existing
/// keypair breaks the tunnel until every peer's config is updated with
/// the new public key, so it requires -force.
fn genkey(args: &[String]) -> Result<()> {
    require_root()?;

    let mut fs = FlagSet::new("genkey");
    fs.bool("force", false);
    fs.parse(args)?;

    if Path::new(keys::PRIVATE_KEY_PATH).exists() && !fs.get_bool("force") {
        bail!(
            "a keypair already exists at {}; pass -force to replace it (you'll need to update \
             the public key on every peer)",
            keys::PRIVATE_KEY_PATH
        );
    }

    let (_, public_key) = keys::generate()?;
    println!("{public_key}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_peer() -> Config {
        let mut cfg = Config {
            interface: Interface {
                name: "wg-uz".into(),
                address: "10.10.0.2/24".into(),
                listen_port: 51820,
                mtu: 0,
            },
            ..Config::default()
        };
        cfg.add_or_replace_peer(Peer {
            name: "shadow".into(),
            public_key: "abc=".into(),
            allowed_ips: vec!["10.10.0.1/32".into()],
            ..Peer::default()
        });
        cfg
    }

    #[test]
    fn a_bare_port_is_a_local_declaration() {
        let svc = build_service(&cfg_with_peer(), "web", "tcp", "8080").unwrap();
        assert!(!svc.is_forward());
        assert_eq!(svc.local_port, 8080);
    }

    #[test]
    fn three_fields_forward_from_every_address() {
        let svc = build_service(&cfg_with_peer(), "web", "tcp", "443:shadow:8443").unwrap();
        assert_eq!(svc.remote_bind, "0.0.0.0:443");
        assert_eq!(svc.client_address, "10.10.0.1");
        assert_eq!(svc.local_port, 8443);
    }

    #[test]
    fn four_fields_pin_the_bind_address() {
        let svc = build_service(
            &cfg_with_peer(),
            "web",
            "tcp",
            "203.0.113.9:443:shadow:8443",
        )
        .unwrap();
        assert_eq!(svc.remote_bind, "203.0.113.9:443");
    }

    #[test]
    fn an_unknown_peer_is_refused() {
        let err = build_service(&cfg_with_peer(), "web", "tcp", "443:nope:8443")
            .unwrap_err()
            .to_string();
        assert!(err.contains("no peer named"), "{err}");
    }

    #[test]
    fn a_nonsense_spec_is_refused() {
        for spec in ["", "notaport", "1:2:3:4:5", "443:shadow:0"] {
            assert!(
                build_service(&cfg_with_peer(), "web", "tcp", spec).is_err(),
                "{spec:?} was accepted"
            );
        }
    }

    #[test]
    fn a_peer_address_comes_out_of_its_single_allowed_ip() {
        assert_eq!(
            peer_address(&Peer {
                allowed_ips: vec!["10.10.0.1/32".into()],
                ..Peer::default()
            })
            .unwrap(),
            "10.10.0.1"
        );
        assert!(
            peer_address(&Peer {
                allowed_ips: vec!["10.10.0.0/24".into(), "10.20.0.0/24".into()],
                ..Peer::default()
            })
            .is_err()
        );
    }
}
