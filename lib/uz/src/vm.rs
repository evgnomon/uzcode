// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz vm`: the local KVM/QEMU machines of `uz-vm-local`, and the same
//! commands on Hetzner Cloud and UpCloud with `--provider`.
//!
//! Without `--provider` (or with `--provider local`) the command line goes to
//! `uz-vm-local` untouched. With a cloud provider, `create` takes the same
//! size options and picks the cheapest server type that has at least the
//! requested vCPUs, memory and disk. The server boots with the cloud-init
//! user-data of the local machines and gets an ssh_config entry, so
//! `ssh <name>` reaches the same user wherever the machine runs. The
//! providers are driven through their REST APIs, with the credentials
//! from the repository's secrets.

mod firewall;
mod volumes;

use crate::http;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

const CONFIG_PATH: &str = "/etc/vm/config.yaml";
const SSH_CONFIG_D: &str = "/etc/ssh/ssh_config.d";
/// How often and how long to wait for provider actions: five minutes.
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const POLL_TRIES: u32 = 150;
/// UpCloud prices by the hour, but bills no more than 672 hours a month.
const UPCLOUD_HOURS_PER_MONTH: f64 = 672.0;

const CLOUD_HELP: &str = "\
Cloud providers:
  --provider <local|hetzner|upcloud>
                                     Where the VM runs (default: local). With a
                                     cloud provider, 'create' picks the cheapest
                                     server type with at least --vcpus, --memory
                                     and --disk-size (on UpCloud, the smallest
                                     one unless those are given), and the VM
                                     is managed with
                                     the same list, info, inspect, ip, start,
                                     stop, restart and remove commands. Cloud
                                     VMs do not need sudo. Hetzner's API token
                                     is HCLOUD_TOKEN, else hetzner.prod in the
                                     current repository's secrets. UpCloud takes
                                     UPCLOUD_TOKEN, else upcloud.prod, or
                                     UPCLOUD_USERNAME and UPCLOUD_PASSWORD,
                                     else username and password under
                                     upcloud.prod.

Cloud commands:
  firewall [NAME]                    Show the provider's own firewall in front
                                     of the VMs, or of VM NAME (read only; see
                                     'uz vm firewall -h')
  volumes [clean]                    List the volumes attached to no server,
                                     what they cost and which are left over
                                     (no PV of the cluster names them); with
                                     'clean', delete those. Without
                                     --provider, on every provider with
                                     credentials (see 'uz vm volumes -h')

Cloud options for 'create':
  --location <code>                  Hetzner location such as fsn1 or UpCloud
                                     zone such as de-fra1 (default: the
                                     cheapest one, or dk-cph1 on UpCloud)
  --arch <x86|arm>                   CPU architecture (default: x86)
  --image <name>                     Provider image (default: debian-13, or
                                     the 'Debian GNU/Linux 13' template on
                                     UpCloud)

Cloud examples:
  uz vm create uc3 --memory 4GiB --vcpus 4 --disk-size 60G --provider hetzner
  uz vm list --provider upcloud
  uz vm create uc5 --vcpus 2 --memory 4GiB --provider upcloud --location de-fra1
  uz vm remove uc3 --provider hetzner --force
  uz vm firewall uc3 --provider hetzner
  uz vm volumes clean --provider hetzner
";

/// The commands a cloud provider has; the rest are local only.
const CLOUD_COMMANDS: &[&str] = &[
    "create", "list", "info", "inspect", "start", "stop", "restart", "remove", "ip",
];

/// What `--provider` adds to a command's help.
fn cloud_command_help(command: &str) -> String {
    let mut help = String::from(
        "With --provider <hetzner|upcloud> it works on that \
         provider's servers\ninstead (no sudo needed), with the credentials \
         `uz vm -h` lists.\n",
    );
    if command == "create" {
        help.push_str(
            "\
It picks the cheapest server type with at least --vcpus, --memory and
--disk-size (on UpCloud the smallest unless they are given); --machine and
--mount are local only.

Cloud options:
  --location <code>                  Hetzner location such as fsn1 or UpCloud
                                     zone such as de-fra1 (default: the
                                     cheapest one, or dk-cph1 on UpCloud)
  --arch <x86|arm>                   CPU architecture (default: x86)
  --image <name>                     Provider image (default: debian-13, or
                                     the 'Debian GNU/Linux 13' template on
                                     UpCloud)

Example:
  uz vm create uc3 --memory 4GiB --vcpus 4 --disk-size 60G --provider hetzner
",
        );
    }
    help
}

/// The `main` of `uz-vm`.
pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if args.first().is_some_and(|arg| arg == "--summary") {
        println!("{}", crate::groups::VM.summary);
        return ExitCode::SUCCESS;
    }
    let (provider, args) = match split_provider(&args) {
        Ok(split) => split,
        Err(err) => {
            eprintln!("uz vm: {err:#}");
            return ExitCode::from(2);
        }
    };
    // Help anywhere is only help, with a provider or without: `uz vm
    // remove -h` must not take `-h` for a VM's name.
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        match args.first().map(String::as_str) {
            // Cloud only: uz-vm-local has no such command.
            Some("firewall") => print!("{}", firewall::HELP),
            Some("volumes") => print!("{}", volumes::HELP),
            Some("-h" | "--help") | None => {
                // uz-vm-local's own help, followed by what `uz vm` adds to it.
                let _ = Command::new("uz-vm-local").arg("--help").status();
                print!("{CLOUD_HELP}");
            }
            Some(command) => {
                // The command's own help, and what a cloud provider changes.
                let _ = Command::new("uz-vm-local")
                    .args([command, "--help"])
                    .status();
                if CLOUD_COMMANDS.contains(&command) {
                    print!("\n{}", cloud_command_help(command));
                } else if ["snapshot", "fork", "mount", "config"].contains(&command) {
                    println!("\nLocal VMs only: not with --provider.");
                } else {
                    // Not a command: uz-vm-local printed its whole help.
                    print!("{CLOUD_HELP}");
                }
            }
        }
        return ExitCode::SUCCESS;
    }
    let Some(provider) = provider else {
        if args.first().is_some_and(|arg| arg == "volumes") {
            // Local VMs have no volumes of their own: every provider.
            return match volumes::run(None, &args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("uz vm: {err:#}");
                    ExitCode::FAILURE
                }
            };
        }
        if args.first().is_some_and(|arg| arg == "firewall") {
            eprintln!(
                "uz vm: 'firewall' is for cloud VMs: give --provider \
                 <hetzner|upcloud> (the host firewall is 'uz net firewall')"
            );
            return ExitCode::from(2);
        }
        let args: Vec<OsString> = args.into_iter().map(OsString::from).collect();
        return crate::groups::VM.run(&args);
    };
    match run(provider, &args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz vm: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Provider {
    Hetzner,
    UpCloud,
}

impl Provider {
    /// `None` is the local machine.
    fn parse(name: &str) -> Result<Option<Provider>> {
        Ok(match name {
            "local" => None,
            "hetzner" | "hcloud" => Some(Provider::Hetzner),
            "upcloud" => Some(Provider::UpCloud),
            other => bail!("unknown provider '{other}' (local, hetzner or upcloud)"),
        })
    }

    fn name(self) -> &'static str {
        match self {
            Provider::Hetzner => "hetzner",
            Provider::UpCloud => "upcloud",
        }
    }

    /// The largest page the list endpoints serve; UpCloud's lists are not
    /// paged.
    fn per_page(self) -> u32 {
        match self {
            Provider::Hetzner => 50,
            Provider::UpCloud => 200,
        }
    }

    fn default_image(self) -> &'static str {
        match self {
            Provider::Hetzner => "debian-13",
            Provider::UpCloud => "Debian GNU/Linux 13",
        }
    }

    /// The zone `create` uses when no --location is given; elsewhere the
    /// cheapest location wins.
    fn default_location(self) -> Option<&'static str> {
        match self {
            Provider::UpCloud => Some("dk-cph1"),
            _ => None,
        }
    }

    /// Whether `create` takes the smallest server type unless --vcpus,
    /// --memory or --disk-size ask for more, rather than the VM defaults.
    fn defaults_to_smallest(self) -> bool {
        self == Provider::UpCloud
    }

    fn running_status(self) -> &'static str {
        match self {
            Provider::Hetzner => "running",
            Provider::UpCloud => "started",
        }
    }
}

/// Takes `--provider <name>` (or `--provider=<name>`) out of the command line.
fn split_provider(args: &[String]) -> Result<(Option<Provider>, Vec<String>)> {
    let mut provider = None;
    let mut rest = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some(name) = arg.strip_prefix("--provider=") {
            provider = Provider::parse(name)?;
        } else if arg == "--provider" {
            let name = iter.next().context("--provider requires a value")?;
            provider = Provider::parse(name)?;
        } else {
            rest.push(arg.clone());
        }
    }
    Ok((provider, rest))
}

/// The parts of `vm`'s `/etc/vm/config.yaml` a cloud VM shares with the
/// local ones, read the way `vm` reads them.
#[derive(Debug)]
struct VmConfig {
    cloud_init_template_path: String,
    username: String,
    identity_file: String,
    /// KiB.
    default_memory: u64,
    default_vcpus: u32,
    /// Bytes.
    default_disk_size: u64,
}

impl Default for VmConfig {
    fn default() -> Self {
        VmConfig {
            cloud_init_template_path: "/usr/share/vm/images/cloud-init".to_string(),
            username: "vm".to_string(),
            identity_file: "~/.ssh/id_ed25519".to_string(),
            default_memory: 1024 * 1024,
            default_vcpus: 2,
            default_disk_size: 10 * 1024 * 1024 * 1024,
        }
    }
}

impl VmConfig {
    fn load() -> VmConfig {
        std::fs::read_to_string(CONFIG_PATH)
            .map(|contents| VmConfig::parse(&contents))
            .unwrap_or_default()
    }

    fn parse(contents: &str) -> VmConfig {
        let mut cfg = VmConfig::default();
        for line in contents.lines() {
            let Some((key, value)) = line.trim().split_once(": ") else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "cloud_init_template_path" => cfg.cloud_init_template_path = value.to_string(),
                "username" => cfg.username = value.to_string(),
                "identity_file" => cfg.identity_file = value.to_string(),
                "default_memory" => {
                    cfg.default_memory = value.parse().unwrap_or(cfg.default_memory)
                }
                "default_vcpus" => cfg.default_vcpus = value.parse().unwrap_or(cfg.default_vcpus),
                "default_disk_size" => {
                    cfg.default_disk_size = value.parse().unwrap_or(cfg.default_disk_size)
                }
                _ => {}
            }
        }
        cfg
    }

    fn user_data(&self) -> Result<PathBuf> {
        let path = Path::new(&self.cloud_init_template_path).join("cloud-init-user-data.yaml");
        if !path.is_file() {
            bail!(
                "cloud-init user-data {} not found; it sets up the '{}' user on the VM",
                path.display(),
                self.username
            );
        }
        Ok(path)
    }
}

/// What `create` asks for.
#[derive(Debug)]
struct Spec {
    name: String,
    vcpus: u32,
    memory_mib: u64,
    disk_gib: u64,
    image: Option<String>,
    location: Option<String>,
    arch: String,
    start: bool,
    wait_for_ip: bool,
}

impl Spec {
    fn parse(args: &[String], cfg: &VmConfig, provider: Provider) -> Result<Spec> {
        let name = args
            .first()
            .filter(|name| !name.starts_with('-'))
            .context("usage: uz vm create <name> [options] --provider <provider>")?;
        let smallest = provider.defaults_to_smallest();
        let mut spec = Spec {
            name: name.clone(),
            vcpus: if smallest { 1 } else { cfg.default_vcpus },
            memory_mib: if smallest {
                0
            } else {
                cfg.default_memory.div_ceil(1024)
            },
            disk_gib: if smallest {
                0
            } else {
                cfg.default_disk_size.div_ceil(1 << 30)
            },
            image: None,
            location: provider.default_location().map(str::to_string),
            arch: "x86".to_string(),
            start: true,
            wait_for_ip: true,
        };
        let mut iter = args[1..].iter();
        while let Some(arg) = iter.next() {
            let mut value = || {
                iter.next()
                    .with_context(|| format!("{arg} requires a value"))
            };
            match arg.as_str() {
                "--memory" => spec.memory_mib = parse_memory(value()?)?.div_ceil(1024),
                "--vcpus" => spec.vcpus = value()?.parse().context("invalid --vcpus")?,
                "--disk-size" => spec.disk_gib = parse_disk_size(value()?)?.div_ceil(1 << 30),
                "--image" => spec.image = Some(value()?.clone()),
                "--location" | "--region" => spec.location = Some(value()?.clone()),
                "--arch" => spec.arch = parse_arch(value()?)?,
                "--no-start" => spec.start = false,
                "--no-wait-ip" => spec.wait_for_ip = false,
                "--machine" | "--mount" => bail!("{arg} is only available for local VMs"),
                other => bail!("unknown option: {other}"),
            }
        }
        Ok(spec)
    }
}

fn parse_arch(value: &str) -> Result<String> {
    Ok(match value {
        "x86" | "x86_64" | "amd64" => "x86",
        "arm" | "arm64" | "aarch64" => "arm",
        other => bail!("unknown architecture '{other}' (x86 or arm)"),
    }
    .to_string())
}

/// Parses a memory size into KiB; a bare number is already KiB (as in `vm`).
fn parse_memory(value: &str) -> Result<u64> {
    parse_size(value, 1 << 20, 1 << 10, 1)
}

/// Parses a disk size into bytes; a bare number is GiB (as in `vm`).
fn parse_disk_size(value: &str) -> Result<u64> {
    parse_size(value, 1 << 30, 1 << 20, 1 << 30)
}

/// `value` with a `GiB`/`G` or `MiB`/`M` suffix, or none, times its unit.
fn parse_size(value: &str, gib: u64, mib: u64, bare: u64) -> Result<u64> {
    let units = [("GiB", gib), ("MiB", mib), ("G", gib), ("M", mib)];
    let (base, unit) = units
        .iter()
        .find_map(|(suffix, unit)| value.strip_suffix(suffix).map(|base| (base, *unit)))
        .unwrap_or((value, bare));
    let base: u64 = base
        .parse()
        .with_context(|| format!("invalid size '{value}'"))?;
    Ok(base * unit)
}

/// A server type offered in one location.
#[derive(Debug, Clone, PartialEq)]
struct Offer {
    server_type: String,
    location: String,
    arch: String,
    vcpus: u32,
    memory_mib: u64,
    disk_gib: u64,
    /// Monthly, in the provider's currency.
    price: f64,
}

/// The cheapest offer that meets the spec; ties go to the smaller machine.
fn choose<'a>(offers: &'a [Offer], spec: &Spec) -> Option<&'a Offer> {
    offers
        .iter()
        .filter(|offer| {
            offer.vcpus >= spec.vcpus
                && offer.memory_mib >= spec.memory_mib
                && offer.disk_gib >= spec.disk_gib
                && offer.arch == spec.arch
                && spec
                    .location
                    .as_ref()
                    .is_none_or(|loc| *loc == offer.location)
        })
        .min_by(|a, b| {
            a.price
                .total_cmp(&b.price)
                .then(a.vcpus.cmp(&b.vcpus))
                .then(a.memory_mib.cmp(&b.memory_mib))
                .then(a.disk_gib.cmp(&b.disk_gib))
        })
}

/// A cloud server, as `list`, `info` and the power commands need it.
#[derive(Debug, Clone, PartialEq)]
struct Server {
    id: String,
    name: String,
    status: String,
    server_type: String,
    location: String,
    ipv4: Option<String>,
    vcpus: u64,
    memory_mib: u64,
    disk_gib: u64,
}

fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn number(value: &Value) -> f64 {
    match value {
        Value::String(s) => s.parse().unwrap_or(0.0),
        other => other.as_f64().unwrap_or(0.0),
    }
}

fn array(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

/// `hcloud server-type list -o json`: one offer per type and location, at
/// that location's price. Deprecated types and locations are left out.
fn hetzner_offers(types: &Value) -> Vec<Offer> {
    let mut offers = Vec::new();
    for ty in array(types) {
        if ty["deprecated"].as_bool() == Some(true) || !ty["deprecation"].is_null() {
            continue;
        }
        let retired: Vec<String> = array(&ty["locations"])
            .iter()
            .filter(|loc| !loc["deprecation"].is_null())
            .map(|loc| text(&loc["name"]))
            .collect();
        for price in array(&ty["prices"]) {
            let location = text(&price["location"]);
            if retired.contains(&location) {
                continue;
            }
            offers.push(Offer {
                server_type: text(&ty["name"]),
                location,
                arch: text(&ty["architecture"]),
                vcpus: number(&ty["cores"]) as u32,
                memory_mib: (number(&ty["memory"]) * 1024.0).round() as u64,
                disk_gib: number(&ty["disk"]) as u64,
                price: number(&price["price_monthly"]["net"]),
            });
        }
    }
    offers
}

fn hetzner_server(server: &Value) -> Server {
    let location = match &server["location"]["name"] {
        Value::Null => &server["datacenter"]["location"]["name"],
        name => name,
    };
    let ty = &server["server_type"];
    Server {
        id: text(&server["id"]),
        name: text(&server["name"]),
        status: text(&server["status"]),
        server_type: text(&ty["name"]),
        location: text(location),
        ipv4: server["public_net"]["ipv4"]["ip"]
            .as_str()
            .map(str::to_string),
        vcpus: number(&ty["cores"]) as u64,
        memory_mib: (number(&ty["memory"]) * 1024.0).round() as u64,
        disk_gib: number(&ty["disk"]) as u64,
    }
}

/// `GET /plan` and `GET /price`: one offer per plan and zone that prices it,
/// under `server_plan_<plan>`. Prices are in cents of the account's currency
/// per hour, a month being [`UPCLOUD_HOURS_PER_MONTH`].
fn upcloud_offers(plans: &Value, prices: &Value) -> Vec<Offer> {
    let mut offers = Vec::new();
    for zone in array(&prices["prices"]["zone"]) {
        for plan in array(&plans["plans"]["plan"]) {
            let name = text(&plan["name"]);
            let price = &zone[format!("server_plan_{name}").as_str()]["price"];
            if price.is_null() {
                continue;
            }
            offers.push(Offer {
                server_type: name,
                location: text(&zone["name"]),
                arch: "x86".to_string(),
                vcpus: number(&plan["core_number"]) as u32,
                memory_mib: number(&plan["memory_amount"]) as u64,
                disk_gib: number(&plan["storage_size"]) as u64,
                price: number(price) / 100.0 * UPCLOUD_HOURS_PER_MONTH,
            });
        }
    }
    offers
}

/// An UpCloud server. A single server carries its IP addresses and disks; in
/// a list it has neither, and its public IPv4 is looked up in `ips`, the
/// account's `GET /ip_address`.
fn upcloud_server(server: &Value, ips: &[Value]) -> Server {
    let uuid = &server["uuid"];
    let own = array(&server["ip_addresses"]["ip_address"]);
    let ipv4 = own
        .iter()
        .chain(ips.iter().filter(|ip| ip["server"] == *uuid))
        .find(|ip| ip["access"] == "public" && ip["family"] == "IPv4")
        .and_then(|ip| ip["address"].as_str())
        .map(str::to_string);
    let disk_gib = array(&server["storage_devices"]["storage_device"])
        .iter()
        .map(|disk| number(&disk["storage_size"]) as u64)
        .sum();
    Server {
        id: text(uuid),
        name: text(&server["title"]),
        status: text(&server["state"]),
        server_type: text(&server["plan"]),
        location: text(&server["zone"]),
        ipv4,
        vcpus: number(&server["core_number"]) as u64,
        memory_mib: number(&server["memory_amount"]) as u64,
        disk_gib,
    }
}

/// A Hetzner Cloud server as `uz kube sync` matches it to a node.
#[derive(Debug, Clone, Default)]
pub struct HetznerServer {
    pub name: String,
    pub location: String,
    pub ipv4: Option<String>,
}

/// The Hetzner Cloud API token: `HCLOUD_TOKEN`, else `hetzner.prod` in the
/// current repository's secrets, as `uz vm` finds it.
pub fn hetzner_token() -> Result<String> {
    Credentials::default().get("HCLOUD_TOKEN", "hetzner.prod")
}

/// A provider's credentials as the `cloud` crate takes them, found the
/// way `uz vm` finds them: `{"apiKey": ...}` from `HCLOUD_TOKEN` or
/// `hetzner.prod`, `UPCLOUD_TOKEN` or `upcloud.prod`; else UpCloud's API
/// user, `{"username": ..., "password": ...}`.
pub fn cloud_credentials(provider: &str) -> Result<Value> {
    let mut creds = Credentials::default();
    match provider {
        "hetzner" => Ok(serde_json::json!({"apiKey": creds.get("HCLOUD_TOKEN", "hetzner.prod")?})),
        "upcloud" => match creds.find("UPCLOUD_TOKEN", "upcloud.prod")? {
            Some(token) => Ok(serde_json::json!({"apiKey": token})),
            None => Ok(serde_json::json!({
                "username": creds.get("UPCLOUD_USERNAME", "upcloud.prod.username")?,
                "password": creds.get("UPCLOUD_PASSWORD", "upcloud.prod.password")?,
            })),
        },
        other => bail!("unknown provider {other:?}"),
    }
}

/// Every server of the Hetzner Cloud project `token` belongs to.
pub fn hetzner_servers(token: &str) -> Result<Vec<HetznerServer>> {
    let api = Api {
        provider: Provider::Hetzner,
        base: HETZNER_API.to_string(),
        auth: Auth::Bearer(token.to_string()),
    };
    Ok(api
        .list("/servers", "servers")?
        .iter()
        .map(hetzner_server)
        .map(|s| HetznerServer {
            name: s.name,
            location: s.location,
            ipv4: s.ipv4,
        })
        .collect())
}

const HETZNER_API: &str = "https://api.hetzner.cloud/v1";

/// A client for the provider's REST API, over [`crate::http`].
struct Api {
    provider: Provider,
    base: String,
    auth: Auth,
}

enum Auth {
    /// Hetzner's and UpCloud's API token.
    Bearer(String),
    /// UpCloud's API user, as base64 of `username:password`.
    Basic(String),
}

/// Credentials from the environment, else from the current repository's
/// secret store, else from the default one; a store that isn't there is
/// passed over. Each store is read once, on the first credential the
/// environment does not have.
#[derive(Default)]
pub struct Credentials {
    secrets: std::collections::HashMap<String, Option<Value>>,
}

impl Credentials {
    pub fn get(&mut self, env: &str, key: &str) -> Result<String> {
        self.find(env, key)?.with_context(|| {
            format!(
                "no {key} in the {} secrets or the default ones (or set {env})",
                repofqn::fqn()
            )
        })
    }

    pub fn find(&mut self, env: &str, key: &str) -> Result<Option<String>> {
        if let Some(value) = std::env::var(env).ok().filter(|value| !value.is_empty()) {
            return Ok(Some(value));
        }
        for name in [repofqn::fqn(), String::new()] {
            if !self.secrets.contains_key(&name) {
                let store = crate::secret::Store::open(&name)?;
                let secrets = match store.exists() {
                    false => None,
                    true => Some(store.get().with_context(|| {
                        format!("reading {} for {key} (or set {env})", store.label())
                    })?),
                };
                self.secrets.insert(name.clone(), secrets);
            }
            let found = self.secrets[&name]
                .as_ref()
                .and_then(|secrets| crate::secret::field(secrets, key))
                .filter(|value| value.is_string())
                .map(crate::secret::raw);
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }
}

impl Api {
    /// Hetzner's token is `HCLOUD_TOKEN` or `hetzner.prod` in the secrets.
    /// UpCloud takes an API token from `UPCLOUD_TOKEN` or `upcloud.prod`, else
    /// its API user from `UPCLOUD_USERNAME` and `UPCLOUD_PASSWORD` or
    /// `upcloud.prod.username` and `upcloud.prod.password`.
    fn connect(provider: Provider) -> Result<Api> {
        let mut creds = Credentials::default();
        let (base, auth) = match provider {
            Provider::Hetzner => (
                HETZNER_API,
                Auth::Bearer(creds.get("HCLOUD_TOKEN", "hetzner.prod")?),
            ),
            Provider::UpCloud => {
                let auth = match creds.find("UPCLOUD_TOKEN", "upcloud.prod")? {
                    Some(token) => Auth::Bearer(token),
                    None => {
                        use base64::Engine;
                        let username = creds.get("UPCLOUD_USERNAME", "upcloud.prod.username")?;
                        let password = creds.get("UPCLOUD_PASSWORD", "upcloud.prod.password")?;
                        Auth::Basic(
                            base64::engine::general_purpose::STANDARD
                                .encode(format!("{username}:{password}")),
                        )
                    }
                };
                ("https://api.upcloud.com/1.3", auth)
            }
        };
        Ok(Api {
            provider,
            base: base.to_string(),
            auth,
        })
    }

    /// Sends one request and returns the JSON of a 2xx response (`null`
    /// when it has no body).
    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}{path}", self.base);
        let body = body.map(Value::to_string);
        let mut headers = vec![
            "Content-Type: application/json".to_string(),
            "User-Agent: uz-vm".to_string(),
        ];
        match &self.auth {
            Auth::Bearer(token) => headers.push(format!("Authorization: Bearer {token}")),
            Auth::Basic(user) => headers.push(format!("Authorization: Basic {user}")),
        }
        let response = http::request(method, &url, &headers, body.as_deref())?;
        if !response.ok() {
            bail!(
                "{} {method} {path}: HTTP {}: {}",
                self.provider.name(),
                response.status,
                api_error(&response.body)
            );
        }
        if response.body.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&response.body).with_context(|| format!("{method} {path}: bad JSON"))
    }

    /// Every item under `key` across the pages of a list endpoint.
    fn list(&self, path: &str, key: &str) -> Result<Vec<Value>> {
        let mut items = Vec::new();
        for page in 1.. {
            let per_page = self.provider.per_page();
            let body = self.call(
                "GET",
                &format!("{path}?page={page}&per_page={per_page}"),
                None,
            )?;
            items.extend(array(&body[key]).iter().cloned());
            if !has_next_page(&body) {
                break;
            }
        }
        Ok(items)
    }

    /// Waits for the action a Hetzner request started to finish: it answers
    /// with `{"action": {...}}` and serves its progress at `/actions/<id>`.
    fn wait(&self, response: &Value) -> Result<()> {
        let mut action = response["action"].clone();
        for _ in 0..POLL_TRIES {
            match action["status"].as_str() {
                Some("success" | "completed") => return Ok(()),
                Some("error" | "errored") => bail!(
                    "{} action {} failed: {}",
                    self.provider.name(),
                    text(&action["id"]),
                    api_error(&action.to_string())
                ),
                _ => {}
            }
            std::thread::sleep(POLL_INTERVAL);
            let path = format!("/actions/{}", text(&action["id"]));
            action = self.call("GET", &path, None)?["action"].clone();
        }
        bail!(
            "timed out waiting for {} action {}",
            self.provider.name(),
            text(&action["id"])
        )
    }
}

/// Whether a Hetzner list response has another page:
/// `meta.pagination.next_page`.
fn has_next_page(body: &Value) -> bool {
    !body["meta"]["pagination"]["next_page"].is_null()
}

/// The message of an API error: Hetzner's `error.message`, a plain
/// `message`, UpCloud's `error.error_message`, or the body itself.
fn api_error(body: &str) -> String {
    let value: Value = serde_json::from_str(body).unwrap_or_default();
    value["error"]["message"]
        .as_str()
        .or(value["message"].as_str())
        .or(value["error"]["error_message"].as_str())
        .map_or_else(|| body.trim().to_string(), str::to_string)
}

fn offers(api: &Api) -> Result<Vec<Offer>> {
    Ok(match api.provider {
        Provider::Hetzner => {
            hetzner_offers(&Value::Array(api.list("/server_types", "server_types")?))
        }
        Provider::UpCloud => upcloud_offers(
            &api.call("GET", "/plan", None)?,
            &api.call("GET", "/price", None)?,
        ),
    })
}

fn servers(api: &Api) -> Result<Vec<Server>> {
    Ok(match api.provider {
        Provider::Hetzner => api
            .list("/servers", "servers")?
            .iter()
            .map(hetzner_server)
            .collect(),
        Provider::UpCloud => {
            let list = api.call("GET", "/server", None)?;
            let ips = api.call("GET", "/ip_address", None)?;
            array(&list["servers"]["server"])
                .iter()
                .map(|server| upcloud_server(server, array(&ips["ip_addresses"]["ip_address"])))
                .collect()
        }
    })
}

/// One server, fresh from the API.
fn get(api: &Api, id: &str) -> Result<Server> {
    Ok(match api.provider {
        Provider::Hetzner => {
            hetzner_server(&api.call("GET", &format!("/servers/{id}"), None)?["server"])
        }
        Provider::UpCloud => upcloud_server(
            &api.call("GET", &format!("/server/{id}"), None)?["server"],
            &[],
        ),
    })
}

/// The `POST /server` body. UpCloud's cloud-init templates take the
/// user-data only with `metadata` on, and want a login user with SSH keys.
fn upcloud_server_body(
    spec: &Spec,
    offer: &Offer,
    template: &Value,
    tier: &str,
    username: &str,
    ssh_keys: &[String],
    user_data: &str,
) -> Value {
    let interface = |kind: &str| {
        json!({
            "type": kind,
            "ip_addresses": { "ip_address": [{ "family": "IPv4" }] },
        })
    };
    json!({ "server": {
        "zone": offer.location,
        "title": spec.name,
        "hostname": spec.name,
        "plan": offer.server_type,
        "metadata": "yes",
        "user_data": user_data,
        "login_user": {
            "username": username,
            "ssh_keys": { "ssh_key": ssh_keys },
        },
        "storage_devices": { "storage_device": [{
            "action": "clone",
            "storage": template,
            "title": format!("{}-disk", spec.name),
            "size": offer.disk_gib,
            "tier": tier,
        }]},
        "networking": { "interfaces": { "interface": [
            interface("public"),
            interface("utility"),
        ]}},
    }})
}

/// The SSH keys the cloud-init user-data authorizes: the `ssh-*`, `ecdsa-*`
/// and `sk-*` entries of its lists.
fn authorized_keys(user_data: &str) -> Vec<String> {
    user_data
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- "))
        .map(|key| key.trim().trim_matches(['"', '\'']))
        .filter(|key| ["ssh-", "ecdsa-", "sk-"].iter().any(|p| key.starts_with(p)))
        .map(str::to_string)
        .collect()
}

/// Polls a server until `ready` holds it, for the APIs whose requests start
/// no action to wait on.
fn wait_for(api: &Api, id: &str, ready: impl Fn(&Server) -> bool) -> Result<Server> {
    for _ in 0..POLL_TRIES {
        let server = get(api, id)?;
        if ready(&server) {
            return Ok(server);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    bail!("timed out waiting for {} server {id}", api.provider.name())
}

fn find(api: &Api, name: &str) -> Result<Server> {
    servers(api)?
        .into_iter()
        .find(|server| server.name == name)
        .with_context(|| format!("VM '{name}' not found on {}", api.provider.name()))
}

fn run(provider: Provider, args: &[String]) -> Result<()> {
    let cfg = VmConfig::load();
    let Some(command) = args.first().map(String::as_str) else {
        bail!(
            "usage: uz vm <command> [options] --provider {}",
            provider.name()
        );
    };
    let rest = &args[1..];
    let name = || -> Result<&str> {
        rest.first()
            .map(String::as_str)
            .filter(|name| !name.starts_with('-'))
            .with_context(|| {
                format!(
                    "usage: uz vm {command} <name> --provider {}",
                    provider.name()
                )
            })
    };
    let force = || -> Result<bool> {
        match &rest[1..] {
            [] => Ok(false),
            [flag] if flag == "--force" => Ok(true),
            [other, ..] => bail!("unknown option: {other}"),
        }
    };
    match command {
        "-h" | "--help" => {
            print!("{CLOUD_HELP}");
            return Ok(());
        }
        "snapshot" | "fork" | "mount" | "config" => {
            bail!("'{command}' is only available for local VMs")
        }
        // Through the cloud crate, with credentials of its own.
        "volumes" => return volumes::run(Some(provider), rest),
        _ => {}
    }
    let api = &Api::connect(provider)?;
    match command {
        "create" => create(api, &cfg, &Spec::parse(rest, &cfg, provider)?),
        "list" => list(api, rest.iter().any(|arg| arg == "-a" || arg == "--all")),
        "info" | "inspect" => info(&get(api, &find(api, name()?)?.id)?),
        "ip" => {
            let server = find(api, name()?)?;
            let ip = server.ipv4.context("the VM has no public IPv4 address")?;
            println!("{ip}");
            Ok(())
        }
        "start" => power(api, &find(api, name()?)?, Power::Start),
        "stop" => {
            let server = find(api, name()?)?;
            power(
                api,
                &server,
                if force()? {
                    Power::Off
                } else {
                    Power::Shutdown
                },
            )
        }
        "restart" => {
            let server = find(api, name()?)?;
            power(
                api,
                &server,
                if force()? {
                    Power::Reset
                } else {
                    Power::Reboot
                },
            )
        }
        "remove" => remove(api, &find(api, name()?)?, force()?),
        "firewall" => firewall::run(api, rest),
        other => bail!("unknown command '{other}'; see 'uz vm --help'"),
    }
}

fn create(api: &Api, cfg: &VmConfig, spec: &Spec) -> Result<()> {
    let provider = api.provider;
    if provider != Provider::Hetzner && !spec.start {
        bail!(
            "{} servers always start when created; --no-start is not supported",
            provider.name()
        );
    }
    let user_data = std::fs::read_to_string(cfg.user_data()?)?;
    if servers(api)?.iter().any(|server| server.name == spec.name) {
        bail!("VM '{}' already exists on {}", spec.name, provider.name());
    }
    let offers = offers(api)?;
    let offer = choose(&offers, spec).with_context(|| {
        format!(
            "no {} {} server type has {} vCPUs, {} MiB memory and {} GiB disk{}",
            provider.name(),
            spec.arch,
            spec.vcpus,
            spec.memory_mib,
            spec.disk_gib,
            spec.location
                .as_ref()
                .map(|loc| format!(" in {loc}"))
                .unwrap_or_default()
        )
    })?;
    println!(
        "Creating '{}' on {} as {} ({} vCPUs, {} MiB, {} GiB) in {} at {:.2}/month",
        spec.name,
        provider.name(),
        offer.server_type,
        offer.vcpus,
        offer.memory_mib,
        offer.disk_gib,
        offer.location,
        offer.price
    );
    let image = spec.image.as_deref().unwrap_or(provider.default_image());
    let server = match provider {
        Provider::Hetzner => {
            let body = json!({
                "name": spec.name,
                "server_type": offer.server_type,
                "image": image,
                "location": offer.location,
                "user_data": user_data,
                "start_after_create": spec.start,
            });
            let response = api.call("POST", "/servers", Some(&body))?;
            if spec.start && spec.wait_for_ip {
                api.wait(&response)?;
            }
            hetzner_server(&response["server"])
        }
        Provider::UpCloud => {
            let ssh_keys = authorized_keys(&user_data);
            if ssh_keys.is_empty() {
                bail!("UpCloud needs an SSH key; the cloud-init user-data authorizes none");
            }
            let plans = api.call("GET", "/plan", None)?;
            let tier = array(&plans["plans"]["plan"])
                .iter()
                .find(|plan| plan["name"] == offer.server_type.as_str())
                .map_or_else(|| "maxiops".to_string(), |plan| text(&plan["storage_tier"]));
            let templates = api.call("GET", "/storage/template", None)?;
            let templates = array(&templates["storages"]["storage"]);
            let template = templates
                .iter()
                .find(|t| {
                    t["uuid"] == image
                        || text(&t["title"])
                            .to_ascii_lowercase()
                            .starts_with(&image.to_ascii_lowercase())
                })
                .with_context(|| {
                    let titles: Vec<String> = templates.iter().map(|t| text(&t["title"])).collect();
                    format!("no template '{image}'; there are: {}", titles.join(", "))
                })?;
            let body = upcloud_server_body(
                spec,
                offer,
                &template["uuid"],
                &tier,
                &cfg.username,
                &ssh_keys,
                &user_data,
            );
            let server = upcloud_server(&api.call("POST", "/server", Some(&body))?["server"], &[]);
            if spec.wait_for_ip {
                wait_for(api, &server.id, |s| {
                    s.status == "started" && s.ipv4.is_some()
                })?
            } else {
                server
            }
        }
    };
    if !spec.start {
        println!("VM '{}' created but not started", spec.name);
        return Ok(());
    }
    println!("VM '{}' created and started", spec.name);
    if !spec.wait_for_ip {
        return Ok(());
    }
    match &server.ipv4 {
        Some(ip) => {
            println!("VM IP address: {ip}");
            register_host(cfg, &spec.name, ip);
        }
        None => eprintln!("uz vm: warning: the VM has no public IPv4 address yet"),
    }
    Ok(())
}

fn list(api: &Api, all: bool) -> Result<()> {
    let servers: Vec<Server> = servers(api)?
        .into_iter()
        .filter(|server| all || server.status == api.provider.running_status())
        .collect();
    println!(
        "{:<24} {:<10} {:<14} {:<8} IPV4",
        "NAME", "STATUS", "TYPE", "LOCATION"
    );
    for s in servers {
        println!(
            "{:<24} {:<10} {:<14} {:<8} {}",
            s.name,
            s.status,
            s.server_type,
            s.location,
            s.ipv4.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

fn info(server: &Server) -> Result<()> {
    println!("Name:      {}", server.name);
    println!("ID:        {}", server.id);
    println!("Status:    {}", server.status);
    println!("Type:      {}", server.server_type);
    println!("Location:  {}", server.location);
    println!("vCPUs:     {}", server.vcpus);
    println!("Memory:    {} MiB", server.memory_mib);
    println!("Disk:      {} GiB", server.disk_gib);
    println!("IPv4:      {}", server.ipv4.as_deref().unwrap_or("-"));
    Ok(())
}

#[derive(Clone, Copy)]
enum Power {
    Start,
    Shutdown,
    Off,
    Reboot,
    Reset,
}

fn power(api: &Api, server: &Server, action: Power) -> Result<()> {
    let id = &server.id;
    match api.provider {
        Provider::Hetzner => {
            let verb = match action {
                Power::Start => "poweron",
                Power::Shutdown => "shutdown",
                Power::Off => "poweroff",
                Power::Reboot => "reboot",
                Power::Reset => "reset",
            };
            api.wait(&api.call("POST", &format!("/servers/{id}/actions/{verb}"), None)?)?;
        }
        Provider::UpCloud => {
            let (verb, body, status) = upcloud_power(action);
            api.call("POST", &format!("/server/{id}/{verb}"), body.as_ref())?;
            wait_for(api, id, |s| s.status == status)?;
        }
    }
    println!("VM '{}': done", server.name);
    Ok(())
}

/// UpCloud's verb, body and final state for a power action. A soft stop
/// gives the server a minute before UpCloud stops it hard.
fn upcloud_power(action: Power) -> (&'static str, Option<Value>, &'static str) {
    let stop = |kind: &str| json!({ "stop_type": kind, "timeout": "60" });
    let restart = |kind: &str| {
        let mut body = stop(kind);
        body["timeout_action"] = json!("destroy");
        json!({ "restart_server": body })
    };
    match action {
        Power::Start => ("start", None, "started"),
        Power::Shutdown => (
            "stop",
            Some(json!({ "stop_server": stop("soft") })),
            "stopped",
        ),
        Power::Off => (
            "stop",
            Some(json!({ "stop_server": stop("hard") })),
            "stopped",
        ),
        Power::Reboot => ("restart", Some(restart("soft")), "started"),
        Power::Reset => ("restart", Some(restart("hard")), "started"),
    }
}

fn remove(api: &Api, server: &Server, force: bool) -> Result<()> {
    if server.status == api.provider.running_status() && !force {
        bail!(
            "VM '{}' is running; stop it first or use --force",
            server.name
        );
    }
    let id = &server.id;
    match api.provider {
        Provider::Hetzner => api.wait(&api.call("DELETE", &format!("/servers/{id}"), None)?)?,
        Provider::UpCloud => {
            // UpCloud deletes only stopped servers; the disks and their
            // backups go with it.
            if server.status != "stopped" {
                let (verb, body, status) = upcloud_power(Power::Off);
                api.call("POST", &format!("/server/{id}/{verb}"), body.as_ref())?;
                wait_for(api, id, |s| s.status == status)?;
            }
            let path = format!("/server/{id}?storages=1&backups=delete");
            drop(api.call("DELETE", &path, None)?)
        }
    }
    for path in ssh_config_paths(&server.name) {
        match std::fs::remove_file(&path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                eprintln!("uz vm: warning: could not remove {}: {err}", path.display())
            }
            _ => {}
        }
    }
    println!("VM '{}' removed", server.name);
    Ok(())
}

/// Where a VM's ssh_config entry may live: the system directory `vm` uses,
/// then `~/.ssh/config.d` for when uz runs without root.
fn ssh_config_paths(host: &str) -> Vec<PathBuf> {
    let file = format!("{host}.conf");
    let mut paths = vec![Path::new(SSH_CONFIG_D).join(&file)];
    if let Some(home) = std::env::var_os("HOME") {
        paths.push(Path::new(&home).join(".ssh/config.d").join(&file));
    }
    paths
}

/// Writes the VM's ssh_config entry, like `vm` does; failures are non-fatal.
fn register_host(cfg: &VmConfig, host: &str, ip: &str) {
    // The first line says it's uz's to take away again (`uz net forget`).
    let entry = format!(
        "# Written by uz vm\nHost {host}\n    HostName {ip}\n    User {}\n    Port 22\n    \
         IdentityFile {}\n",
        cfg.username, cfg.identity_file
    );
    for path in ssh_config_paths(host) {
        let written = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&path, &entry));
        if written.is_ok() {
            println!("SSH config written to {}", path.display());
            return;
        }
    }
    eprintln!("uz vm: warning: could not write an ssh_config entry for '{host}'");
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn strings(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    fn offer(ty: &str, loc: &str, vcpus: u32, memory_mib: u64, disk_gib: u64, price: f64) -> Offer {
        Offer {
            server_type: ty.to_string(),
            location: loc.to_string(),
            arch: "x86".to_string(),
            vcpus,
            memory_mib,
            disk_gib,
            price,
        }
    }

    #[test]
    fn provider_is_taken_out_of_the_command_line() {
        let (provider, rest) = split_provider(&strings(&[
            "create",
            "uc3",
            "--provider",
            "hetzner",
            "--vcpus",
            "4",
        ]))
        .unwrap();
        assert_eq!(provider, Some(Provider::Hetzner));
        assert_eq!(rest, strings(&["create", "uc3", "--vcpus", "4"]));
        let (provider, rest) = split_provider(&strings(&["list", "--provider=upcloud"])).unwrap();
        assert_eq!(provider, Some(Provider::UpCloud));
        assert_eq!(rest, strings(&["list"]));
        let (provider, _) = split_provider(&strings(&["list", "--provider", "local"])).unwrap();
        assert_eq!(provider, None);
        assert!(split_provider(&strings(&["list", "--provider", "aws"])).is_err());
        assert!(split_provider(&strings(&["list", "--provider", "digitalocean"])).is_err());
        assert!(split_provider(&strings(&["list", "--provider", "ovh"])).is_err());
        assert!(split_provider(&strings(&["list", "--provider"])).is_err());
    }

    #[test]
    fn sizes_parse_like_vm() {
        assert_eq!(parse_memory("4GiB").unwrap(), 4 << 20);
        assert_eq!(parse_memory("512M").unwrap(), 512 << 10);
        assert_eq!(parse_memory("4096").unwrap(), 4096);
        assert_eq!(parse_disk_size("60G").unwrap(), 60 << 30);
        assert_eq!(parse_disk_size("512MiB").unwrap(), 512 << 20);
        assert_eq!(parse_disk_size("10").unwrap(), 10 << 30);
        assert!(parse_disk_size("big").is_err());
    }

    #[test]
    fn spec_takes_the_vm_options_and_config_defaults() {
        let cfg = VmConfig::parse("default_vcpus: 3\nusername: hamed\n");
        let spec = Spec::parse(
            &strings(&[
                "uc3",
                "--memory",
                "4GiB",
                "--disk-size",
                "60G",
                "--location",
                "hel1",
            ]),
            &cfg,
            Provider::Hetzner,
        )
        .unwrap();
        assert_eq!(spec.name, "uc3");
        assert_eq!(spec.vcpus, 3);
        assert_eq!(spec.memory_mib, 4096);
        assert_eq!(spec.disk_gib, 60);
        assert_eq!(spec.location.as_deref(), Some("hel1"));
        assert_eq!(cfg.username, "hamed");
        assert!(
            Spec::parse(
                &strings(&["uc3", "--mount", "/src"]),
                &cfg,
                Provider::Hetzner
            )
            .is_err()
        );
        assert!(Spec::parse(&strings(&["--vcpus", "2"]), &cfg, Provider::Hetzner).is_err());
    }

    #[test]
    fn upcloud_defaults_to_the_smallest_type_in_denmark() {
        let cfg = VmConfig::default();
        let spec = Spec::parse(&strings(&["uc5"]), &cfg, Provider::UpCloud).unwrap();
        assert_eq!(spec.location.as_deref(), Some("dk-cph1"));
        let offers = [
            offer("1xCPU-1GB", "dk-cph1", 1, 1024, 10, 5.0),
            offer("2xCPU-4GB", "dk-cph1", 2, 4096, 80, 18.0),
            offer("1xCPU-1GB", "de-fra1", 1, 1024, 10, 4.0),
        ];
        let chosen = choose(&offers, &spec).unwrap();
        assert_eq!(
            (chosen.server_type.as_str(), chosen.location.as_str()),
            ("1xCPU-1GB", "dk-cph1")
        );
        let asked = Spec::parse(
            &strings(&["uc5", "--vcpus", "2", "--location", "de-fra1"]),
            &cfg,
            Provider::UpCloud,
        )
        .unwrap();
        assert_eq!(
            (asked.vcpus, asked.location.as_deref()),
            (2, Some("de-fra1"))
        );
    }

    #[test]
    fn chooses_the_cheapest_type_that_is_big_enough() {
        let offers = [
            offer("small", "fsn1", 2, 4096, 40, 4.0),
            offer("big", "fsn1", 4, 8192, 80, 9.0),
            offer("big", "ash", 4, 8192, 80, 12.0),
            offer("bigger", "fsn1", 8, 16384, 160, 18.0),
        ];
        let cfg = VmConfig::default();
        let spec = Spec::parse(
            &strings(&[
                "uc3",
                "--memory",
                "4GiB",
                "--vcpus",
                "4",
                "--disk-size",
                "60G",
            ]),
            &cfg,
            Provider::Hetzner,
        )
        .unwrap();
        let chosen = choose(&offers, &spec).unwrap();
        assert_eq!(
            (chosen.server_type.as_str(), chosen.location.as_str()),
            ("big", "fsn1")
        );

        let in_ash = Spec {
            location: Some("ash".to_string()),
            ..spec
        };
        assert_eq!(choose(&offers, &in_ash).unwrap().location, "ash");
        let arm = Spec {
            arch: "arm".to_string(),
            ..in_ash
        };
        assert_eq!(choose(&offers, &arm), None);
    }

    #[test]
    fn hetzner_types_become_offers_per_location() {
        let types = json!([
            {"name": "cx33", "cores": 4, "memory": 8.0, "disk": 80, "architecture": "x86",
             "deprecation": null,
             "locations": [{"name": "fsn1", "deprecation": null},
                           {"name": "hel1", "deprecation": {"announced": "x"}}],
             "prices": [{"location": "fsn1", "price_monthly": {"net": "5.4900000000"}},
                        {"location": "hel1", "price_monthly": {"net": "5.4900000000"}}]},
            {"name": "cx11", "cores": 1, "memory": 2.0, "disk": 20, "architecture": "x86",
             "deprecated": true,
             "prices": [{"location": "fsn1", "price_monthly": {"net": "3.0"}}]}
        ]);
        assert_eq!(
            hetzner_offers(&types),
            [Offer {
                price: 5.49,
                ..offer("cx33", "fsn1", 4, 8192, 80, 0.0)
            }]
        );
    }

    #[test]
    fn upcloud_plans_are_priced_per_zone() {
        let plans = json!({"plans": {"plan": [
            {"name": "2xCPU-4GB", "core_number": 2, "memory_amount": 4096,
             "storage_size": 80, "storage_tier": "maxiops"},
            {"name": "GPU-8xCPU-64GB-1xL40S", "core_number": 8, "memory_amount": 65536,
             "storage_size": 400, "storage_tier": "maxiops"}
        ]}});
        let prices = json!({"prices": {"zone": [
            {"name": "de-fra1", "server_plan_2xCPU-4GB": {"amount": 1, "price": 2.5}},
            {"name": "fi-hel1", "server_plan_2xCPU-4GB": {"amount": 1, "price": 3.0},
             "server_plan_GPU-8xCPU-64GB-1xL40S": {"amount": 1, "price": 150}}
        ]}});
        let offers = upcloud_offers(&plans, &prices);
        assert_eq!(offers.len(), 3);
        assert_eq!(
            offers[0],
            offer("2xCPU-4GB", "de-fra1", 2, 4096, 80, 0.025 * 672.0)
        );
        assert_eq!(offers[2].location, "fi-hel1");
    }

    #[test]
    fn upcloud_servers_boot_the_template_with_cloud_init() {
        let user_data = "#cloud-config\nusers:\n  - name: vm\n    ssh_authorized_keys:\n      - ssh-ed25519 AAAA me@host\n      - \"ecdsa-sha2-nistp256 BBBB\"\n";
        let keys = authorized_keys(user_data);
        assert_eq!(
            keys,
            ["ssh-ed25519 AAAA me@host", "ecdsa-sha2-nistp256 BBBB"]
        );
        let spec =
            Spec::parse(&strings(&["uc5"]), &VmConfig::default(), Provider::UpCloud).unwrap();
        let body = upcloud_server_body(
            &spec,
            &offer("2xCPU-4GB", "de-fra1", 2, 4096, 80, 16.8),
            &json!("t1"),
            "maxiops",
            "vm",
            &keys,
            user_data,
        );
        let server = &body["server"];
        assert_eq!(server["metadata"], "yes");
        assert_eq!(server["zone"], "de-fra1");
        assert_eq!(
            server["storage_devices"]["storage_device"][0]["storage"],
            "t1"
        );
        assert_eq!(server["storage_devices"]["storage_device"][0]["size"], 80);
        assert_eq!(
            server["login_user"]["ssh_keys"]["ssh_key"][1],
            "ecdsa-sha2-nistp256 BBBB"
        );
        let (verb, stop, state) = upcloud_power(Power::Off);
        assert_eq!((verb, state), ("stop", "stopped"));
        assert_eq!(stop.unwrap()["stop_server"]["stop_type"], "hard");
        let (_, restart, _) = upcloud_power(Power::Reboot);
        assert_eq!(
            restart.unwrap()["restart_server"]["timeout_action"],
            "destroy"
        );
    }

    #[test]
    fn servers_map_from_the_api_output() {
        let server = hetzner_server(&json!({
            "id": 42, "name": "uc3", "status": "running",
            "server_type": {"name": "cx33", "cores": 4, "memory": 8.0, "disk": 80},
            "datacenter": {"location": {"name": "fsn1"}},
            "public_net": {"ipv4": {"ip": "1.2.3.4"}}
        }));
        assert_eq!(server.id, "42");
        assert_eq!(server.location, "fsn1");
        assert_eq!(server.memory_mib, 8192);
        assert_eq!(server.ipv4.as_deref(), Some("1.2.3.4"));

        let ips = [
            json!({"access": "utility", "family": "IPv4", "address": "10.1.0.2", "server": "u1"}),
            json!({"access": "public", "family": "IPv4", "address": "7.7.7.7", "server": "u1"}),
            json!({"access": "public", "family": "IPv4", "address": "8.8.8.8", "server": "u2"}),
        ];
        let listed = upcloud_server(
            &json!({"uuid": "u1", "title": "uc5", "state": "started", "plan": "2xCPU-4GB",
                    "zone": "de-fra1", "core_number": "2", "memory_amount": "4096"}),
            &ips,
        );
        assert_eq!(listed.name, "uc5");
        assert_eq!(listed.vcpus, 2);
        assert_eq!(listed.ipv4.as_deref(), Some("7.7.7.7"));
        let single = upcloud_server(
            &json!({"uuid": "u1", "title": "uc5", "state": "started",
                    "ip_addresses": {"ip_address": [
                        {"access": "public", "family": "IPv4", "address": "7.7.7.7"}]},
                    "storage_devices": {"storage_device": [{"storage_size": 80}]}}),
            &[],
        );
        assert_eq!(single.disk_gib, 80);
        assert_eq!(single.ipv4.as_deref(), Some("7.7.7.7"));
    }

    #[test]
    fn pages_and_errors_read_both_apis() {
        assert!(has_next_page(
            &json!({"meta": {"pagination": {"next_page": 2}}})
        ));
        assert!(!has_next_page(
            &json!({"meta": {"pagination": {"next_page": null}}})
        ));
        assert_eq!(
            api_error(r#"{"error": {"code": "unauthorized", "message": "invalid token"}}"#),
            "invalid token"
        );
        assert_eq!(
            api_error(r#"{"id": "not_found", "message": "gone"}"#),
            "gone"
        );
        assert_eq!(
            api_error(
                r#"{"error": {"error_code": "AUTHENTICATION_FAILED", "error_message": "no"}}"#
            ),
            "no"
        );
        assert_eq!(api_error("Bad Gateway\n"), "Bad Gateway");
    }
}
