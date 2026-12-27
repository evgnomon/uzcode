// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz daemon install`: puts the uzcode daemon on hosts from the
//! control node.
//!
//! It only puts the daemon on the host - no mesh, no keys, no vault. For
//! each host it gets uzcoded for the host's architecture - downloaded
//! from the release of this uz on git.clusterlean.com, or built when run inside a uzcode
//! checkout - copies it over and runs `uzcoded setup` there, which installs the binary and
//! the systemd unit (see [`crate::setup`]). Whatever the mesh needs is
//! the daemon's own business once it runs.
//!
//! A new host goes into the inventory with only how to reach it over
//! ssh. Running it again for a host that is already installed just
//! reinstalls, and `--all` does that for every host - e.g. to roll out
//! a new version of the daemon.
//!
//! `--group G` does it for the nodes of a node group (ADR-0002), which
//! aren't in the inventory: it rolls out the build the cluster's new nodes
//! get (the one `uz daemon publish` gave it, else the latest release), one
//! node at a time, each reached over ssh as root at its address with its
//! host key kept under `uzcode-node-<name>` (autoscaled servers reuse
//! addresses). It goes on to the next node once this one's uzcoded says
//! it runs the build and its node is Ready, and stops at one that doesn't
//! (#132).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::error::{Context, Result};
use crate::inventory::{self, Host, Inventory, NewHost};
use crate::publish::{Published, kubectl, sha256, sum_of};
use crate::remote::Target;

const USAGE: &str = "usage: uz daemon install NAME [[USER@]SSH_HOST]
       uz daemon install --all
       uz daemon install --group GROUP [--context CONTEXT]

Install the uzcode daemon (binary and systemd service) on a host with
systemd. That is all it does: the daemon starts with the mesh off, and
sets the mesh up itself once `uz net mesh add NAME` and
`uz net mesh apply` have given it a config.

  NAME      the host's name (and its name in the inventory)
  SSH_HOST  where it is reached over ssh; USER defaults to root. Leave
            it out when NAME is already an ssh alias (e.g. one written
            by uz vm / uz-agent-mcp)
  --all     reinstall every host in the inventory, e.g. to roll out a
            new version of the daemon
  --group   roll the cluster's uzcoded out to the running nodes of a
            node group, one at a time (through the cluster's bastion,
            when it has one): the build `uz daemon publish`
            gave the cluster, else the latest release. A node that runs
            it already is left alone; the rollout stops at a node whose
            uzcoded doesn't come back with it, or whose node isn't Ready
  --context the kubeconfig context, with --group [default: the current]

uzcoded comes from the release of this uz on git.clusterlean.com, checked against the
release's SHA256SUMS. Run from inside a uzcode checkout, it is built
from the checkout instead. Running it again for a host that is already
installed reinstalls it.";

pub const SUMMARY: &str = "install the uzcode daemon on a host with systemd";

pub fn run(args: &[String]) -> Result<()> {
    match args {
        [flag] if flag == "--summary" => {
            println!("{SUMMARY}");
            return Ok(());
        }
        [flag] if flag == "help" => {
            println!("{USAGE}");
            return Ok(());
        }
        _ if crate::flags::wants_help(args) => {
            println!("{USAGE}");
            return Ok(());
        }
        _ => {}
    }

    if args.first().is_some_and(|a| a == "--group") {
        return group(&args[1..]);
    }

    let dir = inventory::find()?;
    inventory::init(&dir)?;
    let mut inv = Inventory::load(&dir)?;
    let names: Vec<String> = match args {
        [flag] if flag == "--all" => inv.hosts.iter().map(|h| h.name.clone()).collect(),
        [n] => vec![record(&mut inv, n, n)?],
        [n, t] => vec![record(&mut inv, n, t)?],
        _ => bail!("{USAGE}"),
    };

    let mut builds = Builds::default();
    for name in &names {
        let host = inv.host(name).expect("selected from the inventory");
        install(&inv.root, &mut builds, host).with_ctx(|| format!("install {name}"))?;
        if !host.mesh_enabled {
            println!("{name} has the daemon, with the mesh off. To add it: uz net mesh add {name}");
        }
    }
    Ok(())
}

/// Make sure `name` is in the inventory, adding it if it is new, and
/// return it. A new host is refused unless it answers over ssh and runs
/// systemd, before anything is written to the inventory.
fn record(inv: &mut Inventory, name: &str, target: &str) -> Result<String> {
    if inv.host(name).is_some() {
        println!("{name} is already in the inventory; reinstalling");
        return Ok(name.to_string());
    }
    let (user, ssh_host) = target.split_once('@').unwrap_or(("root", target));
    check_target(user, ssh_host)?;
    inv.add_host(NewHost {
        name: name.to_string(),
        // An ssh alias is resolved by ssh itself; repeating it as
        // ansible_host would only hide a later change to the alias.
        ansible_host: if ssh_host == name { "" } else { ssh_host }.to_string(),
        ansible_user: user.to_string(),
        ..Default::default()
    })?;
    println!("added {name} to the inventory");
    Ok(name.to_string())
}

fn check_target(user: &str, host: &str) -> Result<()> {
    let ok = Command::new("ssh")
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"])
        .arg(format!("{user}@{host}"))
        .arg("test -d /run/systemd/system")
        .status()
        .ctx("run ssh")?
        .success();
    if !ok {
        bail!("{user}@{host} is not reachable over ssh, or does not run systemd");
    }
    Ok(())
}

/// Copy uzcoded to `host` and run setup there.
fn install(root: &Path, builds: &mut Builds, host: &Host) -> Result<()> {
    println!(
        "
== {} ==",
        host.name
    );
    let target = Target::for_host(host)?;

    let arch = target.output("uname -m")?;
    let binary = builds.get(root, &arch)?;

    let dir = target.stage(&[("uzcoded", binary.as_path())])?;
    let result = target.run_as_root(&[format!("{dir}/uzcoded"), "setup".to_string()]);
    target.remove_all(&dir);
    result
}

/// uzcoded binaries, one per target architecture, so installing on
/// twenty hosts doesn't mean twenty downloads or compiles. With a build
/// the cluster published, they are that one's.
#[derive(Default)]
struct Builds(BTreeMap<String, PathBuf>, Option<Published>);

impl Builds {
    /// A static (musl) uzcoded for `arch` as `uname -m` reports it, so
    /// it runs on a target whose libc is older than the control node's:
    /// built from the checkout at `root`, or downloaded when `root` is
    /// empty.
    fn get(&mut self, root: &Path, arch: &str) -> Result<PathBuf> {
        if let Some(path) = self.0.get(arch) {
            return Ok(path.clone());
        }
        if !matches!(arch, "x86_64" | "aarch64") {
            bail!("no uzcoded for a {arch} host (x86_64 and aarch64 are supported)");
        }
        let cache = cache()?;
        let path = if let Some(published) = &self.1 {
            fetch(
                &cache.join("published").join(&published.version),
                &std::iter::once(published.base.as_str())
                    .chain(published.mirrors.split_whitespace())
                    .collect::<Vec<_>>(),
                &published.sums,
                &published.version,
                arch,
            )?
        } else if root.as_os_str().is_empty() {
            download(&cache.join("release"), arch)?
        } else {
            build(root, &cache.join("build").join(arch), arch)?
        };
        self.0.insert(arch.to_string(), path.clone());
        Ok(path)
    }
}

fn cache() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| err!("HOME is not set"))?;
    Ok(Path::new(&home).join(".cache/uz-daemon"))
}

/// A static uzcoded for `arch` built from the checkout at `root`, in the
/// same cache `install` builds in.
pub fn build_for(root: &Path, arch: &str) -> Result<PathBuf> {
    if !matches!(arch, "x86_64" | "aarch64") {
        bail!("no uzcoded for {arch} (x86_64 and aarch64 are supported)");
    }
    build(root, &cache()?.join("build").join(arch), arch)
}

/// Build uzcoded for `arch` from the checkout at `root`. Cargo's own
/// incremental state in `cache` makes a rebuild cheap across runs.
fn build(root: &Path, cache: &Path, arch: &str) -> Result<PathBuf> {
    let triple = format!("{arch}-unknown-linux-musl");
    println!("building uzcoded for {triple}");
    let status = Command::new("cargo")
        .args([
            "build",
            "--release",
            "--quiet",
            "-p",
            "uz-daemon",
            "--bin",
            "uzcoded",
        ])
        .args(["--target", &triple])
        .arg("--target-dir")
        .arg(cache)
        .current_dir(root)
        .status()
        .ctx("run cargo")?;
    if !status.success() {
        bail!(
            "cargo build for {triple} failed ({status}); the target may need \
             `rustup target add {triple}`"
        );
    }
    Ok(cache.join(&triple).join("release/uzcoded"))
}

/// The release this uz came from, set by make (see /Makefile); without
/// one, the latest release.
const RELEASE: Option<&str> = option_env!("VERSION");

/// Download `uzcoded-ARCH` from the release into `dir`, checked
/// against the release's SHA256SUMS.
fn download(dir: &Path, arch: &str) -> Result<PathBuf> {
    // graviola, or ring where this CPU can't run it (see crate::tls).
    crate::tls::install();
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(600))
        .build()
        .ctx("make an HTTP client")?;
    let tag = match RELEASE.filter(|v| !v.is_empty()) {
        Some(v) => format!("v{v}"),
        None => latest(&client)?,
    };
    let base = format!("{RELEASES}/download/{tag}");
    let sums = get(&client, &format!("{base}/SHA256SUMS"))?;
    fetch(
        dir,
        &[&base],
        &String::from_utf8_lossy(&sums),
        &format!("the {tag} release"),
        arch,
    )
}

fn get(client: &reqwest::blocking::Client, url: &str) -> Result<Vec<u8>> {
    let response = client
        .get(url)
        .send()
        .and_then(|r| r.error_for_status())
        .with_ctx(|| format!("download {url}"))?;
    Ok(response
        .bytes()
        .with_ctx(|| format!("download {url}"))?
        .to_vec())
}

/// Download `uzcoded-ARCH` from under the first of `bases` that has it
/// into `dir`, checked against its sum in `sums`; `what` names the build.
/// One downloaded before is taken as it is if it still matches.
fn fetch(dir: &Path, bases: &[&str], sums: &str, what: &str, arch: &str) -> Result<PathBuf> {
    let name = format!("uzcoded-{arch}");
    let want = sum_of(sums, &name)
        .ok_or_else(|| err!("{what} has no {name} in its SHA256SUMS"))?
        .to_string();
    let path = dir.join(&name);
    if fs::read(&path).is_ok_and(|b| sha256(&b) == want) {
        return Ok(path);
    }
    crate::tls::install();
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(600))
        .build()
        .ctx("make an HTTP client")?;
    println!("downloading {name} of {what}");
    let mut found = None;
    let mut errors = Vec::new();
    for base in bases {
        match get(&client, &format!("{base}/{name}")) {
            Ok(b) if sha256(&b) == want => {
                found = Some(b);
                break;
            }
            Ok(_) => errors.push(format!("{base}: {name} does not match its SHA256SUMS")),
            Err(e) => errors.push(format!("{e}")),
        }
    }
    let Some(binary) = found else {
        bail!("{name} of {what}: {}", errors.join("; "));
    };
    fs::create_dir_all(dir).with_ctx(|| format!("create {}", dir.display()))?;
    fs::write(&path, &binary).with_ctx(|| format!("write {}", path.display()))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
        .with_ctx(|| format!("chmod {}", path.display()))?;
    Ok(path)
}

/// `uz daemon install --group G [--context C]`.
fn group(args: &[String]) -> Result<()> {
    let (name, context) = match args {
        [g] => (g, None),
        [g, flag, c] | [flag, c, g] if flag == "--context" => (g, Some(c.as_str())),
        _ => bail!("{USAGE}"),
    };
    let context = match context {
        Some(c) => c.to_string(),
        None => kubectl(None, &["config", "current-context"], None)?
            .trim()
            .to_string(),
    };
    let context = Some(context.as_str());
    let published = Published::read(context)?;
    match &published {
        Some(p) => println!("rolling out uzcoded {}, the cluster's own build", p.version),
        None => println!(
            "rolling out the latest uzcoded release (`uz daemon publish` gives the cluster a \
             build of its own)"
        ),
    }
    let mut builds = Builds(BTreeMap::new(), published);
    let selector = format!("uzcode.ai/group={name}");
    let nodes: serde_json::Value = serde_json::from_str(&kubectl(
        context,
        &["get", "nodes", "-l", &selector, "-o", "json"],
        None,
    )?)
    .ctx("parse the group's nodes")?;
    let mut nodes: Vec<Node> = nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Node::parse)
        .collect();
    if nodes.is_empty() {
        // A bastion isn't a node of the cluster: it is reached through the tunnel.
        if let Some(address) = bastion_of(context, name)? {
            return bastion(name, &address, &mut builds);
        }
        bail!("no node of the cluster is in a group {name}");
    }
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    // A cluster with a bastion keeps its nodes' SSH off the internet: they
    // are reached through it, over the tunnel.
    let jump = groups_text(context)?
        .map(|text| crate::kube_groups::any_bastion_address(&text))
        .transpose()?
        .flatten();
    if let Some(address) = &jump {
        println!("reaching the nodes through the bastion at {address}");
    }
    let (mut done, mut had) = (0, 0);
    for node in &nodes {
        let binary = builds.get(Path::new(""), &node.arch)?;
        let sum = sha256(&fs::read(&binary).with_ctx(|| format!("read {}", binary.display()))?);
        if node.runs(&sum) {
            println!("{}: runs it already", node.name);
            had += 1;
            continue;
        }
        println!(
            "\n== {} ({}, uzcoded {}) ==",
            node.name,
            node.address,
            node.uzcoded.as_deref().unwrap_or("?")
        );
        let mut options = vec![
            format!("HostKeyAlias=uzcode-node-{}", node.name),
            "StrictHostKeyChecking=accept-new".into(),
        ];
        options.extend(jump.iter().map(|a| format!("ProxyJump=root@{a}")));
        let target = Target::ssh_unattended(
            &format!("root@{}", node.address),
            &options,
            Duration::from_secs(30),
        )
        .with_ctx(|| format!("ssh to {} at {}", node.name, node.address))?;
        let dir = target.stage(&[("uzcoded", binary.as_path())])?;
        let result = target.run_as_root(&[format!("{dir}/uzcoded"), "setup".to_string()]);
        target.remove_all(&dir);
        result.with_ctx(|| format!("install on {}", node.name))?;
        wait_for(context, &node.name, &sum)?;
        done += 1;
    }
    println!("{name}: {done} node(s) updated, {had} had it already");
    Ok(())
}

/// The mesh address of `name`, when it is a bastion group of `context`.
fn bastion_of(context: Option<&str>, name: &str) -> Result<Option<String>> {
    groups_text(context)?
        .map(|text| crate::kube_groups::bastion_address(&text, name))
        .transpose()
        .map(Option::flatten)
}

/// The groups of `context` in the user config, if it has them.
fn groups_text(context: Option<&str>) -> Result<Option<String>> {
    let home = std::env::var("HOME").ctx("HOME is not set")?;
    let path = crate::kube_groups::groups_path(Path::new(&home), context.unwrap_or_default());
    match fs::read_to_string(&path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => bail!("read {}: {e}", path.display()),
    }
}

/// Roll `builds` out to bastion group `name`'s host, at its mesh
/// `address` (this machine reaches it through the tunnel), and wait until
/// its uzcode service runs the new binary.
fn bastion(name: &str, address: &str, builds: &mut Builds) -> Result<()> {
    let target = Target::ssh_unattended(
        &format!("root@{address}"),
        &[
            format!("HostKeyAlias=uzcode-bastion-{name}"),
            "StrictHostKeyChecking=accept-new".into(),
        ],
        Duration::from_secs(30),
    )
    .with_ctx(|| format!("ssh to bastion {name} at {address}"))?;
    let arch = target.output("uname -m")?;
    let binary = builds.get(Path::new(""), &arch)?;
    let sum = sha256(&fs::read(&binary).with_ctx(|| format!("read {}", binary.display()))?);
    let installed = format!("sha256sum {}", crate::setup::BINARY_PATH);
    let runs = |target: &Target| {
        target
            .output(&installed)
            .is_ok_and(|out| out.split_whitespace().next() == Some(sum.as_str()))
    };
    if runs(&target) {
        println!("{name} ({address}): runs it already");
        return Ok(());
    }
    println!("\n== bastion {name} ({address}) ==");
    let dir = target.stage(&[("uzcoded", binary.as_path())])?;
    let result = target.run_as_root(&[format!("{dir}/uzcoded"), "setup".to_string()]);
    target.remove_all(&dir);
    result.with_ctx(|| format!("install on bastion {name}"))?;
    let started = std::time::Instant::now();
    while started.elapsed() < ROLLOUT_WAIT {
        let active = target
            .output("systemctl is-active uzcode")
            .unwrap_or_default();
        if active == "active" && runs(&target) {
            println!("{name}: runs the new uzcoded");
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    bail!(
        "bastion {name} didn't come back with the new uzcoded within {}s: see \
         `journalctl -u uzcode` on it",
        ROLLOUT_WAIT.as_secs()
    )
}

/// How long a node gets to come back with the new uzcoded, Ready.
const ROLLOUT_WAIT: Duration = Duration::from_secs(300);

/// Wait until `node`'s uzcoded says it runs the build with `sum`, and
/// the node is Ready.
fn wait_for(context: Option<&str>, node: &str, sum: &str) -> Result<()> {
    let started = std::time::Instant::now();
    let mut last = String::new();
    while started.elapsed() < ROLLOUT_WAIT {
        let read = kubectl(context, &["get", "node", node, "-o", "json"], None)
            .and_then(|out| serde_json::from_str::<serde_json::Value>(&out).ctx("parse the node"));
        match read.map(|n| Node::parse(&n)) {
            Ok(Some(n)) if n.runs(sum) && n.ready => {
                println!(
                    "{node}: runs uzcoded {}, Ready",
                    n.uzcoded.unwrap_or_default()
                );
                return Ok(());
            }
            Ok(Some(n)) if n.runs(sum) => last = "not Ready".into(),
            Ok(Some(n)) => {
                last = format!("it says uzcoded {}", n.uzcoded.as_deref().unwrap_or("?"))
            }
            Ok(None) => last = "the node can't be read".into(),
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    bail!(
        "{node} didn't come back with the new uzcoded within {}s ({last}); the rollout stops \
         here: see `journalctl -u uzcode` on it",
        ROLLOUT_WAIT.as_secs()
    )
}

/// A node of a group, as the rollout needs it.
struct Node {
    name: String,
    address: String,
    arch: String,
    ready: bool,
    uzcoded: Option<String>,
}

impl Node {
    fn parse(node: &serde_json::Value) -> Option<Node> {
        let addresses = node["status"]["addresses"].as_array()?;
        let address = |v4: bool| {
            addresses
                .iter()
                .filter(|a| a["type"] == "InternalIP" || a["type"] == "ExternalIP")
                .filter_map(|a| a["address"].as_str())
                .find(|a| a.contains(':') != v4)
                .map(str::to_string)
        };
        Some(Node {
            name: node["metadata"]["name"].as_str()?.to_string(),
            address: address(true).or_else(|| address(false))?,
            arch: crate::publish::arch_of(
                node["metadata"]["labels"]["kubernetes.io/arch"]
                    .as_str()
                    .unwrap_or("amd64"),
            ),
            ready: node["status"]["conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| c["type"] == "Ready" && c["status"] == "True"),
            uzcoded: node["metadata"]["annotations"][crate::kube::UZCODED_ANNOTATION]
                .as_str()
                .map(str::to_string),
        })
    }

    /// Whether its uzcoded says it is the build with `sum`.
    fn runs(&self, sum: &str) -> bool {
        self.uzcoded
            .as_deref()
            .and_then(|u| u.rsplit(' ').next())
            .is_some_and(|short| short.len() == 12 && sum.starts_with(short))
    }
}

/// The latest release's tag: Forgejo has no `latest/download/FILE`.
fn latest(client: &reqwest::blocking::Client) -> Result<String> {
    let url = format!("{API}/releases/latest");
    let release: serde_json::Value = client
        .get(&url)
        .send()
        .and_then(|r| r.error_for_status())
        .and_then(|r| r.json())
        .with_ctx(|| format!("ask {url} for the latest release"))?;
    release["tag_name"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| err!("{url} names no tag"))
}

const RELEASES: &str = "https://git.clusterlean.com/uzcode/uzcode/releases";
const API: &str = "https://git.clusterlean.com/api/v1/repos/uzcode/uzcode";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_runs_a_build_when_its_uzcoded_says_so() {
        let node = serde_json::json!({
            "metadata": {
                "name": "workers-899dpw",
                "labels": {"kubernetes.io/arch": "amd64"},
                "annotations": {"uzcode.ai/uzcoded": "0.4.8-3-gabc 1dcb14f25916"},
            },
            "status": {
                "addresses": [
                    {"type": "InternalIP", "address": "2a01:4f8::1"},
                    {"type": "InternalIP", "address": "168.119.246.116"},
                    {"type": "Hostname", "address": "workers-899dpw"},
                ],
                "conditions": [{"type": "Ready", "status": "True"}],
            },
        });
        let n = Node::parse(&node).unwrap();
        assert_eq!(n.address, "168.119.246.116");
        assert_eq!(n.arch, "x86_64");
        assert!(n.ready);
        assert!(n.runs("1dcb14f25916f93d88ad8b8fc767be85935c09d3f4ea5ee28071c213397d8708"));
        assert!(!n.runs("2dcb14f25916f93d88ad8b8fc767be85935c09d3f4ea5ee28071c213397d8708"));
    }
}
