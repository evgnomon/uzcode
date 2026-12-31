// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz bastion`: the bastion's keys and settings, kept in the user config
//! and delivered to the cluster, so the autoscaler can bring up a new
//! bastion that your machines and the nodes know (ADR-0002, #111).
//!
//! The vault keeps its WireGuard key and SSH host keys, the group's `mesh`
//! in groups.yaml its mesh address, public key, gateway and firewall
//! (#122; an inventory host named like the group before that). `apply` renders the bundle a
//! group's bastion comes up with ([`Bundle::bastion`]) and delivers it as
//! the Secret the autoscaler reads; `save` takes the keys back into the
//! vault, from that Secret or, with `--from-host`, from the bastion
//! itself (the first time, for one made by hand). `uz kube group apply`
//! and `save` run them. `replace` is `uz-bastion-replace`, in lib/uz: a new
//! bastion with no cluster at all (#127), from what `bundle` prints.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, ExitCode, Stdio};

use uz_daemon::bundle::Bundle;
use uz_daemon::daemon::ssh::{self, LIST_HOST_KEYS};
use uz_daemon::error::{Context, Result};
use uz_daemon::flags::{usage_of, wants_help};
use uz_daemon::inventory::{self, Inventory, Vault};
use uz_daemon::kube_groups::{self, BASTION_KEYS, NAMESPACE, bastion_key, groups_path};
use uz_daemon::remote::Target;
use uz_daemon::{bail, err};

const USAGE: &str = "usage: uz bastion COMMAND [--context NAME] [ARGS...]

The bastion's keys and settings: its WireGuard key and SSH host keys in
the vault (group_vars/uzcode/secrets.yml), its mesh address, public key,
gateway and firewall under the group's mesh: in groups.yaml. A group's
bastion (role: bastion) comes up with them, so when
the autoscaler replaces it, your machines and the nodes reach the new
one on the same Floating IP without changing anything (ADR-0002).

  apply                 deliver each bastion group's keys and settings to
                        the cluster, as the Secret uz-autoscaler/bastion-keys
                        the autoscaler makes a new bastion with
                        (`uz kube group apply` runs it)
  save                  take the keys back from that Secret into the vault
                        (`uz kube group save` runs it)
  save --from-host [HOST...]
                        take the SSH host keys off the bastion itself
                        into the vault: once, for a bastion made by hand
                        [default: each bastion group's host]
  bundle [GROUP]        print what GROUP's bastion comes up with, private keys
                        and all, from the vault: what `replace` reads
  replace [check|back|remove-old]
                        a new bastion on the same address, made from here
                        without the cluster (`uz bastion replace -h`)

--context is the kubeconfig context [default: the current one], whose
groups are ~/.config/uzcode/kube/<context>/groups.yaml.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--summary") {
        println!("The bastion's keys, from the vault to the cluster and back");
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("uz bastion: error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("{USAGE}");
        return Ok(());
    };
    match cmd.as_str() {
        "help" | "-h" | "--help" => {
            println!("{USAGE}");
            Ok(())
        }
        "apply" | "save" | "bundle" if wants_help(rest) => {
            println!(
                "usage: uz bastion {cmd} ...\n\n{}",
                usage_of(USAGE, &format!("  {cmd} "))
            );
            Ok(())
        }
        "apply" => {
            let (context, words, _) = options(rest, &[])?;
            if !words.is_empty() {
                bail!("usage: uz bastion apply [--context NAME]");
            }
            apply(&context)
        }
        "bundle" => {
            let (context, words, _) = options(rest, &[])?;
            bundle(&context, &words)
        }
        "save" => {
            let (context, words, from_host) = options(rest, &["--from-host"])?;
            if from_host {
                save_from_hosts(&context, &words)
            } else if !words.is_empty() {
                bail!("usage: uz bastion save [--context NAME] [--from-host [HOST...]]")
            } else {
                save(&context)
            }
        }
        "replace" => hand_over("uz-bastion-replace", rest),
        other => bail!("{USAGE}\n\nunknown command {other:?}"),
    }
}

/// Hands over to `program`, found next to this executable or on PATH. It
/// only returns when that cannot be run.
fn hand_over(program: &str, args: &[String]) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join(program)))
        .filter(|p| p.is_file());
    let mut cmd = Command::new(beside.unwrap_or_else(|| program.into()));
    let err = cmd.arg0(program).args(args).exec();
    bail!("running {program}: {err}")
}

/// `--context NAME` (or `UZ_KUBE_CONTEXT`, else the current one), the
/// other words, and whether a bare flag of `bare` was given.
fn options(args: &[String], bare: &[&str]) -> Result<(String, Vec<String>, bool)> {
    let mut context = std::env::var("UZ_KUBE_CONTEXT")
        .ok()
        .filter(|c| !c.is_empty());
    let mut words = Vec::new();
    let mut flag = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--context" => {
                context = Some(
                    it.next()
                        .ok_or_else(|| err!("--context needs a value"))?
                        .clone(),
                )
            }
            a if a.starts_with("--context=") => context = Some(a["--context=".len()..].to_string()),
            a if bare.contains(&a) => flag = true,
            a if a.starts_with('-') => bail!("unknown option {a}"),
            a => words.push(a.to_string()),
        }
    }
    let context = match context {
        Some(c) => c,
        None => kubectl(None, &["config", "current-context"], None)?
            .trim()
            .to_string(),
    };
    Ok((context, words, flag))
}

/// Run kubectl (on `context`), with `input` on its stdin.
fn kubectl(context: Option<&str>, args: &[&str], input: Option<&str>) -> Result<String> {
    let mut cmd = Command::new("kubectl");
    if let Some(c) = context {
        cmd.args(["--context", c]);
    }
    let mut child = cmd
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ctx("run kubectl")?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin.write_all(text.as_bytes()).ctx("write to kubectl")?;
    }
    let out = child.wait_with_output().ctx("run kubectl")?;
    if !out.status.success() {
        bail!(
            "kubectl {}: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The bastion groups of `context`'s groups.yaml.
fn bastion_groups(context: &str) -> Result<Vec<String>> {
    let home = std::env::var("HOME").ctx("HOME is not set")?;
    let path = groups_path(std::path::Path::new(&home), context);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => bail!("read {}: {e}", path.display()),
    };
    kube_groups::bastion_groups(&text).with_ctx(|| format!("in {}", path.display()))
}

/// The bundle each of `groups` comes up with, by group, from the vault and
/// the inventory. It needs no cluster.
fn bundles(groups: &[String]) -> Result<BTreeMap<String, String>> {
    let mut inv = Inventory::load(&inventory::find()?)?;
    inv.check_addresses()?;
    inv.expand_gateways(
        uz_daemon::apply::public_ipv4,
        &uz_daemon::kube_groups::user_api_ips(),
        &uz_daemon::kube_groups::user_edge_ips(),
    )?;
    let vault = Vault::new(&inv, "");
    let private_keys = vault.private_keys()?;
    let mut bundles = BTreeMap::new();
    for group in groups {
        if inv.host(group).is_none() {
            bail!(
                "group {group} is a bastion with no mesh: in groups.yaml (address, public_key, \
                 gateway, firewall) to take its place in the mesh from"
            );
        }
        let host_keys = vault.ssh_host_keys(group)?;
        let bundle = Bundle::bastion(&inv, &private_keys, &host_keys, group)
            .with_ctx(|| format!("group {group}"))?;
        bundles.insert(group.clone(), bundle.encode()?);
    }
    Ok(bundles)
}

fn bundle(context: &str, named: &[String]) -> Result<()> {
    let groups = bastion_groups(context)?;
    let group = match named {
        [name] if groups.contains(name) => name,
        [name] => bail!("{name} is no bastion group of {context}"),
        [] if groups.len() == 1 => &groups[0],
        _ => bail!("usage: uz bastion bundle [--context NAME] GROUP"),
    };
    for text in bundles(std::slice::from_ref(group))?.values() {
        print!("{text}");
    }
    Ok(())
}

fn apply(context: &str) -> Result<()> {
    let groups = bastion_groups(context)?;
    if groups.is_empty() {
        println!("{context} has no bastion group: nothing to deliver");
        return Ok(());
    }
    let data: BTreeMap<String, String> = bundles(&groups)?
        .into_iter()
        .map(|(group, text)| (bastion_key(&group), text))
        .collect();
    let secret = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": {
            "name": BASTION_KEYS,
            "namespace": NAMESPACE,
            "labels": {"app.kubernetes.io/managed-by": "uz"},
        },
        "stringData": data,
    });
    // Server-side: no copy of the keys in a last-applied annotation, and
    // a group no longer there leaves the Secret with it.
    kubectl(
        Some(context),
        &[
            "apply",
            "--server-side",
            "--force-conflicts",
            "--field-manager=uz-bastion",
            "-f",
            "-",
        ],
        Some(&secret.to_string()),
    )?;
    println!(
        "delivered the keys and settings of {} to {context} ({NAMESPACE}/{BASTION_KEYS})",
        groups.join(", ")
    );
    Ok(())
}

fn save(context: &str) -> Result<()> {
    let out = kubectl(
        Some(context),
        &[
            "-n",
            NAMESPACE,
            "get",
            "secret",
            BASTION_KEYS,
            "--ignore-not-found",
            "-o",
            "json",
        ],
        None,
    )?;
    if out.trim().is_empty() {
        println!("{context} has no bastion keys ({NAMESPACE}/{BASTION_KEYS}): nothing to save");
        return Ok(());
    }
    let secret: serde_json::Value = serde_json::from_str(&out).ctx("parse the Secret")?;
    let inv = Inventory::load(&inventory::find()?)?;
    let vault = Vault::new(&inv, "");
    let data = secret["data"].as_object().cloned().unwrap_or_default();
    for (key, value) in data {
        let Some(group) = key.strip_suffix(".toml") else {
            continue;
        };
        use base64::Engine;
        let text = base64::engine::general_purpose::STANDARD
            .decode(value.as_str().unwrap_or_default())
            .map_err(|e| err!("{key}: {e}"))?;
        let bundle: Bundle =
            toml::from_str(&String::from_utf8_lossy(&text)).with_ctx(|| format!("parse {key}"))?;
        let mut changed = Vec::new();
        if let Some(mesh) = &bundle.mesh
            && !mesh.private_key.trim().is_empty()
            && vault.replace(group, mesh.private_key.trim())?
        {
            changed.push("its WireGuard key");
        }
        if let Some(keys) = &bundle.ssh
            && vault.put_ssh_host_keys(group, &keys.host_keys)?
        {
            changed.push("its SSH host keys");
        }
        match changed.is_empty() {
            true => println!("{group}: the vault has its keys already"),
            false => println!("{group}: {} kept in the vault", changed.join(" and ")),
        }
    }
    Ok(())
}

fn save_from_hosts(context: &str, named: &[String]) -> Result<()> {
    let hosts = match named {
        [] => bastion_groups(context)?,
        named => named.to_vec(),
    };
    if hosts.is_empty() {
        bail!("{context} has no bastion group; name the bastion: uz bastion save --from-host HOST");
    }
    let inv = Inventory::load(&inventory::find()?)?;
    let vault = Vault::new(&inv, "");
    let mut failed = Vec::new();
    for name in &hosts {
        let result = Target::reach(name).and_then(|target| {
            let listing = target
                .output_as_root(&["sh".into(), "-c".into(), LIST_HOST_KEYS.into()])
                .ctx("read its SSH host keys (root, through sudo -n)")?;
            let keys = ssh::parse_host_keys(&listing)?;
            let kinds: Vec<&str> = keys
                .host_keys
                .keys()
                .filter(|k| !k.ends_with(".pub"))
                .map(|k| k.trim_start_matches("ssh_host_").trim_end_matches("_key"))
                .collect();
            match vault.put_ssh_host_keys(name, &keys.host_keys)? {
                true => println!(
                    "{name}: SSH host keys ({}) kept in the vault",
                    kinds.join(", ")
                ),
                false => println!("{name}: the vault has its SSH host keys already"),
            }
            Ok(())
        });
        if let Err(e) = result {
            eprintln!("{name}: {e}");
            failed.push(name.clone());
        }
    }
    if !failed.is_empty() {
        bail!("no SSH host keys taken from {}", failed.join(", "));
    }
    Ok(())
}
