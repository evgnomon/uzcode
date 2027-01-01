// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz kube sync`: `uz sync` for a Kubernetes cluster instead of
//! this machine.
//!
//! The same [`engine`](crate::configure::engine) runs it, with the same tags,
//! `--check`, `--list` and parallelism. What differs is the target: the
//! facts are the [`Cluster`] kubectl's context points at, read once before
//! any task starts, and the [`roles`] change that cluster with kubectl and
//! helm, both pinned to that context.

pub mod bastion;
pub mod bucket;
pub mod cloudflare;
pub mod cluster;
pub mod database;
pub mod etcd;
pub mod exposure;
pub mod groups;
pub mod heal;
pub mod join;
pub mod kit;
pub mod login;
pub mod oci;
pub mod outsider;
pub mod probe;
pub mod remote;
pub mod restore;
pub mod roles;
pub mod snapshot;
pub mod stripe;
pub mod uploads;
pub mod vault;
pub mod vault_items;
pub mod volume;

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan};
use crate::configure::modules::command::Cmd;
use crate::configure::vars::Vars;
use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;

pub use cluster::Cluster;

/// Every task for the cluster.
pub fn plan(cluster: &Arc<Cluster>, vars: &Vars) -> Result<Plan> {
    let mut plan = Plan::default();
    // The pods that take the internet's connections run on gVisor once
    // every node has it (#30).
    let sandbox = roles::sandbox::tasks(&mut plan, cluster, vars)?;
    // The edge first: the other roles' Gateways need its class.
    roles::envoy_gateway::tasks(&mut plan, cluster, vars, sandbox.class())?;
    roles::mesh::tasks(&mut plan, cluster);
    let layout = roles::hcloud_csi::tasks(&mut plan, cluster, vars)?;
    // Forgejo and the registry, right behind the edge, on gVisor too (#236).
    roles::forgejo::tasks(&mut plan, cluster, vars, sandbox.forgejo_class())?;
    roles::registry::tasks(&mut plan, cluster, vars, sandbox.registry_class())?;
    // RustFS and clusterlean.com, also right behind the edge (#240).
    roles::rustfs::tasks(&mut plan, cluster, vars, sandbox.rustfs_class())?;
    roles::cnpg::tasks(&mut plan, cluster, vars)?;
    // The console, its API and IAM, also right behind the edge (#237).
    roles::console::tasks(&mut plan, cluster, vars, sandbox.console_class())?;
    roles::iam::tasks(&mut plan, cluster, vars, sandbox.iam_class())?;
    // Their databases, copied out of the cluster every hour.
    roles::databases::tasks(
        &mut plan,
        cluster,
        vars,
        sandbox.console_class(),
        sandbox.iam_class(),
    )?;
    roles::clusterlean::tasks(&mut plan, cluster, vars, sandbox.clusterlean_class())?;
    // The sites that are only pages, each from its ConfigMap (WP-47).
    roles::static_site::tasks(&mut plan, cluster, sandbox.class());
    // The vault, right behind the edge too (#262).
    roles::vaultwarden::tasks(&mut plan, cluster, vars, sandbox.vaultwarden_class())?;
    // What copies its organization's items into Secrets (#265).
    roles::vault_sync::tasks(&mut plan, cluster, vars)?;
    roles::mail::tasks(&mut plan, cluster, vars, sandbox.hostnet_class())?;
    roles::dns::tasks(&mut plan, cluster, vars, &layout, sandbox.hostnet_class())?;
    roles::obs::tasks(&mut plan, cluster, vars, &layout)?;
    roles::workspace::tasks(&mut plan, cluster, vars)?;
    roles::ci::tasks(&mut plan, cluster, vars)?;
    roles::control_plane::tasks(&mut plan, cluster);
    roles::isolation::tasks(&mut plan, cluster, vars)?;
    roles::autoscaler::tasks(&mut plan, cluster, vars)?;
    roles::ha::tasks(&mut plan, cluster);
    roles::controllers::tasks(&mut plan, cluster);
    roles::tokens::tasks(&mut plan, cluster);
    roles::edge_pods::tasks(&mut plan, cluster);
    roles::netpol::tasks(&mut plan, cluster, vars)?;
    Ok(plan)
}

/// kubectl against the run's context.
pub fn kubectl(ctx: &Ctx, cluster: &Cluster) -> Cmd {
    ctx.cmd("kubectl").args(["--context", &cluster.context])
}

/// helm against the run's context.
pub fn helm(ctx: &Ctx, cluster: &Cluster) -> Cmd {
    ctx.cmd("helm").args(["--kube-context", &cluster.context])
}

/// `kubectl apply` of `manifest`, a change only when kubectl changed
/// something. `kubectl diff` tells first whether it would, and under
/// `--check` that is all: apply alone says "configured" for every custom
/// resource with a list the API server fills defaults into (a Gateway's
/// listeners, a route's rules), even when nothing changes.
pub async fn apply(ctx: &Ctx, cluster: &Cluster, manifest: &str) -> Result<Outcome> {
    let diff = kubectl(ctx, cluster)
        .args(["diff", "-f", "-"])
        .stdin(manifest)
        .any_code()
        .read_only()
        .output()
        .await?;
    if ctx.check() {
        if diff.code > 1 {
            bail!("kubectl diff failed: {}", diff.stderr.trim());
        }
        return Ok(Outcome::changed(diff.code == 1));
    }
    // Something kubectl diff can't show (a kind it doesn't know yet) still
    // goes to apply, which says what is wrong.
    if diff.code == 0 {
        return Ok(Outcome::Ok);
    }
    let out = kubectl(ctx, cluster)
        .args(["apply", "-f", "-"])
        .stdin(manifest)
        .output()
        .await?;
    Ok(Outcome::changed(
        out.stdout.lines().any(|l| !l.ends_with(" unchanged")),
    ))
}

/// Server-side apply of `manifest` as the field manager `uz`, which may
/// hold only some of an object's fields: those of an object something else
/// owns (k3s's CoreDNS) that are ours to set. The fields named here are
/// taken over from whoever set them before.
pub async fn apply_server_side(ctx: &Ctx, cluster: &Cluster, manifest: &str) -> Result<Outcome> {
    const SSA: [&str; 3] = ["--server-side", "--field-manager=uz", "--force-conflicts"];
    let diff = kubectl(ctx, cluster)
        .args(["diff", "-f", "-"])
        .args(SSA)
        .stdin(manifest)
        .any_code()
        .read_only()
        .output()
        .await?;
    if diff.code > 1 {
        bail!("kubectl diff failed: {}", diff.stderr.trim());
    }
    if diff.code == 0 || ctx.check() {
        return Ok(Outcome::changed(diff.code == 1));
    }
    kubectl(ctx, cluster)
        .args(["apply", "-f", "-"])
        .args(SSA)
        .stdin(manifest)
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// A pod's securityContext under Pod Security `restricted`, which a
/// hardened cluster enforces: it runs as `uid` (by number, which
/// runAsNonRoot can check) and its volumes are made writable for it.
/// A volume written by root before is handed to `uid`'s group once, the
/// first time the pod starts like this, not on every start.
pub fn restricted_pod(uid: u32) -> Value {
    serde_json::json!({
        "runAsNonRoot": true,
        "runAsUser": uid,
        "runAsGroup": uid,
        "fsGroup": uid,
        "fsGroupChangePolicy": "OnRootMismatch",
        "seccompProfile": {"type": "RuntimeDefault"},
    })
}

/// What Pod Security `restricted` refuses in a pod spec, empty when it
/// would let it in: the same checks the API server makes, for the tests
/// of the roles that build their pods themselves.
#[cfg(test)]
pub fn restricted_violations(pod: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let sc = &pod["securityContext"];
    for key in ["hostNetwork", "hostPID", "hostIPC"] {
        if pod[key] == true {
            found.push(key.to_string());
        }
    }
    let allowed = [
        "configMap",
        "csi",
        "downwardAPI",
        "emptyDir",
        "ephemeral",
        "persistentVolumeClaim",
        "projected",
        "secret",
    ];
    for v in pod["volumes"].as_array().into_iter().flatten() {
        let kinds = v.as_object().into_iter().flatten().map(|(k, _)| k.as_str());
        for kind in kinds.filter(|k| *k != "name") {
            if !allowed.contains(&kind) {
                found.push(format!(
                    "volume {} is {kind}",
                    v["name"].as_str().unwrap_or_default()
                ));
            }
        }
    }
    let containers = ["initContainers", "containers"]
        .iter()
        .flat_map(|k| pod[*k].as_array().into_iter().flatten());
    for c in containers {
        let name = c["name"].as_str().unwrap_or_default();
        let csc = &c["securityContext"];
        let either = |key: &str| {
            if csc.get(key).is_some() {
                &csc[key]
            } else {
                &sc[key]
            }
        };
        if csc["privileged"] == true {
            found.push(format!("{name} is privileged"));
        }
        if csc["allowPrivilegeEscalation"] != false {
            found.push(format!("{name} may escalate"));
        }
        if either("runAsNonRoot") != true {
            found.push(format!("{name} isn't runAsNonRoot"));
        }
        if either("runAsUser") == 0 {
            found.push(format!("{name} runs as root"));
        }
        let seccomp = &either("seccompProfile")["type"];
        if seccomp != "RuntimeDefault" && seccomp != "Localhost" {
            found.push(format!("{name} has no seccomp profile"));
        }
        if !csc["capabilities"]["drop"]
            .as_array()
            .is_some_and(|d| d.contains(&serde_json::json!("ALL")))
        {
            found.push(format!("{name} doesn't drop ALL capabilities"));
        }
        for add in csc["capabilities"]["add"].as_array().into_iter().flatten() {
            if add != "NET_BIND_SERVICE" {
                found.push(format!("{name} adds {add}"));
            }
        }
        for p in c["ports"].as_array().into_iter().flatten() {
            if p.get("hostPort").is_some() {
                found.push(format!("{name} has a hostPort"));
            }
        }
    }
    found
}

/// The pod specs of the workloads in a kubectl `List`.
#[cfg(test)]
pub fn pod_specs(list: &Value) -> Vec<(String, &Value)> {
    list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|o| o["spec"]["template"]["spec"].is_object())
        .map(|o| {
            (
                format!(
                    "{}/{}",
                    o["kind"].as_str().unwrap_or_default(),
                    o["metadata"]["name"].as_str().unwrap_or_default()
                ),
                &o["spec"]["template"]["spec"],
            )
        })
        .collect()
}

/// A container's securityContext under Pod Security `restricted`: no
/// capabilities, and no way to gain any. Ports below 1024 still open:
/// containerd lets pods bind them unprivileged.
pub fn restricted_container() -> Value {
    serde_json::json!({
        "allowPrivilegeEscalation": false,
        "capabilities": {"drop": ["ALL"]},
    })
}

/// Read-only kubectl that returns its stdout as JSON.
pub async fn get_json(ctx: &Ctx, cluster: &Cluster, args: &[&str]) -> Result<serde_json::Value> {
    let out = kubectl(ctx, cluster)
        .args(args.iter().copied())
        .args(["-o", "json"])
        .read_only()
        .output()
        .await?;
    serde_json::from_str(&out.stdout)
        .with_context(|| format!("reading `kubectl {}`", args.join(" ")))
}

/// A variable given with `-e` or in the user config, read as `T`.
pub fn var<T: DeserializeOwned>(vars: &Vars, key: &str) -> Result<Option<T>> {
    let Ok(value) = vars.template.get_attr(key) else {
        return Ok(None);
    };
    if value.is_undefined() || value.is_none() {
        return Ok(None);
    }
    let json = serde_json::to_value(&value)?;
    serde_json::from_value(json)
        .map(Some)
        .with_context(|| format!("variable {key}"))
}

/// Why a role is off: `key` is missing, and where it goes in the config.
pub fn unset(cluster: &Cluster, key: &str, example: &str) -> String {
    format!(
        "{key} is not set; put `{key}: {example}` under kube.{} in your config",
        cluster.context
    )
}

/// Where the files written for a cluster are kept, next to the mesh
/// inventory: `~/.config/uzcode/kube/<context>`.
pub fn files_dir(vars: &Vars, cluster: &Cluster) -> PathBuf {
    vars.home
        .join(".config/uzcode/kube")
        .join(cluster.context.replace('/', "_"))
}

/// Adds the helm repository `name` at `url` to this machine's helm, and
/// updates it when it doesn't know `chart` at `version` yet.
pub async fn helm_repo(
    ctx: &Ctx,
    name: &str,
    url: &str,
    chart: &str,
    version: &str,
) -> Result<Outcome> {
    let list = ctx
        .cmd("helm")
        .args(["repo", "list", "-o", "json"])
        .any_code()
        .read_only()
        .output()
        .await?;
    // helm fails when there are no repositories at all.
    let repos: Vec<Value> = if list.success() {
        serde_json::from_str(&list.stdout)?
    } else {
        Vec::new()
    };
    let mut outcome = Outcome::Ok;
    match repos.iter().find(|r| r["name"] == name) {
        Some(r)
            if r["url"].as_str().map(|u| u.trim_end_matches('/'))
                == Some(url.trim_end_matches('/')) => {}
        Some(r) => bail!("helm repository '{name}' points at {}, not {url}", r["url"]),
        None => {
            outcome = ctx
                .cmd("helm")
                .args(["repo", "add", name, url])
                .run_step()
                .await?;
            if ctx.check() {
                return Ok(outcome);
            }
        }
    }
    let found = ctx
        .cmd("helm")
        .args(["search", "repo", chart, "--version", version, "-o", "json"])
        .any_code()
        .read_only()
        .output()
        .await?;
    let known = serde_json::from_str::<Vec<Value>>(&found.stdout).is_ok_and(|v| !v.is_empty());
    if !known {
        let update = ctx
            .cmd("helm")
            .args(["repo", "update", name])
            .run_step()
            .await?;
        outcome = outcome.and(update);
    }
    Ok(outcome)
}
