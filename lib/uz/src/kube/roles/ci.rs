// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `ci`: keeps the CI jobs' NetworkPolicy ([`crate::ci::job_policy`]) up to
//! date with the cluster's nodes, on a cluster with `uz ci` (`uz ci enable`
//! made `ci-system`). The policy keeps the jobs from every node's address,
//! so a node added or replaced since the last `uz ci enable` or
//! `uz ci apply` is kept out from the next `uz kube sync` on.
//!
//! It keeps the controller's word on the jobs' kernel ([`ci::kernel`])
//! up to date too: once every node a job may land on has gVisor, the next
//! sync moves the jobs onto it (#235), and the controller restarts saying
//! so.
//!
//! Variables (`-e` or the user config):
//!
//! * `forgejo_ssh_port`: git over SSH on the edge, which the jobs reach as
//!   well as 80 and 443.

use crate::ci::{self, SYSTEM_NAMESPACE};
use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::Cluster;
use crate::kube::{apply, kubectl, var};
use crate::workspace::edge_ports;
use anyhow::Result;
use serde_json::{Value, json};
use std::sync::Arc;

/// The namespaces, the jobs' one required to run its pods on gVisor while
/// the jobs do ([`ci::kernel`], #238); the jobs' policy, for the nodes the
/// cluster has now; and both namespaces' default account, mounting no
/// token.
pub fn manifest(cluster: &Cluster, forgejo_ssh: Option<u16>) -> Value {
    let policy = ci::job_policy(&cluster.nodes, &edge_ports(forgejo_ssh));
    let mut items = ci::namespaces(&ci::kernel(&cluster.nodes));
    items.push(policy);
    items.extend(ci::default_accounts());
    json!({"apiVersion": "v1", "kind": "List", "items": items})
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, vars: &Vars) -> Result<()> {
    let manifest = manifest(cluster, var(vars, "forgejo_ssh_port")?).to_string();
    let c = cluster.clone();
    plan.add(
        Task::new(
            "ci/policy",
            "Keep the CI jobs away from the nodes and the cluster",
        )
        .tags(&["ci", "security"])
        .run(move |ctx| async move { policy(&ctx, &c, &manifest).await }),
    );
    Ok(())
}

async fn policy(ctx: &Ctx, cluster: &Cluster, manifest: &str) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args([
            "get",
            "namespace",
            SYSTEM_NAMESPACE,
            "--ignore-not-found",
            "-o",
            "name",
        ])
        .read_only()
        .output()
        .await?;
    if found.stdout.trim().is_empty() {
        return Ok(Outcome::Skipped("no uz ci on this cluster".into()));
    }
    let outcome = apply(ctx, cluster, manifest).await?;
    Ok(outcome.and(kernel(ctx, cluster).await?))
}

/// Brings the controller's environment in line with the kernel the nodes
/// give the jobs; a change restarts it.
async fn kernel(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let deploy = format!("deployment/{}", ci::CONTROLLER);
    let found = kubectl(ctx, cluster)
        .args([
            "-n",
            SYSTEM_NAMESPACE,
            "get",
            &deploy,
            "--ignore-not-found",
            "-o",
            "json",
        ])
        .read_only()
        .output()
        .await?;
    if found.stdout.trim().is_empty() {
        return Ok(Outcome::Ok);
    }
    let deployment: Value = serde_json::from_str(&found.stdout)?;
    let kernel = ci::kernel(&cluster.nodes);
    let stale = stale_env(&deployment, &kernel);
    if stale.is_empty() {
        return Ok(Outcome::Ok);
    }
    let set: Vec<String> = stale.iter().map(|(n, v)| format!("{n}={v}")).collect();
    kubectl(ctx, cluster)
        .args(["-n", SYSTEM_NAMESPACE, "set", "env", &deploy])
        .args(set.iter().map(String::as_str))
        .output()
        .await?;
    ctx.note(&format!("the CI jobs run {}", kernel.describe()));
    Ok(Outcome::Changed)
}

/// The controller's variables of [`ci::kernel_env`] that don't say
/// `kernel` yet, with what they should say.
fn stale_env(deployment: &Value, kernel: &ci::Kernel) -> Vec<(&'static str, String)> {
    let env = &deployment["spec"]["template"]["spec"]["containers"][0]["env"];
    let has = |name: &str| {
        env.as_array()
            .into_iter()
            .flatten()
            .find(|e| e["name"] == name)
            .map(|e| e["value"].as_str().unwrap_or_default().to_string())
            .unwrap_or_default()
    };
    ci::kernel_env(kernel)
        .into_iter()
        .filter(|(name, value)| has(name) != *value)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::cluster::Node;

    #[test]
    fn keeps_the_jobs_from_the_nodes() {
        let cluster = Cluster {
            nodes: vec![Node {
                name: "worker-1".into(),
                addresses: vec!["116.203.18.39".into()],
                ..Node::default()
            }],
            ..Cluster::default()
        };
        let m = manifest(&cluster, None);
        let items = m["items"].as_array().unwrap();
        // No gVisor on the node: the jobs run on runc, so nothing requires it.
        assert_eq!(items[0]["kind"], "Namespace");
        assert!(
            items[0]["metadata"]["labels"]
                .get("uzcode.ai/sandbox")
                .is_none()
        );
        let policy = items.iter().find(|o| o["kind"] == "NetworkPolicy").unwrap();
        assert_eq!(policy["metadata"]["namespace"], "ci");
        assert_eq!(policy["metadata"]["name"], ci::POLICY);
        let except = policy["spec"]["egress"][1]["to"][0]["ipBlock"]["except"]
            .as_array()
            .unwrap();
        assert!(except.contains(&json!("116.203.18.39/32")));
    }

    #[test]
    fn the_controller_learns_when_the_jobs_get_gvisor() {
        let runc = ci::Kernel {
            runtime_class: None,
            without_gvisor: vec!["ci-1".into()],
        };
        let gvisor = ci::Kernel {
            runtime_class: Some("gvisor".into()),
            without_gvisor: vec![],
        };
        let setup = ci::Setup {
            image: "i".into(),
            forgejo_url: "https://git.example.com".into(),
            pull_secret: false,
            zoned: true,
            kernel: runc.clone(),
        };
        let d = ci::controller(&setup);
        assert!(stale_env(&d, &runc).is_empty());
        assert_eq!(
            stale_env(&d, &gvisor),
            [
                ("UZ_CI_RUNTIME_CLASS", "gvisor".to_string()),
                ("UZ_CI_WITHOUT_GVISOR", String::new())
            ]
        );
        // A controller from before #235 has neither; an empty value is
        // what it would have said anyway.
        let mut old = d.clone();
        old["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array_mut()
            .unwrap()
            .retain(|e| !e["name"].as_str().unwrap().starts_with("UZ_CI_RUNTIME"));
        assert_eq!(stale_env(&old, &gvisor).len(), 2);
    }

    #[test]
    fn the_namespaces_default_accounts_mount_no_token() {
        let m = manifest(&Cluster::default(), None);
        let accounts: Vec<&Value> = m["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["kind"] == "ServiceAccount")
            .collect();
        assert_eq!(accounts.len(), 2);
        for a in accounts {
            assert_eq!(a["metadata"]["name"], "default");
            assert_eq!(a["automountServiceAccountToken"], false);
        }
    }
}
