// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `ci`: keeps the CI jobs' NetworkPolicy ([`crate::ci::job_policy`]) up to
//! date with the cluster's nodes, on a cluster with `uz ci` (`uz ci enable`
//! made `ci-system`). The policy keeps the jobs from every node's address,
//! so a node added or replaced since the last `uz ci enable` or
//! `uz ci apply` is kept out from the next `uz kube sync` on.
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

/// The jobs' policy, for the nodes the cluster has now, and both
/// namespaces' default account, mounting no token.
pub fn manifest(cluster: &Cluster, forgejo_ssh: Option<u16>) -> Value {
    let policy = ci::job_policy(&cluster.nodes, &edge_ports(forgejo_ssh));
    let mut items = vec![policy];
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
    apply(ctx, cluster, manifest).await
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
        let policy = &m["items"][0];
        assert_eq!(policy["metadata"]["namespace"], "ci");
        assert_eq!(policy["metadata"]["name"], ci::POLICY);
        let except = policy["spec"]["egress"][1]["to"][0]["ipBlock"]["except"]
            .as_array()
            .unwrap();
        assert!(except.contains(&json!("116.203.18.39/32")));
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
