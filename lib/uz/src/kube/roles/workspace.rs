// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `workspace`: keeps the `workspace` namespace and its NetworkPolicy
//! ([`crate::workspace::network_policy`]) up to date with the cluster's
//! nodes, on a cluster that has workspaces (`uz ws up` made the namespace).
//! The policy keeps the workspaces from every node's address, so a node
//! added or replaced since the last `uz ws up` is kept out from the next
//! `uz kube sync` on.
//!
//! Variables (`-e` or the user config):
//!
//! * `forgejo_ssh_port`: git over SSH on the edge, which the workspaces
//!   reach as well as 80 and 443.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::Cluster;
use crate::kube::roles::tokens;
use crate::kube::{apply, kubectl, var};
use crate::workspace::{self as ws, NAMESPACE};
use anyhow::Result;
use serde_json::{Value, json};
use std::sync::Arc;

/// The namespace and the policy, for the nodes the cluster has now.
pub fn manifest(cluster: &Cluster, forgejo_ssh: Option<u16>) -> Value {
    let policy = ws::network_policy(&cluster.nodes, &ws::edge_ports(forgejo_ssh));
    let account = tokens::no_token_account(NAMESPACE);
    let namespace = ws::namespace(ws::runtime_class(&cluster.nodes).as_deref());
    json!({"apiVersion": "v1", "kind": "List", "items": [namespace, policy, account]})
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, vars: &Vars) -> Result<()> {
    let manifest = manifest(cluster, var(vars, "forgejo_ssh_port")?).to_string();
    let c = cluster.clone();
    plan.add(
        Task::new(
            "workspace/policy",
            "Keep the workspaces away from the nodes and the cluster",
        )
        .tags(&["workspace", "security"])
        .run(move |ctx| async move { policy(&ctx, &c, &manifest).await }),
    );
    Ok(())
}

async fn policy(ctx: &Ctx, cluster: &Cluster, manifest: &str) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args([
            "get",
            "namespace",
            NAMESPACE,
            "--ignore-not-found",
            "-o",
            "name",
        ])
        .read_only()
        .output()
        .await?;
    if found.stdout.trim().is_empty() {
        return Ok(Outcome::Skipped("no workspaces on this cluster".into()));
    }
    apply(ctx, cluster, manifest).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::cluster::Node;

    #[test]
    fn keeps_the_namespace_and_the_policy() {
        let cluster = Cluster {
            nodes: vec![Node {
                name: "worker-1".into(),
                addresses: vec!["116.203.18.39".into()],
                ..Node::default()
            }],
            ..Cluster::default()
        };
        let m = manifest(&cluster, Some(2222));
        let items = m["items"].as_array().unwrap();
        assert_eq!(items[0]["kind"], "Namespace");
        assert_eq!(items[1]["kind"], "NetworkPolicy");
        let except = &items[1]["spec"]["egress"][1]["to"][0]["ipBlock"]["except"];
        assert!(
            except
                .as_array()
                .unwrap()
                .contains(&json!("116.203.18.39/32"))
        );
        assert_eq!(items[1]["spec"]["egress"][2]["ports"][2]["port"], 2222);
    }

    #[test]
    fn the_default_account_mounts_no_token() {
        let m = manifest(&Cluster::default(), None);
        let account = &m["items"][2];
        assert_eq!(account["kind"], "ServiceAccount");
        assert_eq!(
            account["metadata"],
            json!({"name": "default", "namespace": NAMESPACE})
        );
        assert_eq!(account["automountServiceAccountToken"], false);
    }
}
