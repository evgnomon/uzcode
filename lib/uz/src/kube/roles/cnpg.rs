// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `cnpg`: the CloudNativePG operator, which runs the cluster's Postgres
//! databases as `Cluster`s of a primary and its replicas (#109), from the
//! `cloudnative-pg` chart (`oci://ghcr.io/cloudnative-pg/charts`), in
//! `cnpg-system`.
//!
//! The operator is what fails a dead primary over and switches a primary
//! off a node that's drained, so it runs twice, on two controllers, spread
//! by location, with a PodDisruptionBudget. On the controllers, not the
//! workers the databases run on: a worker that dies with a primary on it
//! would otherwise take the operator's leader along, and the failover would
//! wait for the other copy to take the lead (15 s) before it starts.
//!
//! It is on as soon as a role needs it: today [`console`](super::console)
//! (`console_host`). Its tasks have the `console` tag too, so
//! `uz kube sync -t console` puts the operator on first.
//!
//! Variables (`-e` or the user config):
//!
//! * `cnpg_version`: the chart version (default: [`CHART_VERSION`]).

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::{CONTROL_PLANE, Cluster};
use crate::kube::roles::{controllers, ha, netpol};
use crate::kube::{apply, helm, kubectl, unset, var};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::sync::Arc;

pub const NAMESPACE: &str = "cnpg-system";
const RELEASE: &str = "cnpg";
const CHART: &str = "oci://ghcr.io/cloudnative-pg/charts/cloudnative-pg";
/// The chart this role was written against: operator 1.30.2.
const CHART_VERSION: &str = "0.29.2";
/// The operator's Deployment, as the chart names it.
const DEPLOYMENT: &str = "cnpg-cloudnative-pg";
/// The task after which the operator answers, and its CRDs exist.
pub const READY: &str = "cnpg/install";

/// The labels of the operator's pods, which the operator's own
/// NetworkPolicy rules in the databases' namespaces let in.
pub fn labels() -> Value {
    json!({"app.kubernetes.io/name": "cloudnative-pg", "app.kubernetes.io/instance": RELEASE})
}

/// The chart values: two copies, on two controllers, spread by location.
pub fn values() -> Value {
    json!({
        "replicaCount": 2,
        "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
            "nodeSelectorTerms": [{"matchExpressions": [
                {"key": CONTROL_PLANE, "operator": "Exists"},
            ]}]
        }}},
        // Where the controllers keep other pods off. It reads every Secret
        // (each database's credentials), so it runs where they are (#151).
        "tolerations": [
            {"key": CONTROL_PLANE, "operator": "Exists", "effect": "NoSchedule"},
            {"key": "CriticalAddonsOnly", "operator": "Exists"},
            controllers::toleration(),
        ],
        "topologySpreadConstraints": ha::spread(&labels()),
        // The operator runs the databases through the API: it keeps its
        // token (tokens::MAY_MOUNT).
        "serviceAccount": {"create": true},
        "resources": {
            "requests": {"cpu": "50m", "memory": "128Mi"},
            "limits": {"memory": "512Mi"},
        },
    })
}

/// The namespace, let onto the controllers, where the operator runs
/// (#151); its default account mounts no token, and nothing comes in but
/// the API server's calls to the operator's webhook (#24).
pub fn namespace() -> Value {
    let mut list = super::tokens::namespace_without_token(json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": NAMESPACE, "labels": {controllers::NAMESPACE_LABEL: "true"}},
    }));
    if let Some(items) = list["items"].as_array_mut() {
        items.push(netpol::deny(NAMESPACE));
        items.extend(netpol::open(NAMESPACE));
    }
    list
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, vars: &Vars) -> Result<()> {
    let start = plan.tasks().len();
    // The roles that run a database on it.
    let wanted = var::<String>(vars, "console_host")?.is_some_and(|h| !h.trim().is_empty());
    let version: String = var(vars, "cnpg_version")?.unwrap_or_else(|| CHART_VERSION.into());

    let c = cluster.clone();
    let namespace = namespace().to_string();
    plan.add(
        Task::new("cnpg/namespace", "Create the cnpg-system namespace")
            .tags(&["cnpg", "console"])
            .run(move |ctx| async move { apply(&ctx, &c, &namespace).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            READY,
            "Install the CloudNativePG operator, twice, on two controllers",
        )
        .tags(&["cnpg", "console"])
        .after(["cnpg/namespace"])
        .run(move |ctx| async move { install(&ctx, &c, &version).await }),
    );

    let c = cluster.clone();
    let pdb = ha::pdb(DEPLOYMENT, NAMESPACE, &labels()).to_string();
    plan.add(
        Task::new(
            "cnpg/pdb",
            "Let a drain take one copy of the operator at a time",
        )
        .tags(&["cnpg", "console", "ha"])
        .after(["cnpg/namespace"])
        .run(move |ctx| async move {
            // Under --check the namespace may not be there yet.
            if ctx.check() && ctx.deps_changed() {
                return Ok(Outcome::Changed);
            }
            apply(&ctx, &c, &pdb).await
        }),
    );

    plan.gate(start, wanted, &unset(cluster, "console_host", "uzcode.ai"));
    Ok(())
}

async fn install(ctx: &Ctx, cluster: &Cluster, version: &str) -> Result<Outcome> {
    let list = helm(ctx, cluster)
        .args(["list", "-n", NAMESPACE, "--filter"])
        .arg(format!("^{RELEASE}$"))
        .args(["-o", "json"])
        .read_only()
        .output()
        .await?;
    let releases: Vec<Value> = serde_json::from_str(&list.stdout)?;
    let deployed = releases.first().is_some_and(|r| {
        r["status"] == "deployed" && r["chart"] == format!("cloudnative-pg-{version}")
    });
    let want = values();
    if deployed {
        let got = helm(ctx, cluster)
            .args(["get", "values", RELEASE, "-n", NAMESPACE, "-o", "json"])
            .read_only()
            .output()
            .await?;
        let got: Value = serde_json::from_str(&got.stdout)?;
        if got == want {
            return Ok(Outcome::Ok);
        }
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let installed = helm(ctx, cluster)
        .args(["upgrade", "--install", RELEASE, CHART, "-n", NAMESPACE])
        .args(["--version", version])
        .args(["-f", "-"])
        .stdin(want.to_string())
        .args(["--wait", "--timeout", "5m"])
        .output()
        .await;
    if let Err(err) = installed {
        let logs = kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "logs"])
            .arg(format!("deployment/{DEPLOYMENT}"))
            .arg("--tail=30")
            .any_code()
            .read_only()
            .output()
            .await
            .map(|o| o.combined())
            .unwrap_or_default();
        bail!("{err:#}\n\nkubectl -n {NAMESPACE} logs deployment/{DEPLOYMENT}:\n{logs}");
    }
    Ok(Outcome::Changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_operator_runs_on_the_controllers() {
        let terms = &values()["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
            ["nodeSelectorTerms"];
        assert_eq!(
            terms[0]["matchExpressions"][0],
            json!({"key": CONTROL_PLANE, "operator": "Exists"})
        );
    }

    #[test]
    fn two_operators_on_two_nodes_with_a_budget() {
        let workload = json!({"items": [{
            "kind": "Deployment",
            "metadata": {"name": DEPLOYMENT, "namespace": NAMESPACE},
            "spec": {
                "replicas": values()["replicaCount"],
                "template": {
                    "metadata": {"labels": labels()},
                    "spec": {"topologySpreadConstraints": values()["topologySpreadConstraints"]},
                },
            },
        }]});
        let pdbs = json!({"items": [ha::pdb(DEPLOYMENT, NAMESPACE, &labels())]});
        let found = ha::findings(&workload, &pdbs);
        assert_eq!(found.ok, 1, "{:?}", found.problems);
    }

    #[test]
    fn the_operator_keeps_its_token() {
        assert!(crate::kube::roles::tokens::may_mount(
            NAMESPACE,
            &format!("Deployment/{DEPLOYMENT}")
        ));
    }

    #[test]
    fn nothing_but_the_webhook_comes_in() {
        let m = namespace();
        assert_eq!(netpol::problems(&m, &[NAMESPACE]), Vec::<String>::new());
        let hook = netpol::find(&m, NAMESPACE, "to-the-webhook").unwrap();
        // The webhook is on the operator's pods.
        let (key, value) = hook["spec"]["podSelector"]["matchLabels"]
            .as_object()
            .unwrap()
            .iter()
            .next()
            .unwrap();
        assert_eq!(&labels()[key], value);
        assert_eq!(hook["spec"]["ingress"][0]["ports"][0]["port"], 9443);
    }
}
