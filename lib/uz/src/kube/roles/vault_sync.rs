// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `vault_sync`: the secrets pods use come from the password vault by
//! themselves (#265). Built from `lib/vault-sync`, it looks at the vault's
//! [`ORGANIZATION`] every two minutes and keeps a Kubernetes Secret for
//! each item. The names say which: the collection is the namespace, the
//! item the Secret, its fields the keys (a login's `username` and
//! `password` too). Why the Secret is there goes in the item's notes.
//!
//! Change a password in the Bitwarden app, and the Secret has it within two
//! minutes and the workloads that use it restart.
//!
//! It runs on the controllers, beside etcd, as whoever has its login reads
//! all of `core`. That login is an account of its own, a member of `core`
//! only: `uz kube vault join` made it and keeps it in [`LOGIN`]. Pods never
//! talk to the vault, so while it's down they keep the Secrets they have.
//!
//! What it may do in Kubernetes is one ClusterRole, bound only in the
//! namespaces of `vault_sync_namespaces`, which get the label [`OPT_IN`]
//! too. Anywhere else it can't read a Secret, let alone write one. A Secret
//! it didn't make it leaves alone, until `uz kube vault take` hands it
//! over.
//!
//! Variables (`-e` or the user config):
//!
//! * `vault_sync_namespaces`: the namespaces that take their Secrets from
//!   the vault, e.g. `[idiomatic-rs]`. Without it the role does nothing.
//! * `vault_sync_image`: the image `make -C lib/vault-sync push` pushed
//!   (default: `<registry_host>/uzcode-vault-sync:latest`). As with the
//!   autoscaler, a build `make deploy` pinned stays.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::Cluster;
use crate::kube::groups::CONTROL_PLANE_LABEL;
use crate::kube::roles::autoscaler::image_to_run;
use crate::kube::roles::console::{registry_login, secret_field};
use crate::kube::roles::{controllers, netpol, tokens};
use crate::kube::{apply, get_json, kubectl, restricted_container, restricted_pod, unset, var};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;

pub const NAMESPACE: &str = "vault-sync";
pub const NAME: &str = "vault-sync";
/// The organization in the vault whose items become Secrets.
pub const ORGANIZATION: &str = "core";
/// The label of a namespace that takes its Secrets from the vault, `true`.
pub const OPT_IN: &str = "uzcode.ai/vault-sync";
/// How a Secret says it's vault-sync's.
pub const MANAGED_BY: &str = "app.kubernetes.io/managed-by";
pub const MANAGER: &str = "vault-sync";
/// The annotation of a Secret whose change hasn't restarted what uses it.
pub const PENDING: &str = "uzcode.ai/vault-sync-pending";
/// The Secret with its account's login, and its keys as the variables they
/// are in the container.
pub const LOGIN: &str = "vault-sync-login";
pub const LOGIN_ENV: [(&str, &str); 4] = [
    ("server", "UZ_VAULT_SYNC_SERVER"),
    ("email", "UZ_VAULT_SYNC_EMAIL"),
    ("password", "UZ_VAULT_SYNC_PASSWORD"),
    ("device", "UZ_VAULT_SYNC_DEVICE"),
];
/// Where it serves `/metrics` and `/healthz`, and what it says there.
pub const METRICS_PORT: u16 = 9103;
pub const LAST_METRIC: &str = "uz_vault_sync_last_round_timestamp_seconds";
pub const PROBLEMS_METRIC: &str = "uz_vault_sync_problems";
pub const SECRETS_METRIC: &str = "uz_vault_sync_secrets";

const PULL_SECRET: &str = "registry";
/// The image's user: distroless's `nonroot`.
const UID: u32 = 65532;
/// The namespaces it never writes in, whatever the config says: whoever
/// writes there owns the cluster, or vault-sync itself.
const NEVER: [&str; 4] = ["kube-system", "kube-public", "kube-node-lease", NAMESPACE];

/// Why `key` can't be a key of a Secret.
pub fn key_problem(key: &str) -> Option<&'static str> {
    if key.is_empty() || key.len() > 253 {
        return Some("it has 1 to 253 characters");
    }
    if key == "." || key.starts_with("..") {
        return Some("it doesn't start with two dots");
    }
    (!key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
    .then_some("only letters, digits, '-', '_' and '.' go in one")
}

/// Why `name` can't be the name of a Secret.
pub fn name_problem(name: &str) -> Option<&'static str> {
    if name.is_empty() || name.len() > 253 {
        return Some("it has 1 to 253 characters");
    }
    let edge = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let sound = name.split('.').all(|part| {
        edge(part.bytes().next())
            && edge(part.bytes().last())
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    (!sound).then_some("only lower case letters, digits, '-' and '.' go in one")
}

#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub namespaces: BTreeSet<String>,
    pub image: Option<String>,
    pub registry: Option<String>,
}

impl Settings {
    pub fn load(vars: &Vars) -> Result<Settings> {
        let namespaces: BTreeSet<String> =
            var::<BTreeSet<String>>(vars, "vault_sync_namespaces")?.unwrap_or_default();
        if let Some(never) = namespaces.iter().find(|n| NEVER.contains(&n.as_str())) {
            bail!("vault_sync_namespaces: {never} doesn't take Secrets from the vault");
        }
        let filled = |key| -> Result<Option<String>> {
            Ok(var::<String>(vars, key)?
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()))
        };
        let registry = filled("registry_host")?;
        let image = filled("vault_sync_image")?.or_else(|| {
            registry
                .as_ref()
                .map(|r| format!("{r}/uzcode-vault-sync:latest"))
        });
        Ok(Settings {
            namespaces,
            image,
            registry,
        })
    }

    fn pull_registry(&self) -> Option<&str> {
        let image = self.image.as_deref()?;
        self.registry
            .as_deref()
            .filter(|r| image.starts_with(&format!("{r}/")))
    }
}

fn labels() -> Value {
    json!({"app.kubernetes.io/name": NAME})
}

/// Its namespace, on the controllers.
fn namespace() -> Value {
    tokens::namespace_without_token(json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": NAMESPACE, "labels": {
            "pod-security.kubernetes.io/enforce": "restricted",
            "pod-security.kubernetes.io/enforce-version": "latest",
            controllers::NAMESPACE_LABEL: "true",
        }},
    }))
}

/// Its account and what it may do: everywhere, only find the namespaces
/// that opted in.
pub fn rbac(namespaces: &BTreeSet<String>) -> Value {
    let subjects = json!([{"kind": "ServiceAccount", "name": NAME, "namespace": NAMESPACE}]);
    let role = |name: &str, rules: Value| {
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": name, "labels": labels()},
            "rules": rules,
        })
    };
    let role_ref = |name: &str| json!({"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": name});
    let namespaces_role = format!("{NAME}-namespaces");
    let mut items = vec![
        json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": NAME, "namespace": NAMESPACE, "labels": labels()},
        }),
        role(
            &namespaces_role,
            json!([{"apiGroups": [""], "resources": ["namespaces"], "verbs": ["list"]}]),
        ),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": namespaces_role, "labels": labels()},
            "roleRef": role_ref(&namespaces_role),
            "subjects": subjects,
        }),
        // Bound in the namespaces that opted in, and nowhere else. It never
        // deletes a Secret.
        role(
            NAME,
            json!([
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "create", "patch"]},
                {"apiGroups": ["apps"], "resources": ["deployments", "statefulsets", "daemonsets"], "verbs": ["list", "patch"]},
            ]),
        ),
    ];
    for ns in namespaces {
        items.push(json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": NAME, "namespace": ns, "labels": labels()},
            "roleRef": role_ref(NAME),
            "subjects": subjects,
        }));
    }
    json!({"apiVersion": "v1", "kind": "List", "items": items})
}

/// The Deployment on the controllers and the namespace's policies.
pub fn manifest(s: &Settings, image: &str) -> Value {
    let mut security = restricted_container();
    security["readOnlyRootFilesystem"] = json!(true);
    let mut env: Vec<Value> = LOGIN_ENV
        .iter()
        .map(|(key, name)| {
            json!({"name": name, "valueFrom": {"secretKeyRef": {"name": LOGIN, "key": key}}})
        })
        .collect();
    env.push(json!({"name": "SSL_CERT_FILE", "value": "/etc/ssl/certs/ca-certificates.crt"}));
    let health = json!({"httpGet": {"path": "/healthz", "port": "metrics"}, "periodSeconds": 20});
    let mut pod = json!({
        // Its own account, with a token (tokens::MAY_MOUNT).
        "serviceAccountName": NAME,
        "securityContext": restricted_pod(UID),
        "nodeSelector": {CONTROL_PLANE_LABEL: "true"},
        "tolerations": [
            {"key": "CriticalAddonsOnly", "operator": "Exists"},
            controllers::toleration(),
        ],
        "containers": [{
            "name": NAME,
            "image": image,
            "imagePullPolicy": if image.ends_with(":latest") { "Always" } else { "IfNotPresent" },
            "env": env,
            "ports": [{"name": "metrics", "containerPort": METRICS_PORT}],
            "readinessProbe": health,
            "livenessProbe": health,
            "resources": {
                "requests": {"cpu": "10m", "memory": "32Mi"},
                "limits": {"memory": "128Mi"},
            },
            "securityContext": security,
        }],
    });
    if s.pull_registry().is_some() {
        pod["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
    }
    let deployment = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": NAME, "namespace": NAMESPACE, "labels": labels()},
        "spec": {
            // One, never two at once: two would restart things twice.
            "replicas": 1,
            "strategy": {"type": "Recreate"},
            "selector": {"matchLabels": labels()},
            "template": {
                "metadata": {
                    "labels": labels(),
                    "annotations": {
                        "prometheus.io/scrape": "true",
                        "prometheus.io/port": METRICS_PORT.to_string(),
                    },
                },
                "spec": pod,
            },
        },
    });
    let items = [
        deployment,
        netpol::deny(NAMESPACE),
        netpol::scraped(NAMESPACE, &[METRICS_PORT]),
    ];
    json!({"apiVersion": "v1", "kind": "List", "items": items})
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, vars: &Vars) -> Result<()> {
    let s = Arc::new(Settings::load(vars)?);
    let start = plan.tasks().len();

    let c = cluster.clone();
    let ns = namespace().to_string();
    plan.add(
        Task::new("vault_sync/namespace", "Create the vault-sync namespace")
            .tags(&["vault_sync"])
            .run(move |ctx| async move { apply(&ctx, &c, &ns).await }),
    );

    let (c, s2) = (cluster.clone(), s.clone());
    plan.add(
        Task::new(
            "vault_sync/rbac",
            "Let vault-sync write Secrets in the namespaces that take them, and no others",
        )
        .tags(&["vault_sync"])
        .after(["vault_sync/namespace"])
        .run(move |ctx| async move { opt_in(&ctx, &c, &s2.namespaces).await }),
    );

    let (c, s2) = (cluster.clone(), s.clone());
    plan.add(
        Task::new(
            "vault_sync/pull-secret",
            "Keep the login to the cluster's registry in vault-sync/registry",
        )
        .tags(&["vault_sync"])
        .after(["vault_sync/namespace"])
        .when(
            s.pull_registry().is_some(),
            "the image is not on registry_host; it is pulled without a login",
        )
        .run(move |ctx| async move {
            let Some(registry) = s2.pull_registry() else {
                return Ok(Outcome::Ok);
            };
            registry_login(&ctx, &c, NAMESPACE, PULL_SECRET, registry).await
        }),
    );

    let (c, s2) = (cluster.clone(), s.clone());
    plan.add(
        Task::new("vault_sync/install", "Run vault-sync on a controller")
            .tags(&["vault_sync"])
            .after(["vault_sync/rbac", "vault_sync/pull-secret"])
            .when(
                s.image.is_some(),
                "no vault_sync_image, and no registry_host to take it from",
            )
            .run(move |ctx| async move { install(&ctx, &c, &s2).await }),
    );

    plan.gate(
        start,
        !s.namespaces.is_empty(),
        &unset(cluster, "vault_sync_namespaces", "[my-app]"),
    );
    Ok(())
}

/// Labels the namespaces and binds the role in them, and takes both away
/// where they no longer belong.
async fn opt_in(ctx: &Ctx, cluster: &Cluster, wanted: &BTreeSet<String>) -> Result<Outcome> {
    let all = get_json(ctx, cluster, &["get", "namespaces"]).await?;
    let mut there = BTreeSet::new();
    let mut labelled = BTreeSet::new();
    for n in all["items"].as_array().into_iter().flatten() {
        let name = n["metadata"]["name"].as_str().unwrap_or_default();
        there.insert(name.to_string());
        if n["metadata"]["labels"][OPT_IN] == "true" {
            labelled.insert(name.to_string());
        }
    }
    if let Some(missing) = wanted.iter().find(|n| !there.contains(*n)) {
        bail!("vault_sync_namespaces: there is no namespace {missing}");
    }
    let mut outcome = apply(ctx, cluster, &rbac(wanted).to_string()).await?;
    let bound = get_json(
        ctx,
        cluster,
        &[
            "get",
            "rolebindings",
            "-A",
            "-l",
            &format!("app.kubernetes.io/name={NAME}"),
        ],
    )
    .await?;
    let stale: Vec<&str> = bound["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|b| b["metadata"]["name"] == NAME)
        .filter_map(|b| b["metadata"]["namespace"].as_str())
        .filter(|ns| !wanted.contains(*ns))
        .collect();
    let label = |ns: &str, value: String| {
        kubectl(ctx, cluster).args(["label", "namespace", ns, "--overwrite", &value])
    };
    for ns in wanted.difference(&labelled) {
        outcome = outcome.and(label(ns, format!("{OPT_IN}=true")).run_step().await?);
    }
    for ns in labelled.difference(wanted) {
        ctx.note(&format!("{ns} no longer takes Secrets from the vault"));
        outcome = outcome.and(label(ns, format!("{OPT_IN}-")).run_step().await?);
    }
    for ns in stale {
        let unbind = kubectl(ctx, cluster).args(["-n", ns, "delete", "rolebinding", NAME]);
        outcome = outcome.and(unbind.run_step().await?);
    }
    Ok(outcome)
}

async fn install(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    for (key, _) in LOGIN_ENV {
        if secret_field(cluster, NAMESPACE, LOGIN, key).await.is_none() {
            return Ok(Outcome::Skipped(format!(
                "{NAMESPACE}/{LOGIN} isn't there: `uz kube vault join` makes its account"
            )));
        }
    }
    let running = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "deployment", NAME])
        .args(["--ignore-not-found"])
        .arg("-o=jsonpath={.spec.template.spec.containers[0].image}")
        .read_only()
        .output()
        .await?;
    let running = Some(running.stdout.trim()).filter(|i| !i.is_empty());
    let image = image_to_run(s.image.as_deref().unwrap_or_default(), running);
    let outcome = apply(ctx, cluster, &manifest(s, image).to_string()).await?;
    if !ctx.check() && outcome != Outcome::Ok {
        kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "rollout", "status"])
            .args([format!("deployment/{NAME}"), "--timeout=180s".into()])
            .output()
            .await?;
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            namespaces: BTreeSet::from(["app".to_string()]),
            image: Some("registry.example.com/uzcode-vault-sync:latest".into()),
            registry: Some("registry.example.com".into()),
        }
    }

    #[test]
    fn it_runs_restricted_on_a_controller() {
        let s = settings();
        let m = manifest(&s, s.image.as_deref().unwrap());
        for (name, pod) in crate::kube::pod_specs(&m) {
            assert_eq!(
                crate::kube::restricted_violations(pod),
                Vec::<String>::new(),
                "{name}"
            );
            assert_eq!(pod["nodeSelector"][CONTROL_PLANE_LABEL], "true");
        }
        assert_eq!(tokens::problems(&m), Vec::<String>::new());
    }

    #[test]
    fn it_reaches_secrets_only_where_it_is_bound() {
        let list = rbac(&settings().namespaces);
        let items = list["items"].as_array().unwrap();
        let everywhere: Vec<&Value> = items
            .iter()
            .filter(|i| i["kind"] == "ClusterRoleBinding")
            .collect();
        assert_eq!(everywhere.len(), 1);
        let role = items
            .iter()
            .find(|i| {
                i["kind"] == "ClusterRole"
                    && i["metadata"]["name"] == everywhere[0]["roleRef"]["name"]
            })
            .unwrap();
        assert_eq!(
            role["rules"],
            json!([{"apiGroups": [""], "resources": ["namespaces"], "verbs": ["list"]}])
        );
        let bound: Vec<&Value> = items
            .iter()
            .filter(|i| i["kind"] == "RoleBinding")
            .map(|i| &i["metadata"]["namespace"])
            .collect();
        assert_eq!(bound, ["app"]);
    }

    #[test]
    fn names_are_checked_as_kubernetes_does() {
        for good in ["idiomatic-smtp", "a", "a.b-c", "0x"] {
            assert_eq!(name_problem(good), None, "{good}");
        }
        for bad in ["", "Idiomatic", "a b", "-a", "a-", "a..b", "a_b"] {
            assert!(name_problem(bad).is_some(), "{bad}");
        }
        for good in ["SMTP_PASS", ".dockerconfigjson", "a-b.c"] {
            assert_eq!(key_problem(good), None, "{good}");
        }
        for bad in ["", ".", "..", "..a", "a b", "é"] {
            assert!(key_problem(bad).is_some(), "{bad}");
        }
    }
}
