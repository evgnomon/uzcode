// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `databases`: the hourly backups of the console's and IAM's databases
//! ([`kube::database`](crate::kube::database)).
//!
//! In each one's namespace a pod with two containers: `dump`, the
//! database's own image, reads every database on the server into a folder
//! they share, and `backup` encrypts that and puts it in a bucket outside
//! the cluster. The pod reads the live database as its owner does and
//! writes nothing to it.
//!
//! `uz kube database apply` makes the bucket and the keys first; without
//! them the role says so and leaves the cluster as it is.
//!
//! Variables (`-e` or the user config):
//!
//! * `databases_backup_image`: the `backup` container's image, which
//!   `make -C lib/uz vault-push` pushes (default:
//!   `<registry_host>/uzcode-vault:latest`).

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::{CONTROL_PLANE, Cluster};
use crate::kube::roles::console::secret_field;
use crate::kube::roles::{console, iam, netpol, sandbox};
use crate::kube::{
    apply, database, get_json, kubectl, restricted_container, restricted_pod, unset, var,
};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::sync::Arc;

/// The Deployment, its ConfigMap of scripts and the pods' `app` label.
pub const NAME: &str = "database-backup";
/// The container that dumps, where `uz kube database now` does too.
pub const DUMPER: &str = "dump";
/// Makes a dump in [`DUMPER`].
pub const MAKE: &str = "/scripts/dump.sh";
const OUTBOX: &str = "/outbox";
const PULL_SECRET: &str = "registry";
/// The CloudNativePG images' postgres.
const UID: u32 = 26;

/// Dumps every hour, and a minute after one that failed. Stops at once.
const LOOP: &str = "trap 'exit 0' TERM; while true; do next=3600; bash /scripts/dump.sh || next=60; \
     sleep $next & wait $!; done";

/// A server that's backed up.
struct Server {
    namespace: &'static str,
    name: &'static str,
    user: &'static str,
    /// The Secret with its `password`.
    secret: &'static str,
    image: String,
    runtime_class: Option<String>,
}

struct Settings {
    servers: Vec<Server>,
    registry: Option<String>,
    backup_image: String,
}

impl Settings {
    fn load(
        vars: &Vars,
        console_class: Option<String>,
        iam_class: Option<String>,
    ) -> Result<Settings> {
        let text = |key: &str| -> Result<Option<String>> {
            Ok(var::<String>(vars, key)?
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()))
        };
        let mut servers = Vec::new();
        if text("console_host")?.is_some() {
            servers.push(Server {
                namespace: console::NAMESPACE,
                name: console::DB,
                user: console::DB_USER,
                secret: console::DB_SECRET,
                image: text("console_db_image")?.unwrap_or_else(|| console::DB_IMAGE.into()),
                runtime_class: console_class,
            });
        }
        if text("iam_host")?.is_some() {
            servers.push(Server {
                namespace: iam::NAMESPACE,
                name: iam::DB,
                user: iam::DB_USER,
                secret: iam::DB_SECRET,
                image: text("iam_db_image")?.unwrap_or_else(|| iam::DB_IMAGE.into()),
                runtime_class: iam_class,
            });
        }
        let registry = text("registry_host")?.map(|r| r.trim_end_matches('.').to_lowercase());
        let backup_image = text("databases_backup_image")?.unwrap_or_else(|| {
            let registry = registry.as_deref().unwrap_or("localhost");
            format!("{registry}/uzcode-vault:latest")
        });
        Ok(Settings {
            servers,
            registry,
            backup_image,
        })
    }

    /// Everything beside `server`, as one kubectl `List`.
    fn manifest(&self, server: &Server) -> Value {
        let meta = json!({"name": NAME, "namespace": server.namespace, "labels": {"app": NAME}});
        let scripts = json!({"dump.sh": database::DUMP, "rows.sql": database::ROWS});
        let mut sc = restricted_container();
        sc["readOnlyRootFilesystem"] = json!(true);
        let backup_env: Vec<Value> = database::FIELDS
            .iter()
            .map(|(key, env)| {
                json!({"name": env, "valueFrom": {"secretKeyRef": {
                    "name": database::SECRET, "key": key,
                }}})
            })
            .collect();
        let latest = self.backup_image.ends_with(":latest");
        let mut pod = json!({
            "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                "nodeSelectorTerms": [{"matchExpressions": [
                    {"key": CONTROL_PLANE, "operator": "DoesNotExist"},
                ]}]
            }}},
            "securityContext": restricted_pod(UID),
            // It never calls the Kubernetes API.
            "automountServiceAccountToken": false,
            "containers": [
                {
                    "name": DUMPER,
                    "image": server.image,
                    "command": ["/bin/bash", "-c", LOOP],
                    "securityContext": sc,
                    "env": [
                        {"name": "PGHOST", "value": format!("{}-rw", server.name)},
                        {"name": "PGUSER", "value": server.user},
                        {"name": "PGPASSWORD", "valueFrom": {"secretKeyRef": {
                            "name": server.secret, "key": "password",
                        }}},
                        {"name": "OUT", "value": OUTBOX},
                        {"name": "ROWS", "value": "/scripts/rows.sql"},
                        {"name": "IMAGE", "value": server.image},
                    ],
                    "volumeMounts": [
                        {"name": "outbox", "mountPath": OUTBOX},
                        {"name": "scripts", "mountPath": "/scripts", "readOnly": true},
                        {"name": "tmp", "mountPath": "/tmp"},
                    ],
                    "resources": {
                        "requests": {"cpu": "10m", "memory": "32Mi"},
                        "limits": {"memory": "512Mi"},
                    },
                },
                {
                    "name": "backup",
                    "image": self.backup_image,
                    "imagePullPolicy": if latest { "Always" } else { "IfNotPresent" },
                    "command": ["/uz-kube-database"],
                    "args": ["agent", OUTBOX, server.name],
                    "securityContext": sc,
                    "ports": [{"name": "metrics", "containerPort": database::METRICS_PORT}],
                    "env": backup_env,
                    "volumeMounts": [
                        {"name": "outbox", "mountPath": OUTBOX, "readOnly": true},
                    ],
                    // A backup is encrypted in memory.
                    "resources": {
                        "requests": {"cpu": "10m", "memory": "32Mi"},
                        "limits": {"memory": "1Gi"},
                    },
                },
            ],
            "volumes": [
                {"name": "outbox", "emptyDir": {"sizeLimit": "5Gi"}},
                {"name": "tmp", "emptyDir": {"sizeLimit": "1Gi"}},
                {"name": "scripts", "configMap": {"name": NAME}},
            ],
        });
        let registry = self.registry.as_deref();
        if registry.is_some_and(|r| self.backup_image.starts_with(&format!("{r}/"))) {
            pod["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
        }
        sandbox::put_on(&mut pod, server.runtime_class.as_deref());
        let deployment = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": meta,
            "spec": {
                "replicas": 1,
                "strategy": {"type": "Recreate"},
                "selector": {"matchLabels": {"app": NAME}},
                "template": {
                    "metadata": {
                        "labels": {"app": NAME},
                        "annotations": {
                            "prometheus.io/scrape": "true",
                            "prometheus.io/port": database::METRICS_PORT.to_string(),
                            // New scripts restart it.
                            "uzcode.ai/scripts": fingerprint(&scripts.to_string()),
                        },
                    },
                    "spec": pod,
                },
            },
        });
        let items = [
            json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta, "data": scripts}),
            deployment,
            netpol::allow(
                server.namespace,
                "database-backup-from-the-scraper",
                json!({"app": NAME}),
                netpol::Peers::Only(vec![netpol::scraper()]),
                &[database::METRICS_PORT],
            ),
        ];
        json!({"apiVersion": "v1", "kind": "List", "items": items})
    }
}

/// A short hash of `text`.
fn fingerprint(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(text.as_bytes());
    hash.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

pub fn tasks(
    plan: &mut Plan,
    cluster: &Arc<Cluster>,
    vars: &Vars,
    console_class: Option<String>,
    iam_class: Option<String>,
) -> Result<()> {
    let settings = Arc::new(Settings::load(vars, console_class, iam_class)?);
    let start = plan.tasks().len();

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "databases/install",
            "Back the databases up outside the cluster every hour",
        )
        .tags(&["databases"])
        // Each has its server, its password and the login to the registry.
        .after(["console/install", "iam/install"])
        .run(move |ctx| async move { install(&ctx, &c, &s).await }),
    );

    plan.gate(
        start,
        !settings.servers.is_empty(),
        &unset(cluster, "console_host", "uzcode.ai"),
    );
    Ok(())
}

async fn install(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let mut outcome = Outcome::Ok;
    for server in &s.servers {
        let recipient = secret_field(cluster, server.namespace, database::SECRET, "recipient");
        if recipient.await.is_none() {
            ctx.note(&format!(
                "{} has no backup outside the cluster: `uz kube database apply` makes the bucket \
                 and its keys, then sync again",
                server.name
            ));
            continue;
        }
        let manifest = s.manifest(server).to_string();
        if apply(ctx, cluster, &manifest).await? == Outcome::Ok {
            continue;
        }
        outcome = Outcome::Changed;
        if ctx.check() {
            continue;
        }
        let rolled = kubectl(ctx, cluster)
            .args(["-n", server.namespace, "rollout", "status"])
            .arg(format!("deployment/{NAME}"))
            .arg("--timeout=300s")
            .any_code()
            .output()
            .await?;
        if !rolled.success() {
            let pods = get_json(
                ctx,
                cluster,
                &[
                    "-n",
                    server.namespace,
                    "get",
                    "pods",
                    "-l",
                    "app=database-backup",
                ],
            )
            .await?;
            bail!(
                "{}/{NAME} doesn't start: {}",
                server.namespace,
                pods["items"][0]["status"]["containerStatuses"]
            );
        }
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::restricted_violations;

    fn settings() -> Settings {
        Settings {
            servers: vec![Server {
                namespace: iam::NAMESPACE,
                name: iam::DB,
                user: iam::DB_USER,
                secret: iam::DB_SECRET,
                image: iam::DB_IMAGE.into(),
                runtime_class: Some("gvisor".into()),
            }],
            registry: Some("registry.example.com".into()),
            backup_image: "registry.example.com/uzcode-vault:latest".into(),
        }
    }

    #[test]
    fn the_pod_may_run_beside_iam() {
        let s = settings();
        let m = s.manifest(&s.servers[0]);
        let pod = &m["items"][1]["spec"]["template"]["spec"];
        assert_eq!(restricted_violations(pod), Vec::<String>::new());
        assert_eq!(pod["runtimeClassName"], "gvisor");
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert_eq!(pod["imagePullSecrets"][0]["name"], PULL_SECRET);
    }

    #[test]
    fn only_the_container_that_dumps_has_the_password() {
        let s = settings();
        let m = s.manifest(&s.servers[0]);
        let containers = &m["items"][1]["spec"]["template"]["spec"]["containers"];
        assert!(containers[0].to_string().contains("PGPASSWORD"));
        assert!(!containers[1].to_string().contains("PGPASSWORD"));
        // And only the other one the bucket's key.
        assert!(!containers[0].to_string().contains(database::SECRET));
    }

    #[test]
    fn new_scripts_restart_it() {
        assert_ne!(fingerprint("a"), fingerprint("b"));
        assert_eq!(fingerprint("a").len(), 16);
    }
}
