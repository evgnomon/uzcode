// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `autoscaler`: the controller that keeps each node group at its size and
//! replaces dead nodes (ADR-0002, #93), built from `lib/autoscaler`.
//!
//! It runs in [`NAMESPACE`] on the controllers, two copies on two nodes in
//! two locations with a PodDisruptionBudget, and only the one holding the
//! [`LEASE`] acts. It reads the groups from the ConfigMap and the
//! providers' credentials from the Secret `uz kube group apply` delivers,
//! so the role does nothing on a cluster with no groups yet.
//!
//! What it may do is what its job needs: read and change Nodes (taints,
//! its finalizer, delete), read and delete Pods (a fenced node's), read
//! PVs, PVCs and VolumeAttachments (where volumes are bound), create join
//! tokens in kube-system (create only: it can't read any Secret there),
//! read its own ConfigMap and Secrets by name, hold its Lease and write
//! Events. Whoever holds its Secret can make and delete servers, so it
//! runs next to etcd and nowhere else.
//!
//! A new bastion (#111) checks in to [`BASTION_READY`] with its one-hour
//! join token: patching that one ConfigMap is all the token's group
//! ([`BASTION_CHECKIN_GROUP`]) may do.
//!
//! Variables (`-e` or the user config):
//!
//! * `autoscaler_image`: the image `make -C lib/autoscaler push` pushed
//!   (default: `<registry_host>/uzcode-autoscaler:latest` when the cluster
//!   has [`registry`](super::registry)). An image on `registry_host` is
//!   pulled with the registry's login, copied into the namespace.
//! * `autoscaler_replicas`: 2 by default.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::Cluster;
use crate::kube::groups::{
    BASTION_CHECKIN_GROUP, BASTION_KEYS, BASTION_READY, CONFIG, CONTROL_PLANE_LABEL,
    CONTROLLER_JOIN, LEASE, NAMESPACE, TOKENS,
};
use crate::kube::join::PUBLISHED;
use crate::kube::roles::console::registry_login;
use crate::kube::roles::ha::{HOST_KEY, REGION_KEY, pdb};
use crate::kube::{apply, kubectl, restricted_container, restricted_pod, var};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::sync::Arc;

pub const NAME: &str = "uz-autoscaler";
/// Where it serves `/metrics` and `/healthz`.
pub const METRICS_PORT: u16 = 9090;
/// The login to `registry_host` its pods pull with.
const PULL_SECRET: &str = "registry";
/// The image's user: distroless's `nonroot`.
const UID: u32 = 65532;
/// The Role a new bastion's token checks in with (#111).
const CHECKIN: &str = "uz-bastion-checkin";
/// The taint of a hardened controller, which it tolerates.
const CONTROLLER_TAINT_KEY: &str = "CriticalAddonsOnly";

#[derive(Debug, Clone)]
pub struct Settings {
    pub image: Option<String>,
    pub registry: Option<String>,
    pub replicas: u32,
}

impl Settings {
    pub fn load(vars: &Vars) -> Result<Settings> {
        let registry: Option<String> = var::<String>(vars, "registry_host")?
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty());
        let image = var::<String>(vars, "autoscaler_image")?
            .filter(|i| !i.trim().is_empty())
            .or_else(|| {
                registry
                    .as_ref()
                    .map(|r| format!("{r}/uzcode-autoscaler:latest"))
            });
        let replicas = var(vars, "autoscaler_replicas")?.unwrap_or(2);
        if replicas == 0 {
            bail!("autoscaler_replicas has to be at least 1");
        }
        Ok(Settings {
            image,
            registry,
            replicas,
        })
    }

    /// The cluster's registry, when the image comes from it.
    pub fn pull_registry(&self) -> Option<&str> {
        let image = self.image.as_deref()?;
        self.registry
            .as_deref()
            .filter(|r| image.starts_with(&format!("{r}/")))
    }
}

fn labels() -> Value {
    json!({"app.kubernetes.io/name": NAME})
}

/// Its service account and what it may do.
pub fn rbac() -> Value {
    let rule = |groups: &[&str], resources: &[&str], verbs: &[&str]| json!({"apiGroups": groups, "resources": resources, "verbs": verbs});
    let named = |groups: &[&str], resources: &[&str], names: &[&str], verbs: &[&str]| json!({"apiGroups": groups, "resources": resources, "resourceNames": names, "verbs": verbs});
    let binding = |kind: &str, name: &str, namespace: Option<&str>| {
        let mut b = json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": format!("{kind}Binding"),
            "metadata": {"name": name},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": kind, "name": name},
            "subjects": [{"kind": "ServiceAccount", "name": NAME, "namespace": NAMESPACE}],
        });
        if let Some(ns) = namespace {
            b["metadata"]["namespace"] = json!(ns);
        }
        b
    };
    let items = vec![
        json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": NAME, "namespace": NAMESPACE, "labels": labels()},
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": NAME, "labels": labels()},
            "rules": [
                rule(&[""], &["nodes"], &["get", "list", "watch", "patch", "update", "delete"]),
                rule(&[""], &["pods"], &["get", "list", "watch", "delete"]),
                // Draining an idle node, as its pods' budgets allow (#95).
                rule(&[""], &["pods/eviction"], &["create"]),
                rule(&[""], &["persistentvolumes", "persistentvolumeclaims"], &["get", "list", "watch"]),
                rule(&["storage.k8s.io"], &["volumeattachments", "storageclasses"], &["get", "list", "watch"]),
                // What the nodes use, for pressure (#94).
                rule(&["metrics.k8s.io"], &["nodes"], &["get", "list"]),
                // How fresh etcd's snapshots in the bucket are (#103).
                rule(&["k3s.cattle.io"], &["etcdsnapshotfiles"], &["get", "list"]),
                named(&[""], &["namespaces"], &["kube-system"], &["get"]),
                {"nonResourceURLs": ["/cacerts"], "verbs": ["get"]},
            ],
        }),
        binding("ClusterRole", NAME, None),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": NAME, "namespace": NAMESPACE, "labels": labels()},
            "rules": [
                named(&[""], &["configmaps"], &[CONFIG], &["get", "watch"]),
                // The uzcoded build new nodes get, when the cluster has one
                // of its own (#132).
                named(&[""], &["configmaps"], &[PUBLISHED], &["get"]),
                // What new bastions say once they're up, and taking out the
                // ones that are gone (#111).
                named(&[""], &["configmaps"], &[BASTION_READY], &["get", "patch"]),
                // The providers' tokens, what a new controller joins with
                // (#101), which the controllers keep, and the bastion's keys
                // (#111).
                named(&[""], &["secrets"], &[TOKENS, CONTROLLER_JOIN, BASTION_KEYS], &["get"]),
                rule(&["coordination.k8s.io"], &["leases"], &["create"]),
                named(&["coordination.k8s.io"], &["leases"], &[LEASE], &["get", "update", "patch"]),
                rule(&["", "events.k8s.io"], &["events"], &["create", "patch"]),
            ],
        }),
        binding("Role", NAME, Some(NAMESPACE)),
        // A new node's join token; create only, so nothing in kube-system
        // can be read.
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": NAME, "namespace": "kube-system", "labels": labels()},
            "rules": [rule(&[""], &["secrets"], &["create"])],
        }),
        binding("Role", NAME, Some("kube-system")),
        // Where a new bastion checks in, and all its token may do there.
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": BASTION_READY, "namespace": NAMESPACE, "labels": labels()},
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": CHECKIN, "namespace": NAMESPACE, "labels": labels()},
            "rules": [named(&[""], &["configmaps"], &[BASTION_READY], &["patch"])],
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": CHECKIN, "namespace": NAMESPACE, "labels": labels()},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": CHECKIN},
            "subjects": [{
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Group",
                "name": BASTION_CHECKIN_GROUP,
            }],
        }),
    ];
    json!({"apiVersion": "v1", "kind": "List", "items": items})
}

/// The Deployment, its PodDisruptionBudget and the Service Prometheus
/// scrapes.
pub fn manifest(s: &Settings, image: &str) -> Value {
    let one = |key: &str| {
        json!({
            "maxSkew": 1,
            "topologyKey": key,
            "whenUnsatisfiable": "DoNotSchedule",
            "nodeTaintsPolicy": "Honor",
            "labelSelector": {"matchLabels": labels()},
        })
    };
    let mut security = restricted_container();
    security["readOnlyRootFilesystem"] = json!(true);
    let mut pod = json!({
        "serviceAccountName": NAME,
        "securityContext": restricted_pod(UID),
        "nodeSelector": {CONTROL_PLANE_LABEL: "true"},
        "tolerations": [{"key": CONTROLLER_TAINT_KEY, "operator": "Exists"}],
        // Two nodes, two locations: losing one controller, or one location,
        // leaves a copy to take the Lease.
        "topologySpreadConstraints": [one(HOST_KEY), one(REGION_KEY)],
        "priorityClassName": "system-cluster-critical",
        "containers": [{
            "name": "autoscaler",
            "image": image,
            "imagePullPolicy": if image.ends_with(":latest") { "Always" } else { "IfNotPresent" },
            "env": [
                {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
                {"name": "RUST_LOG", "value": "info"},
            ],
            "ports": [{"name": "metrics", "containerPort": METRICS_PORT}],
            "readinessProbe": {"httpGet": {"path": "/healthz", "port": "metrics"}, "periodSeconds": 10},
            "livenessProbe": {
                "httpGet": {"path": "/healthz", "port": "metrics"},
                "periodSeconds": 20,
                "failureThreshold": 6,
            },
            "resources": {
                "requests": {"cpu": "10m", "memory": "32Mi"},
                "limits": {"memory": "256Mi"},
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
            "replicas": s.replicas,
            "selector": {"matchLabels": labels()},
            "template": {"metadata": {"labels": labels()}, "spec": pod},
        },
    });
    let service = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": NAME,
            "namespace": NAMESPACE,
            "labels": labels(),
            "annotations": {
                "prometheus.io/scrape": "true",
                "prometheus.io/port": METRICS_PORT.to_string(),
            },
        },
        "spec": {
            "selector": labels(),
            "ports": [{"name": "metrics", "port": METRICS_PORT, "targetPort": "metrics"}],
        },
    });
    json!({"apiVersion": "v1", "kind": "List", "items": [
        deployment,
        pdb(NAME, NAMESPACE, &labels()),
        service,
    ]})
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, vars: &Vars) -> Result<()> {
    let s = Arc::new(Settings::load(vars)?);
    let no_image = "no autoscaler_image, and no registry_host to take it from";

    let c = cluster.clone();
    let rbac = rbac().to_string();
    plan.add(
        Task::new(
            "autoscaler/rbac",
            "Let the autoscaler change nodes, read where volumes are and make join tokens",
        )
        .tags(&["autoscaler", "groups"])
        .when(s.image.is_some(), no_image)
        .run(move |ctx| async move {
            if !delivered(&ctx, &c).await? {
                return Ok(Outcome::Skipped(
                    "no node groups on this cluster (uz kube group apply)".into(),
                ));
            }
            apply(&ctx, &c, &rbac).await
        }),
    );

    let (c, s2) = (cluster.clone(), s.clone());
    plan.add(
        Task::new(
            "autoscaler/pull-secret",
            "Keep the login to the cluster's registry in uz-autoscaler/registry",
        )
        .tags(&["autoscaler", "groups"])
        .after(["autoscaler/rbac"])
        .when(
            s.pull_registry().is_some(),
            "the image is not on registry_host; it is pulled without a login",
        )
        .run(move |ctx| async move {
            let Some(registry) = s2.pull_registry() else {
                return Ok(Outcome::Ok);
            };
            if !delivered(&ctx, &c).await? {
                return Ok(Outcome::Skipped("no node groups on this cluster".into()));
            }
            registry_login(&ctx, &c, NAMESPACE, PULL_SECRET, registry).await
        }),
    );

    let c = cluster.clone();
    let manifest = s
        .image
        .as_deref()
        .map(|image| manifest(&s, image).to_string())
        .unwrap_or_default();
    plan.add(
        Task::new(
            "autoscaler/install",
            "Run the autoscaler on the controllers, two copies in two locations",
        )
        .tags(&["autoscaler", "groups"])
        .after(["autoscaler/rbac", "autoscaler/pull-secret"])
        .when(s.image.is_some(), no_image)
        .run(move |ctx| async move {
            if !delivered(&ctx, &c).await? {
                return Ok(Outcome::Skipped("no node groups on this cluster".into()));
            }
            apply(&ctx, &c, &manifest).await
        }),
    );
    Ok(())
}

/// Whether `uz kube group apply` delivered the groups.
async fn delivered(ctx: &Ctx, cluster: &Cluster) -> Result<bool> {
    let found = kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "get",
            "configmap",
            CONFIG,
            "--ignore-not-found",
            "-o",
            "name",
        ])
        .read_only()
        .output()
        .await?;
    Ok(!found.stdout.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::restricted_violations;
    use crate::kube::roles::ha::findings;

    fn settings() -> Settings {
        Settings {
            image: Some("registry.example/uzcode-autoscaler:latest".into()),
            registry: Some("registry.example".into()),
            replicas: 2,
        }
    }

    #[test]
    fn runs_twice_on_the_controllers_with_a_pdb() {
        let s = settings();
        let m = manifest(&s, s.image.as_deref().unwrap());
        let items = m["items"].as_array().unwrap();
        let d = &items[0];
        let pod = &d["spec"]["template"]["spec"];
        assert_eq!(pod["nodeSelector"][CONTROL_PLANE_LABEL], "true");
        assert_eq!(pod["tolerations"][0]["key"], CONTROLLER_TAINT_KEY);
        assert_eq!(pod["imagePullSecrets"][0]["name"], PULL_SECRET);
        assert!(
            restricted_violations(pod).is_empty(),
            "{:?}",
            restricted_violations(pod)
        );
        let found = findings(&m, &m);
        assert_eq!(found.ok, 1, "{:?}", found.problems);
        assert_eq!(
            pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"],
            true
        );
        assert_eq!(
            pod["containers"][0]["securityContext"]["capabilities"]["drop"][0],
            "ALL"
        );
    }

    #[test]
    fn may_only_create_secrets_in_kube_system() {
        let r = rbac();
        let items = r["items"].as_array().unwrap();
        let kube_system = items
            .iter()
            .find(|i| i["kind"] == "Role" && i["metadata"]["namespace"] == "kube-system")
            .unwrap();
        assert_eq!(kube_system["rules"].as_array().unwrap().len(), 1);
        assert_eq!(kube_system["rules"][0]["verbs"], json!(["create"]));
        let own = items
            .iter()
            .find(|i| i["kind"] == "Role" && i["metadata"]["namespace"] == NAMESPACE)
            .unwrap();
        let secrets = own["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["resources"] == json!(["secrets"]))
            .unwrap();
        assert_eq!(
            secrets["resourceNames"],
            json!([TOKENS, CONTROLLER_JOIN, BASTION_KEYS])
        );
        // A new bastion's token may patch where it checks in, nothing more.
        let checkin = items
            .iter()
            .find(|i| i["kind"] == "Role" && i["metadata"]["name"] == CHECKIN)
            .unwrap();
        assert_eq!(checkin["rules"].as_array().unwrap().len(), 1);
        assert_eq!(checkin["rules"][0]["verbs"], json!(["patch"]));
        assert_eq!(checkin["rules"][0]["resourceNames"], json!([BASTION_READY]));
        let bound = items
            .iter()
            .find(|i| i["kind"] == "RoleBinding" && i["metadata"]["name"] == CHECKIN)
            .unwrap();
        assert_eq!(bound["subjects"][0]["name"], BASTION_CHECKIN_GROUP);
        assert!(
            items
                .iter()
                .any(|i| i["kind"] == "ConfigMap" && i["metadata"]["name"] == BASTION_READY)
        );
    }

    #[test]
    fn an_image_elsewhere_needs_no_login() {
        let mut s = settings();
        s.image = Some("ghcr.io/x/uzcode-autoscaler:v1".into());
        assert!(s.pull_registry().is_none());
        let m = manifest(&s, s.image.as_deref().unwrap());
        let c = &m["items"][0]["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(c["imagePullPolicy"], "IfNotPresent");
    }
}
