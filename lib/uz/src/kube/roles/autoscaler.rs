// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `autoscaler`: the controller that keeps each node group at its size and
//! replaces dead nodes (ADR-0002, #93), built from `lib/autoscaler`.
//!
//! It runs in [`NAMESPACE`] as a DaemonSet: a copy on every controller,
//! and only the one holding the [`LEASE`] acts. A Deployment's copies stay
//! where they were scheduled: after a recovery left one controller, both
//! sat on it, and losing its location took the autoscaler with it (#98).
//! On every controller, each has its image too, so the survivors of a lost
//! location keep running while the registry, on a worker there, is down. It reads the groups from the ConfigMap and the
//! providers' credentials from the Secret `uz kube group apply` delivers,
//! so the role does nothing on a cluster with no groups yet.
//!
//! What it may do is what its job needs: read and change Nodes (taints,
//! its finalizer, delete), read and delete Pods (a fenced node's), read
//! PVs, PVCs and VolumeAttachments (where volumes are bound), create join
//! tokens in kube-system, read the three Secrets there that go in the
//! recovery kit (#156, [`kit::SECRETS`]) and no others,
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
//!   pulled with the registry's login, copied into the namespace. While
//!   it's the default `:latest`, the build `make -C lib/autoscaler deploy`
//!   pinned stays: a pinned image is pulled only where it isn't yet, so a
//!   restart doesn't need the registry.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::endpoints::Repo;
use crate::kube::cluster::Cluster;
use crate::kube::groups::{
    BASTION_CHECKIN_GROUP, BASTION_KEYS, BASTION_READY, CALLHOME, CONFIG, CONTROL_PLANE_LABEL,
    CONTROLLER_JOIN, LEASE, NAMESPACE, STATUS, TOKENS,
};
use crate::kube::join::PUBLISHED;
use crate::kube::kit;
use crate::kube::roles::console::registry_login;
use crate::kube::roles::{controllers, netpol};
use crate::kube::{apply, kubectl, restricted_container, restricted_pod, var};
use anyhow::Result;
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
    /// `uzcode_repo` ([`crate::endpoints`]), whose releases new nodes run.
    pub repo: Repo,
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
        Ok(Settings {
            image,
            registry,
            repo: vars.endpoints.repo.clone(),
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

/// The image to run: `wanted`, unless it's a `:latest` and `running` is
/// the same image pinned to a build (`make -C lib/autoscaler deploy`).
pub fn image_to_run<'a>(wanted: &'a str, running: Option<&'a str>) -> &'a str {
    let Some(repo) = wanted.strip_suffix(":latest") else {
        return wanted;
    };
    running
        .filter(|r| {
            r.strip_prefix(repo)
                .and_then(|t| t.strip_prefix(':'))
                .is_some_and(|t| !t.is_empty() && t != "latest" && !t.contains('/'))
        })
        .unwrap_or(wanted)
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
    let in_kit: Vec<&str> = kit::SECRETS
        .iter()
        .filter(|(ns, _)| *ns == "kube-system")
        .map(|(_, name)| *name)
        .collect();
    let items = vec![
        // It watches pods and nodes, and replaces nodes: its own account
        // mounts a token (tokens::MAY_MOUNT), the namespace's default none.
        json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": NAME, "namespace": NAMESPACE, "labels": labels()},
        }),
        super::tokens::no_token_account(NAMESPACE),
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
                // How each group is doing, for the console (#97).
                named(&[""], &["configmaps"], &[STATUS], &["get", "patch"]),
                // The providers' tokens, what a new controller joins with
                // (#101), which the controllers keep, and the bastion's keys
                // (#111), and what a new node is enrolled with uzcode.ai
                // with, which the controllers that call home keep (#139).
                named(
                    &[""],
                    &["secrets"],
                    &[TOKENS, CONTROLLER_JOIN, BASTION_KEYS, CALLHOME, kit::SECRET],
                    &["get"],
                ),
                rule(&["coordination.k8s.io"], &["leases"], &["create"]),
                named(&["coordination.k8s.io"], &["leases"], &[LEASE], &["get", "update", "patch"]),
                rule(&["", "events.k8s.io"], &["events"], &["create", "patch"]),
            ],
        }),
        binding("Role", NAME, Some(NAMESPACE)),
        // A new node's join token, and what goes in the recovery kit, by
        // name: nothing else in kube-system can be read.
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": NAME, "namespace": "kube-system", "labels": labels()},
            "rules": [
                rule(&[""], &["secrets"], &["create"]),
                named(&[""], &["secrets"], &in_kit, &["get"]),
            ],
        }),
        binding("Role", NAME, Some("kube-system")),
        // Where the autoscaler says how the groups are doing (#97).
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": STATUS, "namespace": NAMESPACE, "labels": labels()},
        }),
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

/// The DaemonSet on the controllers, the Service Prometheus scrapes, and
/// the namespace's policies.
pub fn manifest(s: &Settings, image: &str) -> Value {
    let mut security = restricted_container();
    security["readOnlyRootFilesystem"] = json!(true);
    let mut pod = json!({
        // Its own account, with a token: it watches pods and nodes, and
        // replaces nodes (tokens::MAY_MOUNT).
        "serviceAccountName": NAME,
        "securityContext": restricted_pod(UID),
        "nodeSelector": {CONTROL_PLANE_LABEL: "true"},
        // A controller cordoned or being replaced keeps its copy until
        // it's gone.
        "tolerations": [
            {"key": CONTROLLER_TAINT_KEY, "operator": "Exists"},
            // It replaces nodes, controllers too, with what a new controller
            // joins with: the controllers' own business (#151).
            controllers::toleration(),
            {"key": "node.kubernetes.io/unschedulable", "operator": "Exists", "effect": "NoSchedule"},
        ],
        "priorityClassName": "system-cluster-critical",
        "containers": [{
            "name": "autoscaler",
            "image": image,
            "imagePullPolicy": if image.ends_with(":latest") { "Always" } else { "IfNotPresent" },
            "env": [
                {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
                // The API of its own controller, not the `kubernetes`
                // Service: a controller just killed stays behind the Service
                // for a while, and requests sent there time out while the
                // API's Floating IP waits to move (#98, #112). Its own API
                // goes only with the copy itself.
                {"name": "KUBERNETES_SERVICE_HOST", "valueFrom": {"fieldRef": {"fieldPath": "status.hostIP"}}},
                {"name": "KUBERNETES_SERVICE_PORT", "value": "6443"},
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
    // The releases new nodes get uzcoded from, when they aren't uzcode's own.
    if s.repo != Repo::default()
        && let Some(env) = pod["containers"][0]["env"].as_array_mut()
    {
        env.push(json!({"name": "UZ_UZCODE_REPO", "value": s.repo.url()}));
    }
    if s.pull_registry().is_some() {
        pod["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
    }
    let daemonset = json!({
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": {"name": NAME, "namespace": NAMESPACE, "labels": labels()},
        "spec": {
            "selector": {"matchLabels": labels()},
            "updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 1}},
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
    // Nothing comes in but VictoriaMetrics' scrapes (#24).
    let items = [
        daemonset,
        service,
        netpol::deny(NAMESPACE),
        netpol::scraped(NAMESPACE, &[METRICS_PORT]),
    ];
    json!({"apiVersion": "v1", "kind": "List", "items": items})
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, vars: &Vars) -> Result<()> {
    let s = Arc::new(Settings::load(vars)?);
    let no_image = "no autoscaler_image, and no registry_host to take it from";

    let c = cluster.clone();
    let rbac = rbac().to_string();
    let namespace = crate::kube::groups::namespace().to_string();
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
            // Its labels change too: the namespace is let onto the
            // controllers (#151).
            let labelled = apply(&ctx, &c, &namespace).await?;
            Ok(labelled.and(apply(&ctx, &c, &rbac).await?))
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

    let (c, s2) = (cluster.clone(), s.clone());
    plan.add(
        Task::new(
            "autoscaler/install",
            "Run the autoscaler on every controller",
        )
        .tags(&["autoscaler", "groups"])
        .after(["autoscaler/rbac", "autoscaler/pull-secret"])
        .when(s.image.is_some(), no_image)
        .run(move |ctx| async move {
            if !delivered(&ctx, &c).await? {
                return Ok(Outcome::Skipped("no node groups on this cluster".into()));
            }
            let wanted = s2.image.as_deref().unwrap_or_default();
            let running = running_image(&ctx, &c).await?;
            let image = image_to_run(wanted, running.as_deref());
            apply(&ctx, &c, &manifest(&s2, image).to_string()).await
        }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "autoscaler/retire-deployment",
            "Take away the autoscaler's Deployment and its PodDisruptionBudget, now a DaemonSet",
        )
        .tags(&["autoscaler", "groups"])
        .after(["autoscaler/install"])
        .when(s.image.is_some(), no_image)
        .run(move |ctx| async move {
            let found = kubectl(&ctx, &c)
                .args(["-n", NAMESPACE, "get", "--ignore-not-found", "-o", "name"])
                .args([format!("deployment/{NAME}"), format!("pdb/{NAME}")])
                .read_only()
                .output()
                .await?;
            let old: Vec<&str> = found.stdout.split_whitespace().collect();
            if old.is_empty() {
                return Ok(Outcome::Ok);
            }
            // The DaemonSet's copies are Ready first, so one always holds
            // the Lease.
            kubectl(&ctx, &c)
                .args([
                    "-n",
                    NAMESPACE,
                    "rollout",
                    "status",
                    &format!("daemonset/{NAME}"),
                ])
                .arg("--timeout=5m")
                .output()
                .await?;
            kubectl(&ctx, &c)
                .args(["-n", NAMESPACE, "delete", "--ignore-not-found"])
                .args(old)
                .output()
                .await?;
            Ok(Outcome::Changed)
        }),
    );
    Ok(())
}

/// The image the autoscaler runs now: its DaemonSet's, else the old
/// Deployment's.
async fn running_image(ctx: &Ctx, cluster: &Cluster) -> Result<Option<String>> {
    for kind in ["daemonset", "deployment"] {
        let found = kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "get", kind, NAME, "--ignore-not-found"])
            .arg("-o=jsonpath={.spec.template.spec.containers[0].image}")
            .read_only()
            .output()
            .await?;
        let image = found.stdout.trim();
        if !image.is_empty() {
            return Ok(Some(image.to_string()));
        }
    }
    Ok(None)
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

    fn settings() -> Settings {
        Settings {
            image: Some("registry.example/uzcode-autoscaler:latest".into()),
            registry: Some("registry.example".into()),
            repo: Repo::default(),
        }
    }

    #[test]
    fn new_nodes_get_uzcoded_from_your_own_repository() {
        let repo_url = |s: &Settings| {
            let m = manifest(s, "autoscaler:1");
            m["items"][0]["spec"]["template"]["spec"]["containers"][0]["env"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["name"] == "UZ_UZCODE_REPO")
                .map(|e| e["value"].clone())
        };
        assert_eq!(repo_url(&settings()), None);
        let own = Settings {
            repo: Repo::parse("https://git.example.com/ada/uzcode").unwrap(),
            ..settings()
        };
        assert_eq!(
            repo_url(&own),
            Some(json!("https://git.example.com/ada/uzcode"))
        );
    }

    #[test]
    fn runs_on_every_controller() {
        let s = settings();
        let m = manifest(&s, s.image.as_deref().unwrap());
        let items = m["items"].as_array().unwrap();
        let d = &items[0];
        assert_eq!(d["kind"], "DaemonSet");
        assert!(d["spec"]["replicas"].is_null());
        assert!(items.iter().all(|i| i["kind"] != "PodDisruptionBudget"));
        let pod = &d["spec"]["template"]["spec"];
        assert_eq!(pod["nodeSelector"][CONTROL_PLANE_LABEL], "true");
        assert_eq!(pod["tolerations"][0]["key"], CONTROLLER_TAINT_KEY);
        assert_eq!(pod["imagePullSecrets"][0]["name"], PULL_SECRET);
        // Its own controller's API, not the Service.
        let env = &pod["containers"][0]["env"];
        assert!(
            env.as_array()
                .unwrap()
                .iter()
                .any(|e| e["name"] == "KUBERNETES_SERVICE_HOST"
                    && e["valueFrom"]["fieldRef"]["fieldPath"] == "status.hostIP")
        );
        assert!(
            restricted_violations(pod).is_empty(),
            "{:?}",
            restricted_violations(pod)
        );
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
    fn creates_secrets_in_kube_system_and_reads_the_kits_only() {
        let r = rbac();
        let items = r["items"].as_array().unwrap();
        let kube_system = items
            .iter()
            .find(|i| i["kind"] == "Role" && i["metadata"]["namespace"] == "kube-system")
            .unwrap();
        assert_eq!(kube_system["rules"].as_array().unwrap().len(), 2);
        assert_eq!(kube_system["rules"][1]["verbs"], json!(["get"]));
        assert_eq!(
            kube_system["rules"][1]["resourceNames"],
            json!(["uzcode-signer", "hcloud", "uz-etcd-snapshots"])
        );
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
            json!([TOKENS, CONTROLLER_JOIN, BASTION_KEYS, CALLHOME, kit::SECRET])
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
    fn a_pinned_build_outlives_latest() {
        let latest = "registry.example/uzcode-autoscaler:latest";
        let pinned = "registry.example/uzcode-autoscaler:196b051";
        assert_eq!(image_to_run(latest, Some(pinned)), pinned);
        assert_eq!(image_to_run(latest, None), latest);
        assert_eq!(image_to_run(latest, Some(latest)), latest);
        assert_eq!(
            image_to_run(latest, Some("elsewhere.example/uzcode-autoscaler:1")),
            latest
        );
        // One named in the config is what runs.
        assert_eq!(image_to_run(pinned, Some("x:1")), pinned);
        let m = manifest(&settings(), pinned);
        let c = &m["items"][0]["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(c["imagePullPolicy"], "IfNotPresent");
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

    #[test]
    fn keeps_its_token_and_its_namespace_mounts_none() {
        let s = settings();
        let m = manifest(&s, s.image.as_deref().unwrap());
        // It talks to the API, so it's on the list.
        assert_eq!(
            crate::kube::roles::tokens::problems(&m),
            Vec::<String>::new()
        );
        assert!(crate::kube::roles::tokens::may_mount(
            NAMESPACE,
            &format!("DaemonSet/{NAME}")
        ));
        let r = rbac();
        let default = r["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["kind"] == "ServiceAccount" && o["metadata"]["name"] == "default")
            .unwrap();
        assert_eq!(default["automountServiceAccountToken"], false);
    }

    #[test]
    fn nothing_but_the_scrapes_come_in() {
        let s = settings();
        let m = manifest(&s, s.image.as_deref().unwrap());
        assert_eq!(netpol::problems(&m, &[NAMESPACE]), Vec::<String>::new());
        let scrape = netpol::find(&m, NAMESPACE, "from-the-scraper").unwrap();
        assert_eq!(
            scrape["spec"]["ingress"][0]["ports"][0]["port"],
            METRICS_PORT
        );
    }
}
