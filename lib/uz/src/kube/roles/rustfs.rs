// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `rustfs`: your own S3-compatible object storage on the cluster, with
//! [RustFS](https://rustfs.com) (`rustfs/rustfs`).
//!
//! The objects live on one Hetzner Cloud Volume from
//! [`hcloud_csi`](super::hcloud_csi), in the `hcloud-volumes` class, so
//! RustFS can move to any Hetzner worker in the primary location and keep
//! them. It runs on worker nodes only, never on a control plane. Removing
//! the deployment leaves the volume; only deleting the claim deletes it.
//!
//! Inside the cluster the S3 API is `http://rustfs.rustfs.svc:9000`. Outside
//! it answers on `https://<rustfs_host>` through the edge
//! ([`envoy_gateway`](super::envoy_gateway)), with a Let's Encrypt
//! certificate from its `letsencrypt` ClusterIssuer. With `rustfs_dns_target` the role keeps
//! the name a CNAME to it on Cloudflare's API; otherwise point it at the
//! workers yourself (`lib/infra/dns.sh <rustfs_host>`). The edge reaches
//! the S3 API through RustFS's gate ([`mesh`], #195): the Envoys present
//! their certificate, and the namespace lets them in on the gate's port
//! alone. The web console is not exposed, not even to the Envoys:
//! `uz forward rustfs` brings it to localhost.
//!
//! RustFS runs on gVisor's kernel with the host's sockets
//! (`gvisor-hostnet`, `rustfs_gvisor`, see [`sandbox`](super::sandbox),
//! #240): it parses every S3 request from the internet, and `uz forward
//! rustfs`, `uz fs`, `uz ci` and obs reach its S3 API with `kubectl
//! port-forward`, which a sandbox with its own network stack doesn't take.
//!
//! Variables (`-e` or the user config):
//!
//! * `rustfs_host`: the name the S3 API answers on, e.g. `s3.example.com`.
//!   Without it the role does nothing.
//! * `rustfs_size`: the volume size (default: 10Gi, Hetzner's smallest).
//!   It can grow later, never shrink: a bigger volume keeps its size.
//! * `rustfs_storage_class`: (default: `hcloud-volumes`).
//! * `rustfs_dns_target`, `rustfs_dns_zone`: as `forgejo_dns_target` and
//!   `forgejo_dns_zone` in [`forgejo`](super::forgejo).
//! * `rustfs_clients`: more namespaces whose pods may reach RustFS inside
//!   the cluster, e.g. `[evgnomon]` for a proxy in front of a public
//!   bucket, by their address. Besides those, only the edge and `obs` do,
//!   both by their certificate, through RustFS's gate, on its port only:
//!   VictoriaMetrics' dashboards sidecar (#191) and the Envoys (#195).
//!
//! The root access and secret keys are made once, at random, and kept in
//! rustfs/rustfs-root: the secret is the source of truth, so changing them
//! is editing the secret and restarting the deployment.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::{CONTROL_PLANE, Cluster};
use crate::kube::roles::envoy_gateway::{self, ISSUER, Leftovers, Site, forget_traefik};
use crate::kube::roles::forgejo::{bytes, check_resolves, dns, volume_workers};
use crate::kube::roles::hcloud_csi::{DRIVER, GENERIC_CLASS, PROVIDER, PROVIDER_KEY};
use crate::kube::roles::{mesh, netpol, obs, sandbox};
use crate::kube::{apply, get_json, kubectl, restricted_container, restricted_pod, unset, var};
use crate::password::{self, Charset};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::sync::Arc;

pub const NAMESPACE: &str = "rustfs";
pub const NAME: &str = "rustfs";
const IMAGE: &str = "rustfs/rustfs:1.0.1";
const CLAIM: &str = "rustfs-data";
pub const ROOT_SECRET: &str = "rustfs-root";
const TLS_SECRET: &str = "rustfs-tls";
pub const PORT: u16 = 9000;
const CONSOLE_PORT: u16 = 9001;
/// The image's user and group.
const UID: u32 = 10001;
/// Seconds between the data scanner's walks (RustFS's default: 60).
const SCANNER_CYCLE_SECS: &str = "3600";

/// What the user decided, from the variables.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub host: Option<String>,
    pub size: String,
    pub class: String,
    /// The CNAME target for `host`, when the role manages its record.
    pub dns_target: Option<String>,
    pub dns_zone: String,
    /// `rustfs_clients`: namespaces let in besides the edge and obs.
    pub clients: Vec<String>,
    /// The RuntimeClass RustFS runs with
    /// ([`sandbox::Settings::rustfs_class`], #240): gVisor, or runc
    /// without one.
    pub runtime_class: Option<String>,
}

impl Settings {
    pub fn load(vars: &Vars) -> Result<Settings> {
        let name = |v: Option<String>| {
            v.map(|n| n.trim().trim_end_matches('.').to_lowercase())
                .filter(|n| !n.is_empty())
        };
        let host = name(var(vars, "rustfs_host")?);
        let dns_target = name(var(vars, "rustfs_dns_target")?);
        if dns_target.is_some() && dns_target == host {
            bail!("rustfs_dns_target can't be rustfs_host itself");
        }
        let dns_zone = name(var(vars, "rustfs_dns_zone")?).unwrap_or_else(|| {
            let host = host.as_deref().unwrap_or_default();
            host.split_once('.')
                .map_or(host, |(_, zone)| zone)
                .to_string()
        });
        Ok(Settings {
            host,
            clients: var::<Vec<String>>(vars, "rustfs_clients")?
                .unwrap_or_default()
                .into_iter()
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty())
                .collect(),
            size: var(vars, "rustfs_size")?.unwrap_or_else(|| "10Gi".into()),
            class: var(vars, "rustfs_storage_class")?.unwrap_or_else(|| GENERIC_CLASS.into()),
            dns_target,
            dns_zone,
            runtime_class: None,
        })
    }

    /// Where the S3 API answers on the edge.
    pub fn site(&self) -> Site<'_> {
        Site {
            namespace: NAMESPACE,
            name: NAME,
            host: self.host.as_deref().unwrap_or_default(),
            tls_secret: TLS_SECRET,
            service: NAME,
            port: mesh::PORT,
            also: &[],
            moved: &[],
            staff: envoy_gateway::Staff::default(),
        }
    }

    /// RustFS's gate: obs and the Envoys, each by its certificate, onto
    /// the S3 API (#191, #195). One door for both, as both go to the same
    /// port; the console has none, as nothing calls it but `uz forward`.
    pub fn gate(&self) -> mesh::Gate<'static> {
        mesh::Gate::new(
            NAMESPACE,
            NAME,
            PORT,
            vec![obs::dashboards_caller().identity(), mesh::edge_identity()],
        )
    }

    /// Everything RustFS is, as one kubectl `List`, with the claim at
    /// `size`.
    pub fn manifest(&self, size: &str) -> Value {
        let meta = |name: &str| json!({"name": name, "namespace": NAMESPACE});
        let secret = |key: &str| json!({"secretKeyRef": {"name": ROOT_SECRET, "key": key}});
        let claim = json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": meta(CLAIM),
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": self.class,
                "resources": {"requests": {"storage": size}},
            },
        });
        let health = |path: &str| json!({"httpGet": {"path": path, "port": PORT}});
        let mut deployment = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": NAME, "namespace": NAMESPACE, "labels": {"app": NAME}},
            "spec": {
                "replicas": 1,
                // A Hetzner Volume is attached to one node at a time.
                "strategy": {"type": "Recreate"},
                "selector": {"matchLabels": {"app": NAME}},
                "template": {
                    "metadata": {"labels": {"app": NAME}},
                    "spec": {
                        // Workers only, and Hetzner Cloud ones, which volumes reach.
                        "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                            "nodeSelectorTerms": [{"matchExpressions": [
                                {"key": CONTROL_PLANE, "operator": "DoesNotExist"},
                                {"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]},
                            ]}]
                        }}},
                        // A fresh volume belongs to root; the group lets RustFS write it.
                        "securityContext": restricted_pod(UID),
                        // RustFS never calls the Kubernetes API.
                        "automountServiceAccountToken": false,
                        "containers": [{
                            "name": NAME,
                            "image": IMAGE,
                            "securityContext": restricted_container(),
                            "ports": [
                                {"name": "s3", "containerPort": PORT},
                                {"name": "console", "containerPort": CONSOLE_PORT},
                            ],
                            "env": [
                                {"name": "RUSTFS_ACCESS_KEY", "valueFrom": secret("access-key")},
                                {"name": "RUSTFS_SECRET_KEY", "valueFrom": secret("secret-key")},
                                // A directory under the mount, away from lost+found.
                                {"name": "RUSTFS_VOLUMES", "value": "/data/rustfs"},
                                {"name": "RUSTFS_ADDRESS", "value": format!(":{PORT}")},
                                {"name": "RUSTFS_CONSOLE_ENABLE", "value": "true"},
                                {"name": "RUSTFS_CONSOLE_ADDRESS", "value": format!(":{CONSOLE_PORT}")},
                                // Empty, so logs go to stdout, where kubectl logs and
                                // obs read them. No `value`: the API server drops "".
                                {"name": "RUSTFS_OBS_LOG_DIRECTORY"},
                                // On gVisor every directory read and xl.meta
                                // open is a trip to the gofer, so a walk over
                                // every object (ci-cache holds thousands) costs
                                // minutes of half a core, where runc takes
                                // seconds (#245).
                                // The tier free-version recovery walked them in
                                // pages of 10,000 entries a minute apart, without
                                // end: 250-640m at idle. It cleans up after
                                // objects moved to a remote tier, and there is
                                // none here.
                                {"name": "RUSTFS_TIER_FREE_VERSION_RECOVERY_ENABLED", "value": "false"},
                                // The data scanner walks them too, a minute after
                                // its last walk while anything changes, at about
                                // 150m on gVisor. Sleeping 30 times its work (up
                                // to 15 s at a time) takes that to about 60m, and
                                // a walk to about an hour for 9,000 objects; the
                                // budget lets one run 6 hours before it's cut
                                // short. A walk every two hours or so is still
                                // far within the days that lifecycle expiry
                                // (ci-cache, `uz fs`) counts in.
                                {"name": "RUSTFS_SCANNER_CYCLE", "value": SCANNER_CYCLE_SECS},
                                {"name": "RUSTFS_SCANNER_SPEED", "value": "slow"},
                                {"name": "RUSTFS_SCANNER_DELAY", "value": "30"},
                                {"name": "RUSTFS_SCANNER_CYCLE_MAX_DURATION_SECS", "value": "21600"},
                            ],
                            "volumeMounts": [{"name": "data", "mountPath": "/data"}],
                            "readinessProbe": health("/health/ready"),
                            "livenessProbe": health("/health"),
                            "resources": {
                                "requests": {"cpu": "100m", "memory": "256Mi"},
                                "limits": {"memory": "2Gi"},
                            },
                        }],
                        "volumes": [
                            {"name": "data", "persistentVolumeClaim": {"claimName": CLAIM}},
                        ],
                    },
                },
            },
        });
        sandbox::put_on(
            &mut deployment["spec"]["template"]["spec"],
            self.runtime_class.as_deref(),
        );
        let gate = self.gate();
        gate.add_to(&mut deployment);
        let service = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta(NAME),
            "spec": {
                "selector": {"app": NAME},
                "ports": [
                    {"name": "s3", "port": PORT, "targetPort": PORT},
                    {"name": "console", "port": CONSOLE_PORT, "targetPort": CONSOLE_PORT},
                    gate.service_port(),
                ],
            },
        });
        let items = [
            vec![claim, deployment, service],
            gate.objects(),
            self.site().objects(),
        ]
        .concat();
        json!({"apiVersion": "v1", "kind": "List", "items": items})
    }
}

pub fn tasks(
    plan: &mut Plan,
    cluster: &Arc<Cluster>,
    vars: &Vars,
    runtime_class: Option<String>,
) -> Result<()> {
    let mut settings = Settings::load(vars)?;
    settings.runtime_class = runtime_class;
    let settings = Arc::new(settings);
    let start = plan.tasks().len();

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new("rustfs/report", "Plan RustFS: its name and volume")
            .tags(&["rustfs"])
            .run(move |ctx| async move { report(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    let namespace = super::tokens::namespace_without_token(sandbox::label(
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": NAMESPACE},
        }),
        settings.runtime_class.as_deref(),
    ))
    .to_string();
    plan.add(
        Task::new("rustfs/namespace", "Create the rustfs namespace")
            .tags(&["rustfs"])
            .after(["rustfs/report"])
            .run(move |ctx| async move { apply(&ctx, &c, &namespace).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new("rustfs/auth", "Keep the root keys in rustfs/rustfs-root")
            .tags(&["rustfs"])
            .after(["rustfs/namespace"])
            .run(move |ctx| async move { auth(&ctx, &c).await }),
    );

    let s = settings.clone();
    plan.add(
        Task::new("rustfs/dns", "Point the name at the workers on Cloudflare")
            .tags(&["rustfs", "dns"])
            .after(["rustfs/report"])
            .when(
                settings.dns_target.is_some(),
                "rustfs_dns_target is not set; the name is yours to point at the workers",
            )
            .run(move |ctx| async move {
                let host = s.host.as_deref().unwrap_or_default();
                let target = s.dns_target.as_deref().unwrap_or_default();
                dns(&ctx, host, target, &s.dns_zone).await
            }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new("rustfs/install", "Run RustFS on its Hetzner Volume")
            .tags(&["rustfs"])
            .after([
                "rustfs/auth",
                // cert-manager asks Let's Encrypt as soon as the Gateway is
                // there, so the name has to resolve by then.
                "rustfs/dns",
                // Its volume needs the driver and the storage class.
                "hcloud_csi/storage-classes",
                // Its Gateway needs the class.
                envoy_gateway::READY,
                // Its kernel's RuntimeClass.
                sandbox::READY,
                // Its gate's certificate comes from the mesh's CA.
                "mesh/ca",
            ])
            .run(move |ctx| async move { install(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new("rustfs/traefik", "Delete what Traefik served RustFS with")
            .tags(&["rustfs"])
            .after(["rustfs/install"])
            .when(
                !cluster.traefik(),
                "Traefik still runs, and serves RustFS until it is off",
            )
            .run(move |ctx| async move {
                let left = Leftovers {
                    namespace: NAMESPACE,
                    ingresses: &[NAME],
                    traefik: &[("middleware.traefik.io", envoy_gateway::TRAEFIK_REDIRECT)],
                    gateways: &[NAME],
                };
                forget_traefik(&ctx, &c, &left).await
            }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "rustfs/verify",
            "Check RustFS runs on its Hetzner Volume and has its certificate",
        )
        .tags(&["rustfs"])
        .after(["rustfs/install", "rustfs/traefik"])
        .run(move |ctx| async move { verify(&ctx, &c, &s).await }),
    );

    plan.gate(
        start,
        settings.host.is_some(),
        &unset(cluster, "rustfs_host", "s3.example.com"),
    );
    Ok(())
}

async fn report(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let host = s.host.clone().unwrap_or_default();
    ctx.note(&format!(
        "https://{host}, {} on {} (claim {NAMESPACE}/{CLAIM})",
        s.size, s.class
    ));

    let mut problems = Vec::new();
    let class_known = cluster.storage_classes.iter().any(|c| c.name == s.class);
    // hcloud_csi makes `hcloud-volumes` in the same run.
    if !class_known && s.class != GENERIC_CLASS {
        problems.push(format!("the storage class {} does not exist", s.class));
    }
    if let Some(class) = cluster.storage_classes.iter().find(|c| c.name == s.class)
        && class.provisioner != DRIVER
    {
        ctx.note(&format!(
            "{} is provisioned by {}, not the Hetzner CSI driver",
            s.class, class.provisioner
        ));
    }

    let (usable, place) =
        volume_workers(ctx, cluster, &s.class, class_known, (NAMESPACE, CLAIM)).await?;
    match usable.len() {
        0 => problems.push(format!(
            "RustFS runs on Hetzner Cloud workers only, and there is none{place}: \
             add a worker there, or pick a class in a location that has one \
             (rustfs_storage_class)"
        )),
        1 => ctx.note(&format!(
            "warning: {} is the only worker{place}: if it goes down, RustFS waits \
             for it, since its volume never leaves that location",
            usable[0]
        )),
        _ => ctx.note(&format!(
            "runs on the workers{place}: {}",
            usable.join(", ")
        )),
    }

    // rustfs/dns sees to the name when it manages the record.
    if s.dns_target.is_none() {
        check_resolves(ctx, cluster, &host).await?;
    }

    if problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!("fix these first:\n- {}", problems.join("\n- "))
}

async fn auth(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "secret", ROOT_SECRET, "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if found.success() {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let random = |len| {
        password::generate(
            len,
            Charset {
                letters: true,
                digits: true,
                symbols: false,
            },
        )
    };
    // `create`, not `apply`: apply would keep a copy of the keys in the
    // last-applied annotation.
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": ROOT_SECRET, "namespace": NAMESPACE},
        "stringData": {
            "access-key": random(20)?,
            "secret-key": random(40)?,
        },
    });
    kubectl(ctx, cluster)
        .args(["create", "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// What `install` applies on `cluster`: RustFS, and the namespace kept to
/// `rustfs_clients` (by address, on every port) and, on the gate's port
/// only, the Envoys and obs's VictoriaMetrics (it keeps its dashboards
/// here) once the edge is Envoy's.
fn applied(s: &Settings, cluster: &Cluster, size: &str) -> Value {
    let manifest = envoy_gateway::with_traefik(s.manifest(size), cluster, &[s.site()]);
    let also: Vec<&str> = s.clients.iter().map(String::as_str).collect();
    let mut manifest = envoy_gateway::guarded_gated(manifest, cluster, NAMESPACE, &also);
    if !cluster.traefik()
        && let Some(items) = manifest["items"].as_array_mut()
    {
        items.push(netpol::allow(
            NAMESPACE,
            "from-the-callers",
            json!({"app": NAME}),
            netpol::Peers::Only(vec![netpol::pods_in(obs::NAMESPACE, obs::metrics_labels())]),
            &[mesh::PORT],
        ));
    }
    manifest
}

async fn install(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    // A claim can't shrink: one bigger than rustfs_size keeps its size.
    let claim = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "pvc", CLAIM])
        .args(["-o", "jsonpath={.spec.resources.requests.storage}"])
        .any_code()
        .read_only()
        .output()
        .await?;
    let current = claim.stdout.trim();
    let size = if claim.success() && bytes(current) > bytes(&s.size) {
        ctx.note(&format!(
            "{CLAIM} keeps its {current}: a volume grows, never shrinks, so rustfs_size={} \
             only applies to a new one",
            s.size
        ));
        current
    } else {
        &s.size
    };
    let outcome = apply(ctx, cluster, &applied(s, cluster, size).to_string()).await?;
    if ctx.check() || outcome == Outcome::Ok {
        return Ok(outcome);
    }
    // The first start attaches a new volume.
    let rollout = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "rollout", "status"])
        .arg(format!("deployment/{NAME}"))
        .arg("--timeout=600s")
        .output()
        .await;
    if let Err(err) = rollout {
        bail!("{err:#}\n\n{}", logs(ctx, cluster).await);
    }
    Ok(outcome)
}

/// The tail of RustFS's logs and the claim's events, for a failure message.
async fn logs(ctx: &Ctx, cluster: &Cluster) -> String {
    let deployment = format!("deployment/{NAME}");
    let mut text = String::new();
    for args in [
        vec!["logs", deployment.as_str(), "--tail=30"],
        vec!["describe", "pvc", CLAIM],
    ] {
        let out = kubectl(ctx, cluster)
            .args(["-n", NAMESPACE])
            .args(args.iter().copied())
            .any_code()
            .read_only()
            .output()
            .await;
        if let Ok(out) = out {
            text.push_str(&format!(
                "kubectl {}:\n{}\n",
                args.join(" "),
                out.combined().trim_end()
            ));
        }
    }
    text
}

async fn verify(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Skipped("checked once it is installed".into()));
    }
    let mut problems = Vec::new();
    let rollout = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "rollout", "status"])
        .arg(format!("deployment/{NAME}"))
        .arg("--timeout=300s")
        .any_code()
        .read_only()
        .output()
        .await?;
    if !rollout.success() {
        problems.push(format!(
            "deployment/{NAME} is not ready: {}",
            rollout.combined().trim()
        ));
    }

    let claim = get_json(ctx, cluster, &["-n", NAMESPACE, "get", "pvc", CLAIM]).await?;
    let class = claim["spec"]["storageClassName"]
        .as_str()
        .unwrap_or_default();
    if class != s.class {
        problems.push(format!(
            "the claim {CLAIM} is in class {class}, not {}; a claim's class can't change, \
             so move the data to a new claim or set rustfs_storage_class={class}",
            s.class
        ));
    }
    if claim["status"]["phase"] != "Bound" {
        problems.push(format!(
            "the claim {CLAIM} is {}, not Bound",
            claim["status"]["phase"].as_str().unwrap_or("unknown")
        ));
    } else if let Some(pv) = claim["spec"]["volumeName"].as_str() {
        let volume = get_json(ctx, cluster, &["get", "pv", pv]).await?;
        let driver = volume["spec"]["csi"]["driver"].as_str().unwrap_or("none");
        if driver != DRIVER && s.class == GENERIC_CLASS {
            problems.push(format!("the volume {pv} comes from {driver}, not {DRIVER}"));
        } else {
            ctx.log(&format!(
                "objects on {pv} ({}, {driver})",
                volume["spec"]["capacity"]["storage"]
                    .as_str()
                    .unwrap_or("?")
            ));
        }
    }

    let host = s.host.as_deref().unwrap_or_default();
    let cert = kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "get",
            "certificate",
            TLS_SECRET,
            "-o",
            "jsonpath={.status.conditions[?(@.type==\"Ready\")].status}",
        ])
        .any_code()
        .read_only()
        .output()
        .await?;
    if cert.stdout.trim() != "True" {
        ctx.note(&format!(
            "the certificate for {host} is not ready yet; once DNS points at the edge \
             and the {ISSUER} ClusterIssuer exists, cert-manager gets it \
             (kubectl -n {NAMESPACE} describe certificate {TLS_SECRET})"
        ));
    }

    if !problems.is_empty() {
        bail!("{}\n\n{}", problems.join("\n"), logs(ctx, cluster).await);
    }
    ctx.log(&format!("https://{host} is up"));
    ctx.note(&format!(
        "keys: kubectl -n {NAMESPACE} get secret {ROOT_SECRET} -o jsonpath='{{.data.access-key}}' \
         | base64 -d (and secret-key); console: uz forward {NAMESPACE}, then \
         http://localhost:{CONSOLE_PORT}/rustfs/console/"
    ));
    Ok(Outcome::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            host: Some("s3.example.com".into()),
            size: "10Gi".into(),
            class: GENERIC_CLASS.into(),
            dns_target: None,
            dns_zone: "example.com".into(),
            clients: Vec::new(),
            runtime_class: None,
        }
    }

    #[test]
    fn runs_on_gvisor_when_there_is_a_class() {
        let pod = |s: &Settings| {
            item(&s.manifest("10Gi"), "Deployment")["spec"]["template"]["spec"].clone()
        };
        assert!(pod(&settings()).get("runtimeClassName").is_none());
        let on = Settings {
            runtime_class: Some("gvisor-hostnet".into()),
            ..settings()
        };
        assert_eq!(pod(&on)["runtimeClassName"], "gvisor-hostnet");
    }

    fn item<'a>(list: &'a Value, kind: &str) -> &'a Value {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == kind)
            .unwrap()
    }

    #[test]
    fn keeps_the_objects_on_a_hetzner_volume() {
        let s = settings();
        let m = s.manifest(&s.size);
        let claim = item(&m, "PersistentVolumeClaim");
        assert_eq!(claim["metadata"]["name"], CLAIM);
        assert_eq!(claim["spec"]["storageClassName"], "hcloud-volumes");
        assert_eq!(claim["spec"]["resources"]["requests"]["storage"], "10Gi");
        let deployment = item(&m, "Deployment");
        assert_eq!(deployment["spec"]["strategy"]["type"], "Recreate");
        let pod = &deployment["spec"]["template"]["spec"];
        assert!(pod["volumes"].as_array().unwrap().contains(&json!(
            {"name": "data", "persistentVolumeClaim": {"claimName": CLAIM}}
        )));
        assert_eq!(pod["securityContext"]["fsGroup"], UID);
        assert_eq!(
            crate::kube::restricted_violations(pod),
            Vec::<String>::new()
        );
    }

    #[test]
    fn no_walk_over_every_object_more_than_hourly() {
        let m = settings().manifest("10Gi");
        let env = item(&m, "Deployment")["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap()
            .clone();
        let value = |name: &str| {
            env.iter()
                .find(|e| e["name"] == name)
                .map(|e| e["value"].clone())
        };
        assert_eq!(
            value("RUSTFS_TIER_FREE_VERSION_RECOVERY_ENABLED"),
            Some(json!("false"))
        );
        assert_eq!(value("RUSTFS_SCANNER_CYCLE"), Some(json!("3600")));
        assert_eq!(value("RUSTFS_SCANNER_SPEED"), Some(json!("slow")));
        assert_eq!(value("RUSTFS_SCANNER_DELAY"), Some(json!("30")));
        // ci-cache's expiry needs the scanner.
        assert_eq!(value("RUSTFS_SCANNER_ENABLED"), None);
    }

    #[test]
    fn a_claim_keeps_a_bigger_size() {
        let m = settings().manifest("20Gi");
        let claim = item(&m, "PersistentVolumeClaim");
        assert_eq!(claim["spec"]["resources"]["requests"]["storage"], "20Gi");
    }

    #[test]
    fn runs_on_hetzner_workers_only() {
        let m = settings().manifest("10Gi");
        let spec = &item(&m, "Deployment")["spec"]["template"]["spec"];
        let exprs = spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
            ["nodeSelectorTerms"][0]["matchExpressions"]
            .as_array()
            .unwrap();
        assert!(exprs.contains(&json!(
            {"key": CONTROL_PLANE, "operator": "DoesNotExist"}
        )));
        assert!(exprs.contains(&json!(
            {"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]}
        )));
    }

    #[test]
    fn serves_s3_over_https_on_the_host() {
        let m = settings().manifest("10Gi");
        let gateway = item(&m, "Gateway");
        assert_eq!(
            gateway["spec"]["listeners"][0]["hostname"],
            "s3.example.com"
        );
        assert_eq!(
            gateway["spec"]["listeners"][0]["tls"]["certificateRefs"][0]["name"],
            TLS_SECRET
        );
        let route = item(&m, "HTTPRoute");
        // Through the gate, where the Envoys present their certificate
        // (#195).
        assert_eq!(
            route["spec"]["rules"][0]["backendRefs"][0]["port"],
            mesh::PORT
        );
        assert!(
            m["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|i| i["kind"] != "Ingress")
        );
    }

    #[test]
    fn holds_no_kubernetes_api_token() {
        let m = settings().manifest("10Gi");
        assert_eq!(crate::kube::roles::tokens::workload_specs(&m).len(), 1);
        assert_eq!(
            crate::kube::roles::tokens::problems(&m),
            Vec::<String>::new()
        );
    }

    #[test]
    fn nothing_but_the_edge_obs_and_the_clients_come_in() {
        use crate::kube::roles::netpol;
        let s = Settings {
            clients: vec!["evgnomon".into()],
            ..settings()
        };
        let m = applied(&s, &Cluster::default(), "10Gi");
        assert_eq!(netpol::problems(&m, &[NAMESPACE]), Vec::<String>::new());
        let edge = netpol::find(&m, NAMESPACE, envoy_gateway::EDGE_ONLY).unwrap();
        let namespaces = |rule: &Value| -> Vec<String> {
            rule["from"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|f| {
                    f["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
                        .as_str()
                        .map(String::from)
                })
                .collect()
        };
        // The Envoys on the gate's port only (#195); the clients, by
        // address, on every port, as they run pods uz doesn't make.
        let rules = edge["spec"]["ingress"].as_array().unwrap();
        assert_eq!(namespaces(&rules[0]), [envoy_gateway::NAMESPACE]);
        assert_eq!(
            rules[0]["ports"],
            json!([{"port": mesh::PORT, "protocol": "TCP"}])
        );
        assert_eq!(namespaces(&rules[1]), ["evgnomon"]);
        assert!(rules[1].get("ports").is_none());
        // VictoriaMetrics on the gate's port only, and the gate lets it in
        // by its certificate (#191).
        let callers = netpol::find(&m, NAMESPACE, "from-the-callers").unwrap();
        assert_eq!(
            callers["spec"]["ingress"][0]["ports"],
            json!([{"port": mesh::PORT, "protocol": "TCP"}])
        );
        assert_eq!(
            callers["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"],
            obs::metrics_labels()
        );
        let gate = s.gate();
        assert_eq!(gate.doors.len(), 1);
        assert_eq!(
            gate.callers(),
            [
                "spiffe://cluster.local/ns/obs/svc/vmsingle".to_string(),
                mesh::edge_identity()
            ]
        );
        // The Envoys check the gate back, on its port, and the console
        // has no door.
        let policy = item(&m, "BackendTLSPolicy");
        assert_eq!(
            policy["spec"]["targetRefs"],
            json!([{"group": "", "kind": "Service", "name": NAME, "sectionName": mesh::PORT_NAME}])
        );
        assert!(gate.doors.iter().all(|d| d.app_port != CONSOLE_PORT));
    }
}
