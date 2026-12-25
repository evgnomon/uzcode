// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `registry`: your own private container registry on the cluster (CNCF
//! Distribution, `registry:3`).
//!
//! The images live on one Hetzner Cloud Volume from
//! [`hcloud_csi`](super::hcloud_csi), in the `hcloud-volumes` class, so the
//! registry can move to any Hetzner worker in the primary location and keep
//! them. It runs on worker nodes only, never on a control plane. Removing
//! the deployment leaves the volume; only deleting the claim deletes it.
//!
//! It answers on `https://<registry_host>` with a Let's Encrypt certificate
//! from the edge's `letsencrypt` ClusterIssuer
//! ([`envoy_gateway`](super::envoy_gateway)). The TLS ends at the Envoys
//! (an HTTPS listener and an `HTTPRoute`, with no limit on how long a
//! request takes, so a long push isn't cut off), and they reach the
//! registry through its gate only, by their certificate
//! ([`mesh`](super::mesh), #196). The registry itself listens on its pod's
//! loopback, in plain HTTP, where only the gate connects from. The WAF
//! looks at its URIs and headers, not at its bodies ([`WAF_DIRECTIVES`]).
//! While k3s's Traefik still runs, nothing serves the name: Traefik has no
//! certificate the gate lets in. With `registry_dns_target` the role
//! keeps the name a CNAME to it on Cloudflare's API; otherwise point it
//! at the workers yourself (`lib/infra/dns.sh <registry_host>`).
//!
//! Variables (`-e` or the user config):
//!
//! * `registry_host`: the name the registry answers on, e.g.
//!   `registry.example.com`. Without it the role does nothing.
//! * `registry_size`: the volume size (default: 10Gi, Hetzner's smallest).
//!   It can grow later, never shrink: a bigger volume keeps its size.
//! * `registry_storage_class`: (default: `hcloud-volumes`).
//! * `registry_user`: the login (default: `uzcode`).
//! * `registry_dns_target`, `registry_dns_zone`: as `forgejo_dns_target`
//!   and `forgejo_dns_zone` in [`forgejo`](super::forgejo).
//!
//! The registry runs on gVisor's kernel (`registry_gvisor`, see
//! [`sandbox`](super::sandbox), #236), network stack and all: it parses
//! every push and pull from the internet, and nothing but the Envoys
//! reaches it.
//!
//! The password is made once, at random, and kept in registry/registry-auth:
//! the secret is the source of truth, so changing it is editing the secret
//! and restarting the deployment. The htpasswd file is built from it on
//! every start.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::{CONTROL_PLANE, Cluster};
use crate::kube::roles::envoy_gateway::{self, ISSUER, Leftovers, Site, forget_traefik};
use crate::kube::roles::forgejo::{bytes, check_resolves, dns, volume_workers};
use crate::kube::roles::hcloud_csi::{DRIVER, GENERIC_CLASS, PROVIDER, PROVIDER_KEY};
use crate::kube::roles::{mesh, sandbox};
use crate::kube::{apply, get_json, kubectl, restricted_container, restricted_pod, unset, var};
use crate::password::{self, Charset};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::sync::Arc;

pub const NAMESPACE: &str = "registry";
/// What the edge's WAF (Coraza, see [`envoy_gateway`](super::envoy_gateway))
/// skips on the registry, before the Core Rule Set. Its bodies are image
/// layers, which are compressed bytes, and manifests in content types of
/// their own (920420), and pushes `PUT`, `PATCH` and `DELETE` (911100), so
/// no body is read; URIs, query strings and headers are checked.
pub(super) const WAF_DIRECTIVES: &[&str] = &[
    r#"SecAction "id:10500,phase:1,pass,nolog,ctl:requestBodyAccess=Off,ctl:ruleRemoveById=911100,ctl:ruleRemoveById=920420""#,
];
const NAME: &str = "registry";
const IMAGE: &str = "registry:3";
const CLAIM: &str = "registry-data";
/// The claim the registry `lib/infra/bootstrap.sh` used to install kept its
/// images on, on one node's disk.
const OLD_CLAIM: &str = "registry";
pub const AUTH_SECRET: &str = "registry-auth";
const TLS_SECRET: &str = "registry-tls";
/// Where the registry listens, on its pod's loopback: only its gate
/// connects there.
const PORT: u16 = 5000;
/// Its debug server (metrics), on the loopback too.
const DEBUG_PORT: u16 = 5001;
/// Who the registry runs as: its image has no user of its own, and
/// runs as root without one. The images it kept as root before become
/// this user's group's the first time it starts so.
const UID: u32 = 1000;

/// What the user decided, from the variables.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub host: Option<String>,
    pub size: String,
    pub class: String,
    pub user: String,
    /// The CNAME target for `host`, when the role manages its record.
    pub dns_target: Option<String>,
    pub dns_zone: String,
    /// The RuntimeClass it runs with ([`sandbox::Settings::registry_class`],
    /// #236): gVisor, or runc without one.
    pub runtime_class: Option<String>,
}

impl Settings {
    pub fn load(vars: &Vars) -> Result<Settings> {
        let name = |v: Option<String>| {
            v.map(|n| n.trim().trim_end_matches('.').to_lowercase())
                .filter(|n| !n.is_empty())
        };
        let host = name(var(vars, "registry_host")?);
        let dns_target = name(var(vars, "registry_dns_target")?);
        if dns_target.is_some() && dns_target == host {
            bail!("registry_dns_target can't be registry_host itself");
        }
        let dns_zone = name(var(vars, "registry_dns_zone")?).unwrap_or_else(|| {
            let host = host.as_deref().unwrap_or_default();
            host.split_once('.')
                .map_or(host, |(_, zone)| zone)
                .to_string()
        });
        Ok(Settings {
            host,
            size: var(vars, "registry_size")?.unwrap_or_else(|| "10Gi".into()),
            class: var(vars, "registry_storage_class")?.unwrap_or_else(|| GENERIC_CLASS.into()),
            user: var(vars, "registry_user")?.unwrap_or_else(|| "uzcode".into()),
            dns_target,
            dns_zone,
            runtime_class: None,
        })
    }

    /// Everything the registry is, as one kubectl `List`, with the claim at
    /// `size`.
    pub fn manifest(&self, size: &str) -> Value {
        let host = self.host.as_deref().unwrap_or_default();
        let meta = |name: &str| json!({"name": name, "namespace": NAMESPACE});
        let secret = |key: &str| json!({"secretKeyRef": {"name": AUTH_SECRET, "key": key}});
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
                        "securityContext": restricted_pod(UID),
                        // The registry never calls the Kubernetes API.
                        "automountServiceAccountToken": false,
                        "initContainers": [{
                            "name": "htpasswd",
                            "image": "httpd:2.4-alpine",
                            "securityContext": restricted_container(),
                            "command": ["sh", "-c",
                                "printf '%s' \"$PASSWORD\" | htpasswd -iBc /auth/htpasswd \"$USERNAME\""],
                            "env": [
                                {"name": "USERNAME", "valueFrom": secret("username")},
                                {"name": "PASSWORD", "valueFrom": secret("password")},
                            ],
                            "volumeMounts": [{"name": "auth", "mountPath": "/auth"}],
                        }],
                        "containers": [{
                            "name": NAME,
                            "image": IMAGE,
                            "securityContext": restricted_container(),
                            "env": [
                                {"name": "REGISTRY_AUTH", "value": "htpasswd"},
                                {"name": "REGISTRY_AUTH_HTPASSWD_REALM", "value": NAME},
                                {"name": "REGISTRY_AUTH_HTPASSWD_PATH", "value": "/auth/htpasswd"},
                                {"name": "REGISTRY_STORAGE_DELETE_ENABLED", "value": "true"},
                                {"name": "REGISTRY_HTTP_RELATIVEURLS", "value": "true"},
                                {"name": "REGISTRY_HTTP_SECRET", "valueFrom": secret("http-secret")},
                                // Plain HTTP on the loopback: the TLS ends
                                // at the Envoys and at the gate, which
                                // connects from there.
                                {"name": "REGISTRY_HTTP_ADDR", "value": format!("127.0.0.1:{PORT}")},
                                {"name": "REGISTRY_HTTP_DEBUG_ADDR", "value": format!("127.0.0.1:{DEBUG_PORT}")},
                            ],
                            "volumeMounts": [
                                {"name": "auth", "mountPath": "/auth", "readOnly": true},
                                {"name": "data", "mountPath": "/var/lib/registry"},
                            ],
                            // The kubelet's probes come from outside the
                            // pod's loopback.
                            "readinessProbe": {"exec": {"command": [
                                "wget", "-q", "-O", "/dev/null", format!("http://127.0.0.1:{PORT}/"),
                            ]}},
                            "resources": {
                                "requests": {"cpu": "50m", "memory": "64Mi"},
                                "limits": {"memory": "512Mi"},
                            },
                        }],
                        "volumes": [
                            {"name": "auth", "emptyDir": {"medium": "Memory"}},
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
        // The gate's port alone: the registry's own isn't on the pod's
        // address.
        let service = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta(NAME),
            "spec": {
                "selector": {"app": NAME},
                "ports": [gate.service_port()],
            },
        });
        let certificate = json!({
            "apiVersion": "cert-manager.io/v1",
            "kind": "Certificate",
            "metadata": meta(TLS_SECRET),
            "spec": {
                "secretName": TLS_SECRET,
                "dnsNames": [host],
                "issuerRef": {"name": ISSUER, "kind": "ClusterIssuer"},
            },
        });
        let mut site = self.site().objects();
        for o in &mut site {
            // The registry's certificate is the Certificate above, from
            // before its TLS ended at the Envoys: the Gateway doesn't ask
            // cert-manager for another one in the same Secret.
            if o["kind"] == "Gateway"
                && let Some(a) = o["metadata"]["annotations"].as_object_mut()
            {
                a.remove("cert-manager.io/cluster-issuer");
            }
        }
        let mut items = vec![claim, deployment, service, certificate];
        items.extend(site);
        items.extend(gate.objects());
        json!({"apiVersion": "v1", "kind": "List", "items": items})
    }

    /// The registry's gate: the Envoys, by their certificate, and no one
    /// else, onto the registry's loopback port.
    pub fn gate(&self) -> mesh::Gate<'static> {
        mesh::Gate::behind_the_edge(NAMESPACE, NAME, PORT)
    }

    /// Where the registry answers on the edge: through its gate.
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
}

pub fn tasks(
    plan: &mut Plan,
    cluster: &Arc<Cluster>,
    vars: &Vars,
    runtime_class: Option<String>,
) -> Result<()> {
    let settings = Arc::new(Settings {
        runtime_class,
        ..Settings::load(vars)?
    });
    let start = plan.tasks().len();

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "registry/report",
            "Plan the registry: its name, volume and login",
        )
        .tags(&["registry"])
        .run(move |ctx| async move { report(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    let namespace = super::tokens::namespace_without_token(super::sandbox::label(
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": NAMESPACE},
        }),
        settings.runtime_class.as_deref(),
    ))
    .to_string();
    plan.add(
        Task::new("registry/namespace", "Create the registry namespace")
            .tags(&["registry"])
            .after(["registry/report"])
            .run(move |ctx| async move { apply(&ctx, &c, &namespace).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new("registry/auth", "Keep the login in registry/registry-auth")
            .tags(&["registry"])
            .after(["registry/namespace"])
            .run(move |ctx| async move { auth(&ctx, &c, &s).await }),
    );

    let s = settings.clone();
    plan.add(
        Task::new(
            "registry/dns",
            "Point the name at the workers on Cloudflare",
        )
        .tags(&["registry", "dns"])
        .after(["registry/report"])
        .when(
            settings.dns_target.is_some(),
            "registry_dns_target is not set; the name is yours to point at the workers",
        )
        .run(move |ctx| async move {
            let host = s.host.as_deref().unwrap_or_default();
            let target = s.dns_target.as_deref().unwrap_or_default();
            dns(&ctx, host, target, &s.dns_zone).await
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new("registry/install", "Run the registry on its Hetzner Volume")
            .tags(&["registry"])
            .after([
                "registry/auth",
                // cert-manager asks Let's Encrypt as soon as the Certificate
                // is there, so the name has to resolve by then.
                "registry/dns",
                // Its volume needs the driver and the storage class.
                "hcloud_csi/storage-classes",
                // Its Gateway needs the class.
                envoy_gateway::READY,
                // The gate's certificate comes from the mesh's CA.
                "mesh/ca",
                // Its kernel's RuntimeClass.
                sandbox::READY,
            ])
            .run(move |ctx| async move { install(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "registry/traefik",
            "Delete what Traefik served the registry with",
        )
        .tags(&["registry"])
        .after(["registry/install"])
        .when(
            !cluster.traefik(),
            "Traefik still runs; the registry answers through the Envoys once it is off",
        )
        .run(move |ctx| async move {
            let left = Leftovers {
                namespace: NAMESPACE,
                traefik: &[("ingressroutetcp.traefik.io", NAME)],
                ..Leftovers::default()
            };
            forget_traefik(&ctx, &c, &left).await
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "registry/verify",
            "Check the registry runs on its Hetzner Volume and has its certificate",
        )
        .tags(&["registry"])
        .after(["registry/install", "registry/traefik"])
        .run(move |ctx| async move { verify(&ctx, &c, &s).await }),
    );

    plan.gate(
        start,
        settings.host.is_some(),
        &unset(cluster, "registry_host", "registry.example.com"),
    );
    Ok(())
}

async fn report(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let host = s.host.clone().unwrap_or_default();
    ctx.note(&format!(
        "https://{host}, {} on {} (claim {NAMESPACE}/{CLAIM}), login {}",
        s.size, s.class, s.user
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
            "the registry runs on Hetzner Cloud workers only, and there is none{place}: \
             add a worker there, or pick a class in a location that has one \
             (registry_storage_class)"
        )),
        1 => ctx.note(&format!(
            "warning: {} is the only worker{place}: if it goes down, the registry waits \
             for it, since its volume never leaves that location",
            usable[0]
        )),
        _ => ctx.note(&format!(
            "runs on the workers{place}: {}",
            usable.join(", ")
        )),
    }

    if let Some(old) = old_claim(cluster) {
        ctx.note(&format!(
            "the registry lib/infra/bootstrap.sh used to install kept its images on {NAMESPACE}/{OLD_CLAIM} \
             ({}); this one starts empty on {CLAIM}, so push your images again",
            old.class
        ));
    }

    // registry/dns sees to the name when it manages the record.
    if s.dns_target.is_none() {
        check_resolves(ctx, cluster, &host).await?;
    }

    if problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!("fix these first:\n- {}", problems.join("\n- "))
}

/// The claim of the registry this role replaces, while it is still there.
fn old_claim(cluster: &Cluster) -> Option<&crate::kube::cluster::Claim> {
    cluster
        .claims
        .iter()
        .find(|c| c.namespace == NAMESPACE && c.name == OLD_CLAIM)
}

async fn auth(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "secret", AUTH_SECRET, "-o", "name"])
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
    // `create`, not `apply`: apply would keep a copy of the password in the
    // last-applied annotation.
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": AUTH_SECRET, "namespace": NAMESPACE},
        "stringData": {
            "username": s.user,
            "password": random(32)?,
            "http-secret": random(64)?,
        },
    });
    kubectl(ctx, cluster)
        .args(["create", "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// What `install` applies on `cluster`: the registry, and the namespace
/// kept to the Envoys, on the gate's port, once the edge is Envoy's.
fn applied(s: &Settings, cluster: &Cluster, size: &str) -> Value {
    envoy_gateway::guarded_gated(s.manifest(size), cluster, NAMESPACE, &[])
}

/// The `TLSRoute` the registry's TLS passed through the Envoys with,
/// before it ended there (#196): the Gateway's listener it went by is
/// gone, so it routes nothing.
async fn forget_passthrough(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "tlsroute", NAME])
        .args(["-o", "name", "--ignore-not-found"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if !found.success() || found.stdout.trim().is_empty() {
        return Ok(Outcome::Ok);
    }
    ctx.log(&format!(
        "removing {NAMESPACE}/tlsroute/{NAME}: the TLS ends at the Envoys now"
    ));
    if !ctx.check() {
        kubectl(ctx, cluster)
            .args([
                "-n",
                NAMESPACE,
                "delete",
                "tlsroute",
                NAME,
                "--ignore-not-found",
            ])
            .output()
            .await?;
    }
    Ok(Outcome::Changed)
}

async fn install(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    // A claim can't shrink: one bigger than registry_size keeps its size.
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
            "{CLAIM} keeps its {current}: a volume grows, never shrinks, so registry_size={} \
             only applies to a new one",
            s.size
        ));
        current
    } else {
        &s.size
    };
    let mut outcome = forget_ingress(ctx, cluster).await?;
    let manifest = applied(s, cluster, size);
    if apply(ctx, cluster, &manifest.to_string()).await? == Outcome::Changed {
        outcome = Outcome::Changed;
    }
    if forget_passthrough(ctx, cluster).await? == Outcome::Changed {
        outcome = Outcome::Changed;
    }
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

/// Delete the Ingress and redirect the registry had before Traefik passed its
/// TLS through. The Ingress owns the Certificate cert-manager made for it, so
/// it goes in the foreground: `apply` then makes the Certificate anew, from
/// the secret that is still there.
async fn forget_ingress(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let left = Leftovers {
        namespace: NAMESPACE,
        ingresses: &[NAME],
        traefik: &[("middleware.traefik.io", envoy_gateway::TRAEFIK_REDIRECT)],
        gateways: &[],
    };
    forget_traefik(ctx, cluster, &left).await
}

/// The tail of the registry's logs and the claim's events, for a failure
/// message.
async fn logs(ctx: &Ctx, cluster: &Cluster) -> String {
    let deployment = format!("deployment/{NAME}");
    let mut text = String::new();
    for args in [
        vec!["logs", deployment.as_str(), "--all-containers", "--tail=30"],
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
             so move the data to a new claim or set registry_storage_class={class}",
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
                "images on {pv} ({}, {driver})",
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
            "the certificate for {host} is not ready yet; once DNS points at the workers \
             and the {ISSUER} ClusterIssuer exists, cert-manager gets it \
             (kubectl -n {NAMESPACE} describe certificate {TLS_SECRET})"
        ));
    } else if let Some(problem) = answers(host).await {
        problems.push(problem);
    }

    if !problems.is_empty() {
        bail!("{}\n\n{}", problems.join("\n"), logs(ctx, cluster).await);
    }
    ctx.log(&format!("https://{host} is up"));
    ctx.note(&format!(
        "log in: kubectl -n {NAMESPACE} get secret {AUTH_SECRET} -o jsonpath='{{.data.password}}' \
         | base64 -d | docker login {host} -u {} --password-stdin",
        s.user
    ));
    if old_claim(cluster).is_some() {
        ctx.note(&format!(
            "once your images are pushed again, free the old one's disk: \
             kubectl -n {NAMESPACE} delete pvc {OLD_CLAIM}"
        ));
    }
    Ok(Outcome::Ok)
}

/// Whether the registry answers on `host` the way it answers anyone who
/// hasn't logged in, a 401 asking for one: the whole way through the
/// Envoys, its gate and to the registry. What's wrong, if it doesn't.
async fn answers(host: &str) -> Option<String> {
    let url = format!("https://{host}/v2/");
    let response = crate::kube::cloudflare::client()
        .get(&url)
        .timeout(std::time::Duration::from_secs(20))
        .send()
        .await;
    match response {
        Ok(r) if r.status() == reqwest::StatusCode::UNAUTHORIZED => None,
        Ok(r) => Some(format!(
            "{url} answers {}, not 401: the Envoys don't reach the registry through its gate \
             (kubectl -n {NAMESPACE} logs deployment/{NAME} -c mesh-gate)",
            r.status()
        )),
        Err(err) => Some(format!("{url} doesn't answer: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            host: Some("registry.example.com".into()),
            size: "10Gi".into(),
            class: GENERIC_CLASS.into(),
            user: "uzcode".into(),
            dns_target: None,
            dns_zone: "example.com".into(),
            runtime_class: None,
        }
    }

    #[test]
    fn the_registry_runs_on_gvisor_when_there_is_a_class() {
        let spec = |s: &Settings| {
            item(&s.manifest("10Gi"), "Deployment")["spec"]["template"]["spec"].clone()
        };
        assert!(spec(&settings()).get("runtimeClassName").is_none());
        let on = Settings {
            runtime_class: Some("gvisor".into()),
            ..settings()
        };
        assert_eq!(spec(&on)["runtimeClassName"], "gvisor");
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
    fn keeps_the_images_on_a_hetzner_volume() {
        let s = settings();
        let m = s.manifest(&s.size);
        let claim = item(&m, "PersistentVolumeClaim");
        assert_eq!(claim["metadata"]["name"], CLAIM);
        assert_eq!(claim["spec"]["storageClassName"], "hcloud-volumes");
        assert_eq!(claim["spec"]["resources"]["requests"]["storage"], "10Gi");
        let deployment = item(&m, "Deployment");
        assert_eq!(deployment["spec"]["strategy"]["type"], "Recreate");
        let volumes = &deployment["spec"]["template"]["spec"]["volumes"];
        assert!(volumes.as_array().unwrap().contains(&json!(
            {"name": "data", "persistentVolumeClaim": {"claimName": CLAIM}}
        )));
    }

    #[test]
    fn runs_under_restricted_pod_security() {
        let m = settings().manifest("10Gi");
        let pods = crate::kube::pod_specs(&m);
        assert_eq!(pods.len(), 1);
        for (name, pod) in pods {
            assert_eq!(
                crate::kube::restricted_violations(pod),
                Vec::<String>::new(),
                "{name}"
            );
        }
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
    fn the_tls_ends_at_the_envoys_and_goes_on_to_the_gate() {
        let m = settings().manifest("10Gi");
        let items = m["items"].as_array().unwrap();
        assert!(!items.iter().any(|i| i["kind"] == "TLSRoute"));
        // An HTTPS listener with the registry's certificate, which stays
        // its own Certificate's.
        let gateway = item(&m, "Gateway");
        let listener = &gateway["spec"]["listeners"][0];
        assert_eq!(listener["hostname"], "registry.example.com");
        assert_eq!(listener["protocol"], "HTTPS");
        assert_eq!(listener["tls"]["certificateRefs"][0]["name"], TLS_SECRET);
        assert!(
            gateway["metadata"]["annotations"]
                .get("cert-manager.io/cluster-issuer")
                .is_none()
        );
        let certs: Vec<&Value> = items
            .iter()
            .filter(|i| i["kind"] == "Certificate" && i["spec"]["secretName"] == TLS_SECRET)
            .collect();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0]["spec"]["dnsNames"][0], "registry.example.com");
        assert_eq!(certs[0]["spec"]["issuerRef"]["name"], ISSUER);
        // The route goes to the gate, with no limit on a long push, and the
        // Envoys check the gate back.
        let route = items
            .iter()
            .find(|i| i["kind"] == "HTTPRoute" && i["metadata"]["name"] == NAME)
            .unwrap();
        let rule = &route["spec"]["rules"][0];
        assert_eq!(
            rule["backendRefs"][0],
            json!({"name": NAME, "port": mesh::PORT})
        );
        assert_eq!(rule["timeouts"]["request"], "0s");
        let policy = item(&m, "BackendTLSPolicy");
        assert_eq!(policy["spec"]["targetRefs"][0]["name"], NAME);
        // The Service has the gate's port alone, and the registry listens
        // on the loopback, in plain HTTP.
        let service = item(&m, "Service");
        assert_eq!(
            service["spec"]["ports"],
            json!([settings().gate().service_port()])
        );
        let spec = &item(&m, "Deployment")["spec"]["template"]["spec"];
        assert_eq!(spec["initContainers"][1]["name"], "mesh-gate");
        let env = spec["containers"][0]["env"].as_array().unwrap();
        assert!(env.contains(&json!({"name": "REGISTRY_HTTP_ADDR", "value": "127.0.0.1:5000"})));
        assert!(
            !env.iter()
                .any(|e| e["name"] == "REGISTRY_HTTP_TLS_CERTIFICATE")
        );
        assert_eq!(settings().gate().callers(), [mesh::edge_identity()]);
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
    fn nothing_but_the_edge_comes_in() {
        use crate::kube::roles::netpol;
        let m = applied(&settings(), &Cluster::default(), "10Gi");
        assert_eq!(netpol::problems(&m, &[NAMESPACE]), Vec::<String>::new());
        let edge = netpol::find(&m, NAMESPACE, envoy_gateway::EDGE_ONLY).unwrap();
        // The Envoys on the gate's port only.
        assert_eq!(
            edge["spec"]["ingress"][0]["ports"],
            json!([{"port": mesh::PORT, "protocol": "TCP"}])
        );
    }
}
