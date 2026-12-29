// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `clusterlean`: clusterlean.com, the front door of everything Clusterlean
//! makes (ADR-0003, #172): a page per product, starting with uzcode, and
//! the contact form. Sign up, log in, membership and paying are IAM's pages
//! ([`iam`](super::iam)), which wear the same look and link back here.
//!
//! The site is its own small Node server (the `clusterlean-web` image, from
//! git.clusterlean.com/evgnomon/clusterlean.com, whose `make deploy` builds
//! and pushes it and points the Deployment at it). This role runs it: the
//! Deployment `web` in the `clusterlean` namespace, two copies on two nodes
//! with a PDB, through the edge ([`envoy_gateway`](super::envoy_gateway))
//! with Let's Encrypt certificates and the WAF, the `www.` name sent to the
//! apex, and the names on the cluster's own name servers
//! ([`dns`](super::dns)). The namespace takes connections from the Envoys
//! only (ADR-0001), and those through the site's gate, by the Envoys'
//! certificate ([`mesh`](super::mesh), #10). The site runs on gVisor's
//! kernel, network stack and all (`clusterlean_gvisor`, see
//! [`sandbox`](super::sandbox), #240): it parses the internet's requests
//! and the contact form's messages, and nothing port-forwards to it.
//!
//! Variables (`-e` or the user config):
//!
//! * `clusterlean_host`: the name the site answers on, e.g.
//!   `clusterlean.com`. Without it the role does nothing.
//! * `clusterlean_image`: (default: `<registry_host>/clusterlean-web:latest`
//!   when the cluster has [`registry`](super::registry), else
//!   `ghcr.io/evgnomon/clusterlean-web:latest`). A rollout by the site's
//!   `make deploy` pins a tag; the role leaves a running Deployment's image
//!   as it is, so a sync doesn't roll the site back.
//! * `clusterlean_replicas`: (default: 2).
//! * `clusterlean_moved`: names sent to `clusterlean_host` (default:
//!   `[www.<clusterlean_host>]`).
//! * `clusterlean_dns`: `true` keeps the host and the moved names pointing
//!   at the edge on the cluster's name servers (`uz dns`): A records to
//!   the ingress Floating IPs, as uzcode.ai's and the forge's are. The
//!   zone has to be there already (`uz dns zone add`). Off by default.
//! * `clusterlean_contact_to`: where the contact form's messages go
//!   (default: `hello@<clusterlean_host>`).
//! * `clusterlean_smtp_host`, `clusterlean_smtp_port`,
//!   `clusterlean_smtp_user`: the mail account the form sends from
//!   (defaults: the cluster's own mail server, its certificate checked for
//!   `mail_host`, else `mail.clusterlean.net`; 465;
//!   `no-reply@<the mail host's zone>`). Its password is the `password` of
//!   clusterlean/smtp, which the site's `make smtp` makes with the account.
//!   The cluster's own mail server is reached through the mesh (#191): the
//!   form sends to 127.0.0.1:465 in its own pod, where the site's caller
//!   gate ([`mesh::Caller`]) takes it to Stalwart's gate by the site's
//!   certificate. `clusterlean_smtp_port` then can only be 465, and the
//!   form's own TLS to Stalwart still checks Stalwart's name.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::dns::{self, names, pdns::RRset};
use crate::kube::cluster::{CONTROL_PLANE, Cluster};
use crate::kube::roles::console::{registry_login, secret_field};
use crate::kube::roles::envoy_gateway::{self, ISSUER, Site};
use crate::kube::roles::forgejo::check_resolves;
use crate::kube::roles::{ha, mail, mesh, sandbox};
use crate::kube::{apply, get_json, kubectl, restricted_container, restricted_pod, unset, var};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

pub(super) const NAMESPACE: &str = "clusterlean";
const NAME: &str = "web";
const CONTAINER_PORT: u16 = 8080;
/// `node`, as the image runs.
const UID: u32 = 1000;
const PULL_SECRET: &str = "registry";
const TLS_SECRET: &str = "clusterlean-com-tls";
const SMTP_SECRET: &str = "smtp";
/// What the site's old manifest (k8s/clusterlean.yaml) had that this role
/// does otherwise: its own www redirect and the settings' ConfigMap.
const STALE: &[&str] = &["httproute/www-to-apex", "configmap/web"];
/// A short TTL, so a move of the edge lands soon.
const TTL: u32 = 300;

/// What the user decided, from the variables.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub host: Option<String>,
    pub image: String,
    pub registry: Option<String>,
    pub replicas: u32,
    pub moved: Vec<String>,
    pub dns: bool,
    pub contact_to: String,
    pub smtp_host: String,
    pub smtp_tls_name: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    /// The form sends through the site's caller gate to the cluster's own
    /// Stalwart ([`caller`]), not to `smtp_host` itself.
    pub smtp_gated: bool,
    /// The RuntimeClass the site runs with
    /// ([`sandbox::Settings::clusterlean_class`], #240): gVisor, or runc
    /// without one.
    pub runtime_class: Option<String>,
}

fn labels() -> Value {
    json!({"app.kubernetes.io/name": NAME})
}

/// The site's caller gate: the contact form reaches Stalwart's
/// submissions on its own pod's 127.0.0.1:465, by the site's certificate
/// (#191).
pub fn caller() -> mesh::Caller<'static> {
    mesh::Caller {
        namespace: NAMESPACE,
        name: NAME,
        callees: vec![mesh::Callee {
            namespace: mail::NAMESPACE,
            name: mail::NAME,
            local_port: mail::SUBMISSIONS_PORT,
        }],
    }
}

impl Settings {
    pub fn load(vars: &Vars) -> Result<Settings> {
        let name = |v: Option<String>| {
            v.map(|n| n.trim().trim_end_matches('.').to_lowercase())
                .filter(|n| !n.is_empty())
        };
        let host = name(var(vars, "clusterlean_host")?);
        let moved: Vec<String> = match var::<Vec<String>>(vars, "clusterlean_moved")? {
            Some(moved) => moved.into_iter().filter_map(|m| name(Some(m))).collect(),
            None => host.iter().map(|h| format!("www.{h}")).collect(),
        };
        if host.as_ref().is_some_and(|h| moved.contains(h)) {
            bail!("clusterlean_moved can't have clusterlean_host itself");
        }
        let replicas = var(vars, "clusterlean_replicas")?.unwrap_or(2);
        if replicas == 0 {
            bail!("clusterlean_replicas has to be at least 1");
        }
        let registry = name(var(vars, "registry_host")?);
        let image = var(vars, "clusterlean_image")?.unwrap_or_else(|| match &registry {
            Some(registry) => format!("{registry}/clusterlean-web:latest"),
            None => "ghcr.io/evgnomon/clusterlean-web:latest".into(),
        });
        let mail_host =
            name(var(vars, "mail_host")?).unwrap_or_else(|| "mail.clusterlean.net".into());
        let mail_zone = mail_host
            .split_once('.')
            .map_or(mail_host.as_str(), |(_, zone)| zone)
            .to_string();
        let host_or = host.clone().unwrap_or_else(|| "clusterlean.com".into());
        let smtp_host = name(var(vars, "clusterlean_smtp_host")?);
        let smtp_gated = smtp_host.is_none();
        let smtp_port = var(vars, "clusterlean_smtp_port")?;
        if smtp_gated && smtp_port.is_some_and(|p: u16| p != mail::SUBMISSIONS_PORT) {
            bail!(
                "clusterlean_smtp_port goes with clusterlean_smtp_host: the cluster's own mail \
                 server takes the form on {} through its gate",
                mail::SUBMISSIONS_PORT
            );
        }
        Ok(Settings {
            image,
            registry,
            replicas,
            moved,
            dns: var(vars, "clusterlean_dns")?.unwrap_or(false),
            contact_to: name(var(vars, "clusterlean_contact_to")?)
                .unwrap_or_else(|| format!("hello@{host_or}")),
            // The caller gate's end, in the site's own pod.
            smtp_host: smtp_host.unwrap_or_else(|| "127.0.0.1".into()),
            smtp_tls_name: mail_host,
            smtp_port: smtp_port.unwrap_or(mail::SUBMISSIONS_PORT),
            smtp_gated,
            smtp_user: name(var(vars, "clusterlean_smtp_user")?)
                .unwrap_or_else(|| format!("no-reply@{mail_zone}")),
            host,
            runtime_class: None,
        })
    }

    fn host(&self) -> &str {
        self.host.as_deref().unwrap_or_default()
    }

    /// The cluster's registry, when the image comes from it.
    pub fn pull_registry(&self) -> Option<&str> {
        self.registry
            .as_deref()
            .filter(|r| self.image.starts_with(&format!("{r}/")))
    }

    /// The site's gate: the Envoys, by their certificate, and no one else.
    pub fn gate(&self) -> mesh::Gate<'static> {
        mesh::Gate::behind_the_edge(NAMESPACE, NAME, CONTAINER_PORT)
    }

    /// Where the site answers on the edge.
    pub fn site(&self) -> Site<'_> {
        Site {
            namespace: NAMESPACE,
            name: NAME,
            host: self.host(),
            tls_secret: TLS_SECRET,
            service: NAME,
            port: mesh::PORT,
            also: &[],
            moved: &self.moved,
            staff: envoy_gateway::Staff::default(),
        }
    }

    /// Everything the site is, as one kubectl `List`, its Deployment at
    /// `image`.
    pub fn manifest(&self, image: &str) -> Value {
        let mut web = self.deployment(image);
        if self.pull_registry().is_some() {
            web["spec"]["template"]["spec"]["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
        }
        sandbox::put_on(
            &mut web["spec"]["template"]["spec"],
            self.runtime_class.as_deref(),
        );
        let gate = self.gate();
        gate.add_to(&mut web);
        let caller = self.smtp_gated.then(caller);
        if let Some(caller) = &caller {
            caller.add_to(&mut web);
        }
        let service = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": NAME, "namespace": NAMESPACE},
            "spec": {
                "selector": labels(),
                // The gate only: the app's own port takes nothing from the
                // edge.
                "ports": [gate.service_port()],
            },
        });
        let items = [
            vec![web, service, ha::pdb(NAME, NAMESPACE, &labels())],
            gate.objects(),
            caller.map(|c| c.objects()).unwrap_or_default(),
            self.site().objects(),
        ]
        .concat();
        json!({"apiVersion": "v1", "kind": "List", "items": items})
    }

    fn deployment(&self, image: &str) -> Value {
        let value = |name: &str, value: String| json!({"name": name, "value": value});
        let env = vec![
            value("SMTP_HOST", self.smtp_host.clone()),
            value("SMTP_PORT", self.smtp_port.to_string()),
            value("SMTP_TLS_SERVERNAME", self.smtp_tls_name.clone()),
            value("SMTP_USER", self.smtp_user.clone()),
            value("SMTP_FROM", self.smtp_user.clone()),
            value("CONTACT_TO", self.contact_to.clone()),
            json!({"name": "SMTP_PASSWORD", "valueFrom": {"secretKeyRef": {
                "name": SMTP_SECRET, "key": "password",
            }}}),
        ];
        let mut sc = restricted_container();
        sc["readOnlyRootFilesystem"] = json!(true);
        let mut pod_labels = labels();
        pod_labels["app.kubernetes.io/part-of"] = json!(NAMESPACE);
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": NAME, "namespace": NAMESPACE, "labels": pod_labels},
            "spec": {
                "replicas": self.replicas,
                // The site's old manifest made it with this selector, which
                // can't change.
                "selector": {"matchLabels": labels()},
                "template": {
                    "metadata": {"labels": pod_labels},
                    "spec": {
                        "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                            "nodeSelectorTerms": [{"matchExpressions": [
                                {"key": CONTROL_PLANE, "operator": "DoesNotExist"},
                            ]}]
                        }}},
                        "topologySpreadConstraints": ha::spread(&labels()),
                        "securityContext": restricted_pod(UID),
                        "automountServiceAccountToken": false,
                        "containers": [{
                            "name": NAME,
                            "image": image,
                            "imagePullPolicy": if image.ends_with(":latest") { "Always" } else { "IfNotPresent" },
                            "ports": [{"name": "http", "containerPort": CONTAINER_PORT}],
                            "env": env,
                            "readinessProbe": {"httpGet": {"path": "/healthz", "port": "http"}, "periodSeconds": 5},
                            "livenessProbe": {"httpGet": {"path": "/healthz", "port": "http"}, "periodSeconds": 20},
                            "resources": {
                                "requests": {"cpu": "10m", "memory": "48Mi"},
                                "limits": {"memory": "160Mi"},
                            },
                            "securityContext": sc,
                        }],
                    },
                },
            },
        })
    }

    /// Every name the site answers on, the moved ones too.
    fn names(&self) -> Vec<&str> {
        std::iter::once(self.host())
            .chain(self.moved.iter().map(String::as_str))
            .collect()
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
        Task::new(
            "clusterlean/report",
            "Plan clusterlean.com: its names and image",
        )
        .tags(&["clusterlean"])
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
        Task::new("clusterlean/namespace", "Create the clusterlean namespace")
            .tags(&["clusterlean"])
            .after(["clusterlean/report"])
            .run(move |ctx| async move { apply(&ctx, &c, &namespace).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "clusterlean/pull-secret",
            "Keep the login to the cluster's registry in clusterlean/registry",
        )
        .tags(&["clusterlean"])
        .after(["clusterlean/namespace"])
        .when(
            settings.pull_registry().is_some(),
            "the image is not on registry_host; it is pulled without a login",
        )
        .run(move |ctx| async move {
            let Some(registry) = s.pull_registry() else {
                return Ok(Outcome::Ok);
            };
            registry_login(&ctx, &c, NAMESPACE, PULL_SECRET, registry).await
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "clusterlean/dns",
            "Point clusterlean.com's names at the edge on the cluster's name servers",
        )
        .tags(&["clusterlean", "dns"])
        .after(["clusterlean/report"])
        .when(
            settings.dns,
            "clusterlean_dns is not set; the names are yours to point at the edge",
        )
        .run(move |ctx| async move { keep_dns(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "clusterlean/install",
            "Run clusterlean.com, two copies on two nodes, behind the edge",
        )
        .tags(&["clusterlean"])
        .after([
            "clusterlean/pull-secret",
            // cert-manager asks Let's Encrypt as soon as the Gateway is
            // there, so the names have to resolve by then.
            "clusterlean/dns",
            envoy_gateway::READY,
            // Its kernel's RuntimeClass.
            sandbox::READY,
            // The gate's certificate comes from the mesh's CA.
            "mesh/ca",
        ])
        .run(move |ctx| async move { install(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "clusterlean/tidy",
            "Remove what the site's old manifest made and this role does otherwise",
        )
        .tags(&["clusterlean"])
        .after(["clusterlean/install"])
        .run(move |ctx| async move { tidy(&ctx, &c).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "clusterlean/verify",
            "Check clusterlean.com runs, has its certificates and answers",
        )
        .tags(&["clusterlean"])
        .after(["clusterlean/install"])
        .run(move |ctx| async move { verify(&ctx, &c, &s).await }),
    );

    plan.gate(
        start,
        settings.host.is_some(),
        &unset(cluster, "clusterlean_host", "clusterlean.com"),
    );
    Ok(())
}

async fn report(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    ctx.note(&format!(
        "https://{}: {} x{}{}",
        s.host(),
        s.image,
        s.replicas,
        if s.moved.is_empty() {
            String::new()
        } else {
            format!(", {} sent there", s.moved.join(", "))
        }
    ));
    let through = if s.smtp_gated {
        format!(
            "the cluster's Stalwart ({}), through its gate by the site's certificate",
            s.smtp_tls_name
        )
    } else {
        format!("{}:{}", s.smtp_host, s.smtp_port)
    };
    ctx.note(&format!(
        "the contact form mails {} from {} through {through}",
        s.contact_to, s.smtp_user
    ));
    if !s.dns {
        for host in s.names() {
            check_resolves(ctx, cluster, host).await?;
        }
    }
    Ok(Outcome::Ok)
}

/// The image the Deployment runs now, if there is one: the site's own
/// `make deploy` pins a tag, which a sync keeps.
async fn running_image(ctx: &Ctx, cluster: &Cluster) -> Option<String> {
    let web = get_json(ctx, cluster, &["-n", NAMESPACE, "get", "deployment", NAME])
        .await
        .ok()?;
    web["spec"]["template"]["spec"]["containers"][0]["image"]
        .as_str()
        .map(str::to_string)
}

/// What `install` applies on `cluster`: the site, and the namespace kept
/// to the edge once the edge is Envoy's.
fn applied(s: &Settings, cluster: &Cluster, image: &str) -> Value {
    let manifest = envoy_gateway::with_traefik(s.manifest(image), cluster, &[s.site()]);
    envoy_gateway::guarded_gated(manifest, cluster, NAMESPACE, &[])
}

async fn install(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let image = running_image(ctx, cluster)
        .await
        .unwrap_or_else(|| s.image.clone());
    let outcome = apply(ctx, cluster, &applied(s, cluster, &image).to_string()).await?;
    if ctx.check() || outcome == Outcome::Ok {
        return Ok(outcome);
    }
    let rollout = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "rollout", "status"])
        .arg(format!("deployment/{NAME}"))
        .arg("--timeout=300s")
        .any_code()
        .output()
        .await?;
    if !rollout.success() {
        bail!(
            "deployment/{NAME} isn't ready: {}\n(kubectl -n {NAMESPACE} logs deployment/{NAME})",
            rollout.combined().trim()
        );
    }
    Ok(outcome)
}

async fn tidy(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let mut outcome = Outcome::Ok;
    for what in STALE {
        let there = kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "get", what, "-o", "name"])
            .any_code()
            .read_only()
            .output()
            .await?;
        if !there.success() {
            continue;
        }
        outcome = Outcome::Changed;
        if ctx.check() {
            continue;
        }
        kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "delete", what, "--ignore-not-found"])
            .output()
            .await?;
        ctx.log(&format!("removed {NAMESPACE}/{what}"));
    }
    Ok(outcome)
}

/// The RRsets each name should have: A (and AAAA) to the edge.
fn wanted_records(
    zone: &str,
    hosts: &[&str],
    targets: &[IpAddr],
) -> BTreeMap<(String, String), RRset> {
    let mut wanted = BTreeMap::new();
    for (kind, v4) in [("A", true), ("AAAA", false)] {
        let mut records: Vec<String> = targets
            .iter()
            .filter(|ip| ip.is_ipv4() == v4)
            .map(IpAddr::to_string)
            .collect();
        if records.is_empty() {
            continue;
        }
        records.sort();
        for host in hosts {
            wanted.insert(
                (names::name(host, zone), kind.to_string()),
                RRset {
                    ttl: TTL,
                    records: records.clone(),
                },
            );
        }
    }
    wanted
}

async fn keep_dns(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    keep_names(ctx, cluster, s.host(), &s.names()).await
}

/// The names of `hosts` that are in the zone `zone`: A records to the edge
/// on every name server of the cluster's; a CNAME in the way goes, as a
/// name can't have both.
pub(super) async fn keep_names(
    ctx: &Ctx,
    cluster: &Cluster,
    zone: &str,
    hosts: &[&str],
) -> Result<Outcome> {
    let zone = names::zone(zone)?;
    let answering = dns::answering(&cluster.context).await?;
    let targets = mail::edge_targets(&cluster.context, answering)?;
    if targets.is_empty() {
        bail!("the edge answers on no address yet: uz kube sync -t envoy_gateway");
    }
    let hosts: Vec<&str> = hosts
        .iter()
        .copied()
        .filter(|n| names::name(n, &zone).ends_with(&zone))
        .collect();
    let wanted = wanted_records(&zone, &hosts, &targets);
    let fleet = dns::Fleet::connect(&cluster.context).await?;
    let mut outcome = Outcome::Ok;
    let mut failed = fleet.down();
    for p in fleet.up() {
        let Some(records) = p.records(&zone).await? else {
            bail!(
                "{} has no {zone}: `uz dns zone add {}` makes it",
                p.name,
                zone.trim_end_matches('.')
            );
        };
        let mut changes: BTreeMap<(String, String), Option<RRset>> = BTreeMap::new();
        for (key, set) in &wanted {
            // The TTL a record has already stays: only the addresses count.
            if records.get(key).map(|r| &r.records) != Some(&set.records) {
                changes.insert(key.clone(), Some(set.clone()));
            }
            let cname = (key.0.clone(), "CNAME".to_string());
            if records.contains_key(&cname) {
                changes.insert(cname, None);
            }
        }
        if changes.is_empty() {
            continue;
        }
        outcome = Outcome::Changed;
        for ((name, kind), set) in &changes {
            let what = set
                .as_ref()
                .map_or("removed".to_string(), |s| s.records.join(", "));
            ctx.log(&format!("{}: {name} {kind} {what}", p.name));
        }
        if ctx.check() {
            continue;
        }
        if let Err(err) = p.patch(&zone, &changes).await {
            failed.push(format!("{}: {err:#}", p.name));
        }
    }
    if !failed.is_empty() {
        bail!(
            "not every name server has {zone}'s records: {}\nOnce they're all up, \
             `uz dns sync --from <one that has them>` brings the others in line",
            failed.join("; ")
        );
    }
    Ok(outcome)
}

async fn verify(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Skipped("checked once it is installed".into()));
    }
    let rollout = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "rollout", "status"])
        .arg(format!("deployment/{NAME}"))
        .arg("--timeout=300s")
        .any_code()
        .read_only()
        .output()
        .await?;
    if !rollout.success() {
        bail!(
            "deployment/{NAME} is not ready: {}",
            rollout.combined().trim()
        );
    }
    for (host, secret) in s.site().certificates() {
        let cert = kubectl(ctx, cluster)
            .args([
                "-n",
                NAMESPACE,
                "get",
                "certificate",
                &secret,
                "-o",
                "jsonpath={.status.conditions[?(@.type==\"Ready\")].status}",
            ])
            .any_code()
            .read_only()
            .output()
            .await?;
        if cert.stdout.trim() != "True" {
            ctx.note(&format!(
                "the certificate for {host} is not ready yet; once DNS points at the edge and \
                 the {ISSUER} ClusterIssuer exists, cert-manager gets it \
                 (kubectl -n {NAMESPACE} describe certificate {secret})"
            ));
            return Ok(Outcome::Ok);
        }
    }
    let url = format!("https://{}/healthz", s.host());
    // graviola is pure Rust, see `kube::cloudflare::client`.
    let _ = rustls_graviola::default_provider().install_default();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    match client.get(&url).send().await {
        Ok(answer) if answer.status().is_success() => ctx.log(&format!("{url} answers")),
        Ok(answer) => ctx.note(&format!("{url} answers {}", answer.status())),
        Err(err) => ctx.note(&format!("{url} doesn't answer yet: {err}")),
    }
    if secret_field(cluster, NAMESPACE, SMTP_SECRET, "password")
        .await
        .is_none()
    {
        ctx.note(&format!(
            "the contact form can't send yet: {NAMESPACE}/{SMTP_SECRET} has no password for {} \
             (the site's `make smtp` makes the account and the secret)",
            s.smtp_user
        ));
    }
    Ok(Outcome::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            host: Some("clusterlean.example".into()),
            image: "registry.example.com/clusterlean-web:latest".into(),
            registry: Some("registry.example.com".into()),
            replicas: 2,
            moved: vec!["www.clusterlean.example".into()],
            dns: true,
            contact_to: "hello@clusterlean.example".into(),
            smtp_host: "127.0.0.1".into(),
            smtp_tls_name: "mail.example.net".into(),
            smtp_port: 465,
            smtp_user: "no-reply@example.net".into(),
            smtp_gated: true,
            runtime_class: None,
        }
    }

    #[test]
    fn the_site_runs_on_gvisor_when_there_is_a_class() {
        let pod = |s: &Settings| {
            let m = s.manifest("web:abc");
            m["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["kind"] == "Deployment")
                .unwrap()["spec"]["template"]["spec"]
                .clone()
        };
        assert!(pod(&settings()).get("runtimeClassName").is_none());
        let on = Settings {
            runtime_class: Some("gvisor".into()),
            ..settings()
        };
        assert_eq!(pod(&on)["runtimeClassName"], "gvisor");
    }

    #[test]
    fn the_form_sends_through_its_caller_gate_to_stalwarts() {
        let manifest = settings().manifest("web:abc");
        let items = manifest["items"].as_array().unwrap();
        let web = items.iter().find(|i| i["kind"] == "Deployment").unwrap();
        let spec = &web["spec"]["template"]["spec"];
        let env = &spec["containers"][0]["env"];
        let value = |name: &str| {
            env.as_array()
                .unwrap()
                .iter()
                .find(|e| e["name"] == name)
                .map(|e| e["value"].clone())
                .unwrap()
        };
        assert_eq!(value("SMTP_HOST"), "127.0.0.1");
        assert_eq!(value("SMTP_PORT"), "465");
        assert_eq!(value("SMTP_TLS_SERVERNAME"), "mail.example.net");
        assert_eq!(spec["initContainers"][1]["name"], "mesh-caller");
        assert!(
            items
                .iter()
                .any(|i| i["kind"] == "Certificate" && i["metadata"]["name"] == "mesh-caller-web")
        );
        // Stalwart's gate lets this identity in.
        assert!(mail::gate(true).callers().contains(&identity_of_the_site()));

        let own = Settings {
            smtp_host: "smtp.example.net".into(),
            smtp_gated: false,
            ..settings()
        };
        let manifest = own.manifest("web:abc");
        let web = manifest["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == "Deployment")
            .unwrap();
        assert_eq!(
            web["spec"]["template"]["spec"]["initContainers"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    fn identity_of_the_site() -> String {
        mesh::identity(NAMESPACE, NAME)
    }

    #[test]
    fn the_manifest_keeps_the_old_names_and_sends_www_to_the_apex() {
        let manifest = settings().manifest("registry.example.com/clusterlean-web:abc");
        let items = manifest["items"].as_array().unwrap();
        let find = |kind: &str, name: &str| {
            items
                .iter()
                .find(|i| i["kind"] == kind && i["metadata"]["name"] == name)
                .unwrap_or_else(|| panic!("no {kind} {name}"))
        };
        let web = find("Deployment", NAME);
        // The selector the old manifest made the Deployment with.
        assert_eq!(
            web["spec"]["selector"]["matchLabels"],
            json!({"app.kubernetes.io/name": "web"})
        );
        let spec = &web["spec"]["template"]["spec"];
        assert_eq!(spec["imagePullSecrets"][0]["name"], PULL_SECRET);
        assert_eq!(
            spec["containers"][0]["image"],
            "registry.example.com/clusterlean-web:abc"
        );
        assert_eq!(spec["containers"][0]["imagePullPolicy"], "IfNotPresent");
        let env = spec["containers"][0]["env"].as_array().unwrap();
        let has = |name: &str| env.iter().any(|e| e["name"] == name);
        for name in [
            "SMTP_HOST",
            "SMTP_PASSWORD",
            "CONTACT_TO",
            "SMTP_TLS_SERVERNAME",
        ] {
            assert!(has(name), "{name}");
        }
        // The Envoys go through the gate, by their certificate (#10).
        let ports = find("Service", NAME)["spec"]["ports"].as_array().unwrap();
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0]["port"], mesh::PORT);
        let route = find("HTTPRoute", NAME);
        assert_eq!(
            route["spec"]["rules"][0]["backendRefs"][0]["port"],
            mesh::PORT
        );
        find("BackendTLSPolicy", NAME);
        let pod = &web["spec"]["template"]["spec"];
        assert_eq!(pod["initContainers"][0]["name"], "mesh-gate");
        find("PodDisruptionBudget", NAME);
        let gateway = find("Gateway", NAME);
        let hosts: Vec<&str> = gateway["spec"]["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["hostname"].as_str().unwrap())
            .collect();
        assert_eq!(hosts, ["clusterlean.example", "www.clusterlean.example"]);
        let moved = find("HTTPRoute", "web-moved");
        assert_eq!(moved["spec"]["hostnames"][0], "www.clusterlean.example");
        find("HTTPRoute", "web-redirect");
    }

    #[test]
    fn the_names_point_at_the_edge() {
        let targets: Vec<IpAddr> = ["198.51.100.2", "198.51.100.1"]
            .iter()
            .map(|ip| ip.parse().unwrap())
            .collect();
        let wanted = wanted_records(
            "clusterlean.example.",
            &["clusterlean.example", "www.clusterlean.example"],
            &targets,
        );
        assert_eq!(wanted.len(), 2);
        let apex = &wanted[&("clusterlean.example.".to_string(), "A".to_string())];
        assert_eq!(apex.records, ["198.51.100.1", "198.51.100.2"]);
        assert!(wanted.contains_key(&("www.clusterlean.example.".to_string(), "A".to_string())));
    }

    #[test]
    fn holds_no_kubernetes_api_token() {
        let m = settings().manifest("registry.example.com/clusterlean-web:abc");
        assert_eq!(crate::kube::roles::tokens::workload_specs(&m).len(), 1);
        assert_eq!(
            crate::kube::roles::tokens::problems(&m),
            Vec::<String>::new()
        );
    }

    #[test]
    fn nothing_but_the_edge_comes_in() {
        use crate::kube::roles::netpol;
        let m = applied(&settings(), &Cluster::default(), "web:abc");
        assert_eq!(netpol::problems(&m, &[NAMESPACE]), Vec::<String>::new());
        let edge = netpol::find(&m, NAMESPACE, envoy_gateway::EDGE_ONLY).unwrap();
        // The Envoys on the gate's port only.
        let envoys = &edge["spec"]["ingress"][0];
        assert_eq!(
            envoys["ports"],
            json!([{"port": mesh::PORT, "protocol": "TCP"}])
        );
        assert_eq!(
            envoys["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            envoy_gateway::NAMESPACE
        );
        assert!(edge["spec"]["ingress"][1]["ports"].is_null());
    }
}
