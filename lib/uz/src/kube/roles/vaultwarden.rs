// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `vaultwarden`: a password vault of your own (#262), with
//! [Vaultwarden](https://github.com/dani-garcia/vaultwarden), which the
//! Bitwarden apps and browser extensions talk to: choose "self-hosted" when
//! logging in and give them `https://<vaultwarden_host>`. Nothing goes
//! through Bitwarden: the push relay is off, so a phone syncs when it's
//! opened, not the moment something changes.
//!
//! Everything in the vault is encrypted on the device with a key made from
//! the master password, which the cluster never sees. What the cluster does
//! decide is who gets which ciphertext: a person's own items are under
//! their own key, an organization's all under one key each member has. So
//! an organization is the wall between circles of trust, and collections
//! sort what's inside one. Only `vaultwarden_owner` makes organizations;
//! people come in by invitation, as signing up is closed.
//!
//! One pod on one Hetzner Cloud Volume ([`hcloud_csi`](super::hcloud_csi)),
//! with SQLite: it moves to another worker in the volume's location with
//! the volume, and the apps show their last synced copy while it does. On
//! gVisor (`vaultwarden_gvisor`, see [`sandbox`](super::sandbox)), behind
//! its gate ([`mesh`](super::mesh)), public through the edge
//! ([`envoy_gateway`](super::envoy_gateway)). The WAF reads its requests'
//! lines and headers, not their bodies ([`WAF_DIRECTIVES`]).
//!
//! Its backups go outside the cluster every hour, as etcd's do
//! ([`kube::vault`](crate::kube::vault)): the server's container copies the
//! database ([`SNAPSHOT`]) and the `backup` one beside it encrypts and
//! uploads it. `uz kube vault apply` makes the bucket and the keys first:
//! without them the role stops, so there is no vault without a backup.
//!
//! Variables (`-e` or the user config):
//!
//! * `vaultwarden_host`: the name it answers on, e.g.
//!   `vault.clusterlean.com`. Without it the role does nothing.
//! * `vaultwarden_owner`: the email of the person whose vault it is, the
//!   only one who can make organizations.
//! * `vaultwarden_signups`: a mail domain whose addresses may sign up by
//!   themselves, each after a link mailed there, e.g. `clusterlean.com`
//!   while the owner makes their account. Unset (the default) nobody can;
//!   an organization's invitation still lets its person in.
//! * `vaultwarden_size`: the volume size (default: 10Gi, Hetzner's
//!   smallest). It can grow later, never shrink.
//! * `vaultwarden_storage_class`: (default: `hcloud-volumes`).
//! * `vaultwarden_dns`: `true` keeps the name pointing at the edge on the
//!   cluster's name servers, as `clusterlean_dns` does. Off by default.
//! * `vaultwarden_smtp_host`, `vaultwarden_smtp_port`,
//!   `vaultwarden_smtp_user`: where invitations are mailed from (defaults:
//!   `mail_host`, 465, `iam_smtp_user`). The password comes from
//!   `VAULTWARDEN_SMTP_PASSWORD` in a run's environment, else IAM's
//!   (iam/iam-smtp), and is kept in vaultwarden/vaultwarden-smtp.
//! * `vaultwarden_backup_image`: the `backup` container's image, which
//!   `make -C lib/uz vault-push` pushes (default:
//!   `<registry_host>/uzcode-vault:latest`).

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::{CONTROL_PLANE, Cluster};
use crate::kube::roles::console::{registry_login, secret_field};
use crate::kube::roles::envoy_gateway::{self, ISSUER, Site};
use crate::kube::roles::forgejo::{bytes, check_resolves, volume_workers};
use crate::kube::roles::hcloud_csi::{GENERIC_CLASS, PROVIDER, PROVIDER_KEY};
use crate::kube::roles::{clusterlean, mesh, netpol, sandbox};
use crate::kube::{
    apply, get_json, kubectl, restricted_container, restricted_pod, unset, var, vault,
};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::sync::Arc;

pub const NAMESPACE: &str = "vaultwarden";
pub const NAME: &str = "vaultwarden";
/// The server, with its web vault. `uz kube vault verify` starts the same
/// one on a backup.
pub const IMAGE: &str = "docker.io/vaultwarden/server:1.38.0-alpine";
const CLAIM: &str = "vaultwarden-data";
/// The container that encrypts and uploads the backups.
pub const BACKUP: &str = "backup";
const DATA: &str = "/data";
const TLS_SECRET: &str = "vaultwarden-tls";
const PULL_SECRET: &str = "registry";
const SMTP_SECRET: &str = "vaultwarden-smtp";
const SMTP_KEY: &str = "password";
const SMTP_PASSWORD: &str = "VAULTWARDEN_SMTP_PASSWORD";
pub const PORT: u16 = 8080;
const UID: u32 = 1000;

/// What the edge's WAF skips on the vault's site. The apps change and
/// delete items with `PUT` and `DELETE`, which the CRS turns down unless
/// they are allowed (911100). And it doesn't read what the apps send: an
/// item is ciphertext in base64 between `|`s, which says nothing to a rule
/// but now and then looks like an attack by chance, and saving a password
/// would fail for no reason anyone could see (#258 was that, with text).
pub(super) const WAF_DIRECTIVES: &[&str] = &[
    r#"SecAction "id:10500,phase:1,pass,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'""#,
    r#"SecRule REQUEST_FILENAME "@rx ^/(api|identity|notifications)/" "id:10501,phase:1,pass,nolog,ctl:requestBodyAccess=Off""#,
];

/// Copies the database to where the `backup` container picks it up
/// ([`vault::COPY`]): Vaultwarden's own `backup`, SQLite's `VACUUM INTO`,
/// beside the live database, then moved over the last copy in one step.
/// It runs in the server's own container: on gVisor each container has its
/// own view of the volume, and a lock on the live database taken in
/// another one wouldn't hold here.
pub const SNAPSHOT: &str = "rm -f /data/db_2*.sqlite3; /vaultwarden backup >/dev/null \
     && mkdir -p /data/outbox && mv /data/db_2*.sqlite3 /data/outbox/db.sqlite3";

/// What the user decided, from the variables.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub host: Option<String>,
    pub owner: String,
    pub signups: Option<String>,
    pub size: String,
    pub class: String,
    pub dns: bool,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    /// `VAULTWARDEN_SMTP_PASSWORD` from this run's environment.
    pub smtp_password: Option<String>,
    pub registry: Option<String>,
    pub backup_image: String,
    /// The RuntimeClass it runs with
    /// ([`sandbox::Settings::vaultwarden_class`]): gVisor, or runc without
    /// one.
    pub runtime_class: Option<String>,
}

impl Settings {
    pub fn load(vars: &Vars) -> Result<Settings> {
        let name = |v: Option<String>| {
            v.map(|n| n.trim().trim_end_matches('.').to_lowercase())
                .filter(|n| !n.is_empty())
        };
        let host = name(var(vars, "vaultwarden_host")?);
        let owner = name(var(vars, "vaultwarden_owner")?).unwrap_or_default();
        if host.is_some() && !owner.contains('@') {
            bail!(
                "vaultwarden_owner is the email of the person whose vault it is, the only one \
                 who can make organizations: {owner:?} isn't one"
            );
        }
        let signups = name(var(vars, "vaultwarden_signups")?);
        if let Some(domain) = &signups
            && (domain.contains('@') || !domain.contains('.'))
        {
            bail!("vaultwarden_signups is a mail domain, like example.com: {domain:?} isn't one");
        }
        let registry = name(var(vars, "registry_host")?);
        let zone = host
            .as_deref()
            .and_then(|h| h.split_once('.'))
            .map_or_else(String::new, |(_, zone)| zone.to_string());
        Ok(Settings {
            host,
            owner,
            signups,
            size: var(vars, "vaultwarden_size")?.unwrap_or_else(|| "10Gi".into()),
            class: var(vars, "vaultwarden_storage_class")?.unwrap_or_else(|| GENERIC_CLASS.into()),
            dns: var(vars, "vaultwarden_dns")?.unwrap_or(false),
            smtp_host: name(var(vars, "vaultwarden_smtp_host")?)
                .or(name(var(vars, "mail_host")?))
                .unwrap_or_else(|| "mail.clusterlean.net".into()),
            smtp_port: var(vars, "vaultwarden_smtp_port")?.unwrap_or(465),
            smtp_user: name(var(vars, "vaultwarden_smtp_user")?)
                .or(name(var(vars, "iam_smtp_user")?))
                .unwrap_or_else(|| format!("no-reply@{zone}")),
            smtp_password: std::env::var(SMTP_PASSWORD)
                .ok()
                .filter(|p| !p.trim().is_empty()),
            backup_image: var(vars, "vaultwarden_backup_image")?.unwrap_or_else(|| {
                let registry = registry.as_deref().unwrap_or("localhost");
                format!("{registry}/uzcode-vault:latest")
            }),
            registry,
            runtime_class: None,
        })
    }

    fn host(&self) -> &str {
        self.host.as_deref().unwrap_or_default()
    }

    /// The zone its name is in: `vault.clusterlean.com` is in
    /// `clusterlean.com`.
    fn zone(&self) -> &str {
        self.host()
            .split_once('.')
            .map_or(self.host(), |(_, zone)| zone)
    }

    /// The cluster's registry, when the backup's image comes from it.
    fn pull_registry(&self) -> Option<&str> {
        self.registry
            .as_deref()
            .filter(|r| self.backup_image.starts_with(&format!("{r}/")))
    }

    /// Its gate: the Envoys, by their certificate, and no one else.
    pub fn gate(&self) -> mesh::Gate<'static> {
        mesh::Gate::behind_the_edge(NAMESPACE, NAME, PORT)
    }

    /// Where it answers on the edge.
    pub fn site(&self) -> Site<'_> {
        Site {
            namespace: NAMESPACE,
            name: NAME,
            host: self.host(),
            tls_secret: TLS_SECRET,
            service: NAME,
            port: mesh::PORT,
            also: &[],
            moved: &[],
            staff: envoy_gateway::Staff::default(),
        }
    }

    /// The server's settings. There is no admin token, which keeps the
    /// admin page off: these are all of them.
    fn env(&self) -> Vec<Value> {
        let mut env: Vec<Value> = [
            ("DOMAIN", format!("https://{}", self.host())),
            ("DATA_FOLDER", DATA.into()),
            ("ROCKET_PORT", PORT.to_string()),
            // Who comes in: by invitation, or from vaultwarden_signups'
            // domain after a link mailed there.
            ("SIGNUPS_ALLOWED", "false".into()),
            ("SIGNUPS_VERIFY", "true".into()),
            ("INVITATIONS_ALLOWED", "true".into()),
            ("ORG_CREATION_USERS", self.owner.clone()),
            // Who saw or changed what in an organization, for a year.
            ("ORG_EVENTS_ENABLED", "true".into()),
            ("EVENTS_DAYS_RETAIN", "365".into()),
            ("SHOW_PASSWORD_HINT", "false".into()),
            // Nothing through Bitwarden, and no fetching of sites' icons,
            // which would tell each site, and take the server anywhere an
            // item's address says.
            ("PUSH_ENABLED", "false".into()),
            ("DISABLE_ICON_DOWNLOAD", "true".into()),
            // The edge drops the client's own and says who connected
            // (envoy_gateway::CLIENT_ADDRESS_HEADERS): the login limits
            // count by it.
            ("IP_HEADER", "X-Forwarded-For".into()),
            ("SMTP_HOST", self.smtp_host.clone()),
            ("SMTP_PORT", self.smtp_port.to_string()),
            ("SMTP_SECURITY", "force_tls".into()),
            ("SMTP_FROM", self.smtp_user.clone()),
            ("SMTP_FROM_NAME", self.host().into()),
            ("SMTP_USERNAME", self.smtp_user.clone()),
        ]
        .into_iter()
        .map(|(name, value)| json!({"name": name, "value": value}))
        .collect();
        if let Some(domain) = &self.signups {
            env.push(json!({"name": "SIGNUPS_DOMAINS_WHITELIST", "value": domain}));
        }
        env.push(
            json!({"name": "SMTP_PASSWORD", "valueFrom": {"secretKeyRef": {
                "name": SMTP_SECRET, "key": SMTP_KEY,
            }}}),
        );
        env
    }

    /// Everything it is, as one kubectl `List`, with the claim at `size`.
    pub fn manifest(&self, size: &str) -> Value {
        let meta = |name: &str| json!({"name": name, "namespace": NAMESPACE});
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
        let mut sc = restricted_container();
        sc["readOnlyRootFilesystem"] = json!(true);
        let alive = json!({"httpGet": {"path": "/alive", "port": PORT}});
        // The copies start a minute in, once the database is there.
        let serve = format!(
            "(sleep 60; while true; do ({SNAPSHOT}) || echo 'no copy of the database for the \
             backup' >&2; sleep 3600; done) & exec /start.sh"
        );
        let backup_env: Vec<Value> = vault::FIELDS
            .iter()
            .map(|(key, env)| {
                json!({"name": env, "valueFrom": {"secretKeyRef": {
                    "name": vault::SECRET, "key": key,
                }}})
            })
            .collect();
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
                    "metadata": {
                        "labels": {"app": NAME},
                        "annotations": {
                            "prometheus.io/scrape": "true",
                            "prometheus.io/port": vault::METRICS_PORT.to_string(),
                        },
                    },
                    "spec": {
                        // Workers only, and Hetzner Cloud ones, which volumes reach.
                        "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                            "nodeSelectorTerms": [{"matchExpressions": [
                                {"key": CONTROL_PLANE, "operator": "DoesNotExist"},
                                {"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]},
                            ]}]
                        }}},
                        "securityContext": restricted_pod(UID),
                        // It never calls the Kubernetes API.
                        "automountServiceAccountToken": false,
                        "containers": [
                            {
                                "name": NAME,
                                "image": IMAGE,
                                "command": ["/bin/sh", "-c", serve],
                                "securityContext": sc,
                                "ports": [{"name": "http", "containerPort": PORT}],
                                "env": self.env(),
                                "volumeMounts": [
                                    {"name": "data", "mountPath": DATA},
                                    {"name": "tmp", "mountPath": "/tmp"},
                                ],
                                "readinessProbe": alive,
                                "livenessProbe": {
                                    "httpGet": {"path": "/alive", "port": PORT},
                                    "initialDelaySeconds": 30,
                                    "periodSeconds": 20,
                                    "failureThreshold": 6,
                                },
                                "resources": {
                                    "requests": {"cpu": "25m", "memory": "128Mi"},
                                    "limits": {"memory": "512Mi"},
                                },
                            },
                            {
                                "name": BACKUP,
                                "image": self.backup_image,
                                "imagePullPolicy": if self.backup_image.ends_with(":latest") { "Always" } else { "IfNotPresent" },
                                "args": ["agent", DATA],
                                "securityContext": sc,
                                "ports": [{"name": "metrics", "containerPort": vault::METRICS_PORT}],
                                "env": backup_env,
                                "volumeMounts": [
                                    {"name": "data", "mountPath": DATA, "readOnly": true},
                                ],
                                // A backup is made in memory, attachments and all.
                                "resources": {
                                    "requests": {"cpu": "10m", "memory": "32Mi"},
                                    "limits": {"memory": "1Gi"},
                                },
                            },
                        ],
                        "volumes": [
                            {"name": "data", "persistentVolumeClaim": {"claimName": CLAIM}},
                            {"name": "tmp", "emptyDir": {"sizeLimit": "1Gi"}},
                        ],
                    },
                },
            },
        });
        let pod = &mut deployment["spec"]["template"]["spec"];
        if self.pull_registry().is_some() {
            pod["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
        }
        sandbox::put_on(pod, self.runtime_class.as_deref());
        let gate = self.gate();
        gate.add_to(&mut deployment);
        let service = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta(NAME),
            "spec": {
                "selector": {"app": NAME},
                // The gate only: its own port takes nothing from the edge.
                "ports": [gate.service_port()],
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

    /// The Namespace, whose pods have to be on gVisor when it is.
    fn namespace(&self) -> Value {
        super::tokens::namespace_without_token(sandbox::label(
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": NAMESPACE},
            }),
            self.runtime_class.as_deref(),
        ))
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
        Task::new("vaultwarden/report", "Plan the vault: its name and volume")
            .tags(&["vaultwarden"])
            .run(move |ctx| async move { report(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    let namespace = settings.namespace().to_string();
    plan.add(
        Task::new("vaultwarden/namespace", "Create the vaultwarden namespace")
            .tags(&["vaultwarden"])
            .after(["vaultwarden/report"])
            .run(move |ctx| async move { apply(&ctx, &c, &namespace).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "vaultwarden/backup",
            "Check the backups have their bucket and keys",
        )
        .tags(&["vaultwarden"])
        .after(["vaultwarden/namespace"])
        .run(move |ctx| async move { backup(&ctx, &c).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "vaultwarden/smtp",
            "Keep the password of the mail account invitations come from",
        )
        .tags(&["vaultwarden"])
        .after(["vaultwarden/namespace"])
        .run(move |ctx| async move { smtp(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "vaultwarden/pull-secret",
            "Keep the login to the cluster's registry in vaultwarden/registry",
        )
        .tags(&["vaultwarden"])
        .after(["vaultwarden/namespace"])
        .when(
            settings.pull_registry().is_some(),
            "the backup's image is not on registry_host; it is pulled without a login",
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
            "vaultwarden/dns",
            "Point the vault's name at the edge on the cluster's name servers",
        )
        .tags(&["vaultwarden", "dns"])
        .after(["vaultwarden/report"])
        .when(
            settings.dns,
            "vaultwarden_dns is not set; the name is yours to point at the edge",
        )
        .run(move |ctx| async move {
            clusterlean::keep_names(&ctx, &c, s.zone(), &[s.host()]).await
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new("vaultwarden/install", "Run the vault on its Hetzner Volume")
            .tags(&["vaultwarden"])
            .after([
                "vaultwarden/backup",
                "vaultwarden/smtp",
                "vaultwarden/pull-secret",
                // cert-manager asks Let's Encrypt as soon as the Gateway is
                // there, so the name has to resolve by then.
                "vaultwarden/dns",
                "hcloud_csi/storage-classes",
                envoy_gateway::READY,
                // Its kernel's RuntimeClass.
                sandbox::READY,
                // The gate's certificate comes from the mesh's CA.
                "mesh/ca",
            ])
            .run(move |ctx| async move { install(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "vaultwarden/verify",
            "Check the vault runs on its Hetzner Volume and has its certificate",
        )
        .tags(&["vaultwarden"])
        .after(["vaultwarden/install"])
        .run(move |ctx| async move { verify(&ctx, &c, &s).await }),
    );

    plan.gate(
        start,
        settings.host.is_some(),
        &unset(cluster, "vaultwarden_host", "vault.example.com"),
    );
    Ok(())
}

async fn report(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    ctx.note(&format!(
        "https://{}, {} on {} (claim {NAMESPACE}/{CLAIM}); invitations mailed from {}",
        s.host(),
        s.size,
        s.class,
        s.smtp_user
    ));
    match &s.signups {
        Some(domain) => ctx.note(&format!(
            "anyone with an address at {domain} can sign up; take vaultwarden_signups out once \
             {} has an account",
            s.owner
        )),
        None => ctx.note("nobody can sign up without an invitation"),
    }
    let class_known = cluster.storage_classes.iter().any(|c| c.name == s.class);
    // hcloud_csi makes `hcloud-volumes` in the same run.
    if !class_known && s.class != GENERIC_CLASS {
        bail!("the storage class {} does not exist", s.class);
    }
    let (usable, place) =
        volume_workers(ctx, cluster, &s.class, class_known, (NAMESPACE, CLAIM)).await?;
    if usable.is_empty() {
        bail!(
            "the vault runs on Hetzner Cloud workers only, and there is none{place}: add a \
             worker there, or pick a class in a location that has one (vaultwarden_storage_class)"
        );
    }
    ctx.note(&format!(
        "runs on the workers{place}: {}",
        usable.join(", ")
    ));
    if !s.dns {
        check_resolves(ctx, cluster, s.host()).await?;
    }
    Ok(Outcome::Ok)
}

async fn backup(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    for (key, _) in vault::FIELDS {
        if secret_field(cluster, NAMESPACE, vault::SECRET, key)
            .await
            .is_some()
        {
            continue;
        }
        if ctx.check() {
            ctx.note("`uz kube vault apply` makes the backups' bucket and keys first");
            return Ok(Outcome::Changed);
        }
        bail!(
            "{NAMESPACE}/{} has no {key}: no vault without a backup. `uz kube vault apply` makes \
             the bucket and its keys, then sync again",
            vault::SECRET
        );
    }
    Ok(Outcome::Ok)
}

/// The mail account's password in vaultwarden/vaultwarden-smtp: this run's,
/// else the one there, else IAM's.
async fn smtp(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let have = secret_field(cluster, NAMESPACE, SMTP_SECRET, SMTP_KEY).await;
    let want = match (&s.smtp_password, &have) {
        (Some(password), _) => password.clone(),
        (None, Some(_)) => return Ok(Outcome::Ok),
        (None, None) => {
            match secret_field(cluster, super::iam::NAMESPACE, "iam-smtp", "SMTP_PASSWORD").await {
                Some(password) => {
                    ctx.note("the mail password is IAM's (iam/iam-smtp)");
                    password
                }
                None => bail!(
                    "no {SMTP_PASSWORD} in this run's environment and none on IAM: without \
                     mail nobody can be invited or sign up"
                ),
            }
        }
    };
    if have.as_deref() == Some(want.as_str()) {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    // `create` and `replace`, not `apply`: apply would keep a copy of the
    // password in the last-applied annotation.
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": SMTP_SECRET, "namespace": NAMESPACE},
        "stringData": {SMTP_KEY: want},
    });
    let verb = if have.is_some() { "replace" } else { "create" };
    kubectl(ctx, cluster)
        .args([verb, "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// What `install` applies on `cluster`: the vault, and the namespace kept
/// to the Envoys, on the gate's port, and to VictoriaMetrics on the
/// `backup` container's.
fn applied(s: &Settings, cluster: &Cluster, size: &str) -> Value {
    let manifest = envoy_gateway::with_traefik(s.manifest(size), cluster, &[s.site()]);
    let mut manifest = envoy_gateway::guarded_gated(manifest, cluster, NAMESPACE, &[]);
    if !cluster.traefik()
        && let Some(items) = manifest["items"].as_array_mut()
    {
        items.push(netpol::scraped(NAMESPACE, &[vault::METRICS_PORT]));
    }
    manifest
}

async fn install(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    // A claim can't shrink: one bigger than vaultwarden_size keeps its size.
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
            "{CLAIM} keeps its {current}: a volume grows, never shrinks"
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
    rolled_out(ctx, cluster, "600s").await?;
    Ok(outcome)
}

/// Waits for the Deployment, with its events and logs when it doesn't come.
async fn rolled_out(ctx: &Ctx, cluster: &Cluster, timeout: &str) -> Result<()> {
    let deployment = format!("deployment/{NAME}");
    let rollout = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "rollout", "status", &deployment])
        .arg(format!("--timeout={timeout}"))
        .any_code()
        .read_only()
        .output()
        .await?;
    if rollout.success() {
        return Ok(());
    }
    let logs = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "logs", &deployment])
        .args(["--all-containers", "--tail=30"])
        .any_code()
        .read_only()
        .output()
        .await?;
    bail!(
        "{deployment} is not ready: {}\n\n{}",
        rollout.combined().trim(),
        logs.combined().trim()
    )
}

async fn verify(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Skipped("checked once it is installed".into()));
    }
    rolled_out(ctx, cluster, "300s").await?;
    let claim = get_json(ctx, cluster, &["-n", NAMESPACE, "get", "pvc", CLAIM]).await?;
    let class = claim["spec"]["storageClassName"]
        .as_str()
        .unwrap_or_default();
    if class != s.class {
        bail!(
            "the claim {CLAIM} is in class {class}, not {}; a claim's class can't change, so \
             move the data (`uz kube volume move`) or set vaultwarden_storage_class={class}",
            s.class
        );
    }
    let cert = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "certificate", TLS_SECRET])
        .args([
            "-o",
            "jsonpath={.status.conditions[?(@.type==\"Ready\")].status}",
        ])
        .any_code()
        .read_only()
        .output()
        .await?;
    if cert.stdout.trim() != "True" {
        ctx.note(&format!(
            "the certificate for {} is not ready yet; once DNS points at the edge and the \
             {ISSUER} ClusterIssuer exists, cert-manager gets it (kubectl -n {NAMESPACE} \
             describe certificate {TLS_SECRET})",
            s.host()
        ));
    }
    ctx.log(&format!("https://{} is up", s.host()));
    ctx.note("backups: `uz kube vault` lists them, `uz kube vault verify` restores the newest");
    Ok(Outcome::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            host: Some("vault.example.com".into()),
            owner: "me@example.com".into(),
            size: "10Gi".into(),
            class: GENERIC_CLASS.into(),
            smtp_host: "mail.example.com".into(),
            smtp_port: 465,
            smtp_user: "no-reply@example.com".into(),
            registry: Some("registry.example.com".into()),
            backup_image: "registry.example.com/uzcode-vault:latest".into(),
            ..Default::default()
        }
    }

    fn item<'a>(list: &'a Value, kind: &str) -> &'a Value {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == kind)
            .unwrap()
    }

    fn pod(s: &Settings) -> Value {
        item(&s.manifest("10Gi"), "Deployment")["spec"]["template"]["spec"].clone()
    }

    fn env(s: &Settings, name: &str) -> Option<String> {
        s.env()
            .iter()
            .find(|e| e["name"] == name)
            .map(|e| e["value"].as_str().unwrap_or_default().to_string())
    }

    #[test]
    fn one_pod_on_one_volume_restricted_and_on_gvisor() {
        let s = Settings {
            runtime_class: Some("gvisor".into()),
            ..settings()
        };
        let m = s.manifest("10Gi");
        assert_eq!(
            item(&m, "Deployment")["spec"]["strategy"]["type"],
            "Recreate"
        );
        let pod = pod(&s);
        assert_eq!(pod["runtimeClassName"], "gvisor");
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert_eq!(
            crate::kube::restricted_violations(&pod),
            Vec::<String>::new()
        );
    }

    #[test]
    fn nobody_signs_up_and_only_the_owner_makes_organizations() {
        let s = settings();
        assert_eq!(env(&s, "SIGNUPS_ALLOWED").as_deref(), Some("false"));
        assert_eq!(env(&s, "SIGNUPS_DOMAINS_WHITELIST"), None);
        assert_eq!(
            env(&s, "ORG_CREATION_USERS").as_deref(),
            Some("me@example.com")
        );
        // Without a token there is no admin page.
        assert_eq!(env(&s, "ADMIN_TOKEN"), None);
        assert_eq!(env(&s, "PUSH_ENABLED").as_deref(), Some("false"));

        let open = Settings {
            signups: Some("example.com".into()),
            ..s
        };
        assert_eq!(
            env(&open, "SIGNUPS_DOMAINS_WHITELIST").as_deref(),
            Some("example.com")
        );
        assert_eq!(env(&open, "SIGNUPS_VERIFY").as_deref(), Some("true"));
    }

    #[test]
    fn the_backup_reads_the_volume_and_never_the_live_database() {
        let pod = pod(&settings());
        let containers = pod["containers"].as_array().unwrap();
        let backup = containers.iter().find(|c| c["name"] == BACKUP).unwrap();
        assert_eq!(backup["volumeMounts"][0]["readOnly"], true);
        assert_eq!(backup["env"].as_array().unwrap().len(), vault::FIELDS.len());
        // The copy is made in the server's container, and lands where the
        // backup looks for it.
        assert!(SNAPSHOT.ends_with(&format!("{DATA}/{}", vault::COPY)));
        let server = containers.iter().find(|c| c["name"] == NAME).unwrap();
        let command = server["command"][2].as_str().unwrap();
        assert!(command.contains(SNAPSHOT));
        assert!(command.ends_with("exec /start.sh"));
    }

    #[test]
    fn its_name_is_a_record_in_the_zone_above() {
        assert_eq!(settings().zone(), "example.com");
    }

    #[test]
    fn the_edge_reaches_the_gate_only() {
        let m = settings().manifest("10Gi");
        let ports = item(&m, "Service")["spec"]["ports"].as_array().unwrap();
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0]["port"], mesh::PORT);
    }
}
