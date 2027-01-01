// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `iam`: a cluster's own IAM, identity and access for every component on
//! it (`lib/iam`, ADR-0003, #170), with its own Postgres: iam.clusterlean.com
//! on Clusterlean's, `iam.<their domain>` on each cluster uzcode.ai
//! bootstraps, so no customer depends on ours (ADR-0004, #205).
//!
//! IAM holds the accounts, their sessions, the OpenID Connect issuer and who
//! holds which roles and groups. It runs as the StatefulSet `iam` in its
//! own namespace on `https://<iam_host>`, through the edge
//! ([`envoy_gateway`](super::envoy_gateway)) with a Let's Encrypt
//! certificate and the WAF, on its own database: `iam-db`, a CloudNativePG
//! `Cluster` (the [`cnpg`](super::cnpg) operator), a primary and a replica
//! on two Hetzner workers in two locations, as the console's is. IAM makes
//! its tables itself on each start. The namespace takes connections from
//! the Envoys only (ADR-0001), and those through IAM's gate, by the Envoys'
//! certificate ([`mesh`](super::mesh), #10). IAM runs on gVisor's kernel,
//! network stack and all (`iam_gvisor`, see [`sandbox`](super::sandbox),
//! #237): it parses every login from the internet. Its Postgres stays on
//! runc.
//!
//! Variables (`-e` or the user config):
//!
//! * `iam_host`: the name IAM answers on, e.g. `iam.clusterlean.com`.
//!   Without it the role does nothing.
//! * `iam_image`: the image `make -C lib/iam push` pushed (default:
//!   `<registry_host>/uzcode-iam:latest` when the cluster has
//!   [`registry`](super::registry), else `ghcr.io/evgnomon/uzcode-iam:latest`).
//! * `iam_replicas`: (default: 2).
//! * `iam_db_size`, `iam_db_instances`, `iam_db_image`, `iam_storage_class`:
//!   as `console_db_size` and the rest in [`console`](super::console)
//!   (defaults: 10Gi, 2, CloudNativePG's PostgreSQL 17, `hcloud-volumes-any`).
//! * `iam_dns_target`, `iam_dns_zone`: with a target (a name that already
//!   points at the edge, e.g. `clusterlean.com`) the role keeps `iam_host`
//!   a CNAME to it on Cloudflare; the zone defaults to the host's parent.
//! * `iam_smtp_host`, `iam_smtp_port`, `iam_smtp_user`: where the codes are
//!   mailed from (defaults: `mail_host`, else `mail.clusterlean.net`; 465;
//!   `no-reply@<iam_dns_zone>`).
//! * `iam_owner`: the email of the person this IAM is for, who answers for
//!   it: on a cluster uzcode.ai bootstraps, the person who asked for it
//!   (#205). While nobody holds `owner`, their account is made owner as
//!   soon as they sign up, through the audited `uz-iam iam` path
//!   (`UZ_IAM_FIRST_OWNER`, `lib/iam/src/server/first_owner.rs`).
//! * `iam_brand`: the name IAM's pages and mail go by (default: IAM's own,
//!   `Clusterlean`); a company's IAM goes by the company's.
//! * `iam_home`: the brand's own site, where the pages' logo goes and a
//!   place they may send a browser back to (default: `https://<iam_dns_zone>`,
//!   clusterlean.com, from the [`clusterlean`](super::clusterlean) role).
//!
//! The pages link to the cluster's own console, `https://<console_host>`, for
//! the privacy notice and for people's hosts; without one to your
//! `uzcode_site` ([`crate::endpoints`]), uzcode.ai unless set.
//!
//! The mail account's password comes from `SMTP_PASSWORD` in the
//! environment of a run, kept in iam/iam-smtp; without it, the role copies
//! the console's (console/console-smtp) when IAM has none yet, so the same
//! account sends both. The database password and the key IAM signs its
//! tokens with are made once, at random, and kept in iam/iam-db and
//! iam/iam-secret; the key is never replaced, as a new one makes every
//! token out there worthless, and every authenticator app and recovery code
//! with it: their secrets are encrypted in the database with keys made from
//! it (#300).
//!
//! Paying for membership is on once a run has Stripe's secret key:
//! `STRIPE_SECRET_KEY` in its environment, else `stripe.secret_key` in the
//! default `uz secret` store (`sk_test_...` for Stripe's sandbox). The role
//! finds or makes the membership's price (€10 a month, found again by its
//! lookup key) and the webhook endpoint at `https://<iam_host>/stripe/webhook`,
//! and keeps the key, the price and what the endpoint signs with in
//! iam/iam-stripe; a change to them restarts IAM. `STRIPE_PRICE_ID` and
//! `STRIPE_WEBHOOK_SECRET` in the environment take the place of what the
//! role would find or make. Runs without a key leave the secret as it is.
//!
//! The sites that log in with IAM are the keys of iam/oidc-clients, one per
//! client, mounted into IAM, which reads them on each login; each site's
//! role adds its own (#171). The issuer is `https://<iam_host>`. This role
//! adds `uz`, the client of `uz iam` on staff's machines: public (no
//! secret, PKCE), back to the loopback address, for `iam.manage`, whose
//! tokens manage only after a passkey touch (#186); and `uz-work`, the
//! client of `uz work` (#222), the same but for `work.read`, whose access
//! tokens the API takes; and `uz-kube`, the client of `uz kube login`
//! (#153), for `shell.admin`, whose access tokens the controllers' signer
//! takes too.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cluster::{CONTROL_PLANE, Cluster};
use crate::kube::groups;
use crate::kube::roles::cnpg;
use crate::kube::roles::console::{registry_login, secret_field};
use crate::kube::roles::envoy_gateway::{self, Exposure, ISSUER, Site, Staff, StaffPath};
use crate::kube::roles::forgejo::{check_resolves, dns};
use crate::kube::roles::ha::{self, HOST_KEY, REGION_KEY};
use crate::kube::roles::hcloud_csi::{ANY_CLASS, GENERIC_CLASS, PROVIDER, PROVIDER_KEY};
use crate::kube::roles::{mesh, sandbox};
use crate::kube::stripe::{self, Stripe, Webhook};
use crate::kube::{apply, kubectl, restricted_container, restricted_pod, unset, var};
use crate::password::{self, Charset};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

pub const NAMESPACE: &str = "iam";
/// What the edge's WAF skips on IAM's site, before the Core Rule Set: the
/// management API takes `PUT` and `DELETE` (granting and taking away),
/// which the CRS turns down unless they are `tx.allowed_methods` (911100).
/// And `uz iam` logs in back to the loopback address (#186): its
/// `redirect_uri`, and the `next` of IAM's pages carrying it on, are
/// `http://127.0.0.1:PORT/callback`, which the CRS takes for SSRF and RFI
/// (934110, 931100). IAM never fetches either: the browser goes there, and
/// only to an address a client lists.
pub(super) const WAF_DIRECTIVES: &[&str] = &[
    r#"SecAction "id:10400,phase:1,pass,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT DELETE'""#,
    r#"SecAction "id:10401,phase:1,pass,nolog,ctl:ruleRemoveTargetById=934110;ARGS:redirect_uri,ctl:ruleRemoveTargetById=931100;ARGS:redirect_uri,ctl:ruleRemoveTargetById=934110;ARGS:next,ctl:ruleRemoveTargetById=931100;ARGS:next""#,
];
const NAME: &str = "iam";
const PORT: u16 = 8000;
/// Nobody, as the image runs.
const UID: u32 = 65534;
pub const DB: &str = "iam-db";
pub const DB_IMAGE: &str = "ghcr.io/cloudnative-pg/postgresql:17.12-standard-trixie";
const DB_HOST: &str = "iam-db-rw";
const DB_PORT: u16 = 5432;
pub const DB_USER: &str = "iam";
const DB_API: &str = "postgresql.cnpg.io/v1";
/// The database password: the source of truth, and its copy in the form
/// the operator reads.
pub const DB_SECRET: &str = "iam-db";
const DB_AUTH_SECRET: &str = "iam-db-auth";
/// What IAM's token signing key is made from, and the keys the authenticator
/// apps' secrets are encrypted with.
const KEY_SECRET: &str = "iam-secret";
const SMTP_SECRET: &str = "iam-smtp";
const SMTP_PASSWORD: &str = "SMTP_PASSWORD";
/// The console's mail password, which IAM starts out with.
const CONSOLE_NAMESPACE: &str = "console";
const CONSOLE_SMTP_SECRET: &str = "console-smtp";
/// The annotation on the pods that says which mail password they have.
const SMTP_FINGERPRINT: &str = "uzcode.ai/smtp-fingerprint";
/// Paying for membership: Stripe's key, the price and the webhook's secret.
const STRIPE_SECRET: &str = "iam-stripe";
const STRIPE_KEY: &str = "STRIPE_SECRET_KEY";
const STRIPE_PRICE: &str = "STRIPE_PRICE_ID";
const STRIPE_WEBHOOK_SECRET: &str = "STRIPE_WEBHOOK_SECRET";
/// The webhook endpoint the role made, so the next run knows it's ours.
const STRIPE_WEBHOOK_ID: &str = "STRIPE_WEBHOOK_ID";
/// What IAM reads, as `UZ_IAM_<key>`.
const STRIPE_ENV: [&str; 3] = [STRIPE_KEY, STRIPE_PRICE, STRIPE_WEBHOOK_SECRET];
/// The annotation on the pods that says which Stripe keys they have.
const STRIPE_FINGERPRINT: &str = "uzcode.ai/stripe-fingerprint";
const PULL_SECRET: &str = "registry";
const TLS_SECRET: &str = "iam-tls";
const OIDC_CLIENTS: &str = "oidc-clients";
const OIDC_CLIENTS_DIR: &str = "/etc/uz-iam/oidc-clients";

/// The zone a name is in, when the user didn't say: iam.clusterlean.com is
/// in clusterlean.com.
fn zone_of(host: &str) -> String {
    match host.matches('.').count() {
        0 | 1 => host.to_string(),
        _ => host
            .split_once('.')
            .map_or(host, |(_, zone)| zone)
            .to_string(),
    }
}

/// What the user decided, from the variables.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub host: Option<String>,
    pub image: String,
    pub registry: Option<String>,
    pub replicas: u32,
    pub size: String,
    pub class: String,
    pub db_instances: u32,
    pub db_image: String,
    pub dns_target: Option<String>,
    pub dns_zone: String,
    pub home: String,
    /// The console the pages link to: `https://<console_host>`, else
    /// `uzcode_site`.
    pub site: String,
    /// `iam_owner`: who is made owner while nobody is.
    pub owner: Option<String>,
    /// `iam_brand`: the name the pages and mail go by.
    pub brand: Option<String>,
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    /// `SMTP_PASSWORD` from this run's environment.
    pub smtp_password: Option<String>,
    /// Stripe's secret key, from this run's environment or the default
    /// store, and `STRIPE_PRICE_ID` and `STRIPE_WEBHOOK_SECRET` from the
    /// environment.
    pub stripe_key: Option<String>,
    pub stripe_price: Option<String>,
    pub stripe_webhook_secret: Option<String>,
    /// Where staff calls come from: the bastions' Floating IPs
    /// ([`groups::bastion_ips`]).
    pub staff_from: Vec<IpAddr>,
    /// The RuntimeClass IAM runs with ([`sandbox::Settings::iam_class`],
    /// #237): gVisor, or runc without one.
    pub runtime_class: Option<String>,
}

/// What only staff call on IAM: the management API (`iam.manage`), served
/// only to the mesh (ADR-0001's `staff` zone, #185).
pub const STAFF_PATHS: &[StaffPath] = &[StaffPath::Prefix("/iam")];

impl Settings {
    pub fn load(vars: &Vars) -> Result<Settings> {
        let name = |v: Option<String>| {
            v.map(|n| n.trim().trim_end_matches('.').to_lowercase())
                .filter(|n| !n.is_empty())
        };
        let host = name(var(vars, "iam_host")?);
        let dns_target = name(var(vars, "iam_dns_target")?);
        if dns_target.is_some() && dns_target == host {
            bail!("iam_dns_target can't be iam_host itself");
        }
        let dns_zone = name(var(vars, "iam_dns_zone")?)
            .unwrap_or_else(|| zone_of(host.as_deref().unwrap_or_default()));
        let replicas = var(vars, "iam_replicas")?.unwrap_or(2);
        if replicas == 0 {
            bail!("iam_replicas has to be at least 1");
        }
        let db_instances = var(vars, "iam_db_instances")?.unwrap_or(2);
        if db_instances == 0 {
            bail!("iam_db_instances has to be at least 1");
        }
        let registry = name(var(vars, "registry_host")?);
        let image = var(vars, "iam_image")?.unwrap_or_else(|| match &registry {
            Some(registry) => format!("{registry}/uzcode-iam:latest"),
            None => "ghcr.io/evgnomon/uzcode-iam:latest".into(),
        });
        let smtp_user =
            name(var(vars, "iam_smtp_user")?).unwrap_or_else(|| format!("no-reply@{dns_zone}"));
        let home = var::<String>(vars, "iam_home")?
            .map(|h| h.trim().trim_end_matches('/').to_string())
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| format!("https://{dns_zone}"));
        let site = name(var(vars, "console_host")?)
            .map_or_else(|| vars.endpoints.site.clone(), |h| format!("https://{h}"));
        let owner = var::<String>(vars, "iam_owner")?
            .map(|o| o.trim().to_lowercase())
            .filter(|o| !o.is_empty());
        if let Some(owner) = &owner
            && !owner.contains('@')
        {
            bail!("iam_owner is an email: {owner:?} isn't one");
        }
        let brand = var::<String>(vars, "iam_brand")?
            .map(|b| b.trim().to_string())
            .filter(|b| !b.is_empty());
        Ok(Settings {
            host,
            owner,
            brand,
            image,
            registry,
            replicas,
            size: var(vars, "iam_db_size")?.unwrap_or_else(|| "10Gi".into()),
            class: var(vars, "iam_storage_class")?.unwrap_or_else(|| ANY_CLASS.into()),
            db_instances,
            db_image: var(vars, "iam_db_image")?.unwrap_or_else(|| DB_IMAGE.into()),
            dns_target,
            dns_zone,
            home,
            site,
            smtp_host: name(var(vars, "iam_smtp_host")?)
                .or(name(var(vars, "mail_host")?))
                .unwrap_or_else(|| "mail.clusterlean.net".into()),
            smtp_port: var(vars, "iam_smtp_port")?.unwrap_or(465),
            smtp_user,
            smtp_password: std::env::var(SMTP_PASSWORD)
                .ok()
                .filter(|p| !p.trim().is_empty()),
            stripe_key: Stripe::from_env()?.map(|s| s.key().to_string()),
            stripe_price: env(STRIPE_PRICE),
            stripe_webhook_secret: env(STRIPE_WEBHOOK_SECRET),
            staff_from: Vec::new(),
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

    /// IAM's gate: the Envoys, by their certificate, and no one else.
    pub fn gate(&self) -> mesh::Gate<'static> {
        mesh::Gate::behind_the_edge(NAMESPACE, NAME, PORT)
    }

    /// Where IAM answers on the edge.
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
            exposure: Exposure::Staff(Staff {
                paths: STAFF_PATHS,
                from: &self.staff_from,
            }),
        }
    }

    /// Where Stripe sends its events.
    fn webhook_url(&self) -> String {
        format!("https://{}/stripe/webhook", self.host())
    }

    /// Everything IAM is, as one kubectl `List`; `smtp` and `stripe` are
    /// the fingerprints of iam/iam-smtp's password and iam/iam-stripe's
    /// keys, so new ones restart IAM.
    pub fn manifest(&self, smtp: Option<&str>, stripe: Option<&str>) -> Value {
        let meta = |name: &str| json!({"name": name, "namespace": NAMESPACE});
        let db_operator = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": meta("from-the-cnpg-operator"),
            "spec": {
                "podSelector": {"matchLabels": {"cnpg.io/cluster": DB}},
                "policyTypes": ["Ingress"],
                "ingress": [{
                    "from": [{
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": cnpg::NAMESPACE}},
                        "podSelector": {"matchLabels": cnpg::labels()},
                    }],
                    "ports": [{"port": 8000}, {"port": DB_PORT}],
                }],
            },
        });
        let mut iam = self.statefulset(smtp, stripe);
        if self.pull_registry().is_some() {
            iam["spec"]["template"]["spec"]["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
        }
        sandbox::put_on(
            &mut iam["spec"]["template"]["spec"],
            self.runtime_class.as_deref(),
        );
        let gate = self.gate();
        gate.add_to(&mut iam);
        let service = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta(NAME),
            "spec": {
                "selector": {"app": NAME},
                // The gate only: IAM's own port takes nothing from the edge.
                "ports": [gate.service_port()],
            },
        });
        let items = [
            vec![
                self.db_cluster(),
                db_operator,
                iam,
                service,
                ha::pdb(NAME, NAMESPACE, &json!({"app": NAME})),
            ],
            gate.objects(),
            self.site().objects(),
        ]
        .concat();
        json!({"apiVersion": "v1", "kind": "List", "items": items})
    }

    /// iam-db: the primary and its replicas, each on its own volume, on
    /// Hetzner workers, never two on one node, across locations.
    fn db_cluster(&self) -> Value {
        let instance = json!({"cnpg.io/cluster": DB, "cnpg.io/podRole": "instance"});
        let spread = |key: &str| {
            json!({
                "maxSkew": 1,
                "topologyKey": key,
                "whenUnsatisfiable": "DoNotSchedule",
                "nodeTaintsPolicy": "Honor",
                "labelSelector": {"matchLabels": instance},
            })
        };
        json!({
            "apiVersion": DB_API,
            "kind": "Cluster",
            "metadata": meta_db(),
            "spec": {
                "instances": self.db_instances,
                "imageName": self.db_image,
                "primaryUpdateStrategy": "unsupervised",
                "primaryUpdateMethod": "switchover",
                "enablePDB": true,
                "primaryLease": {
                    "leaseDurationSeconds": 8,
                    "renewDeadlineSeconds": 6,
                    "retryPeriodSeconds": 1,
                },
                "storage": {"size": self.size, "storageClass": self.class},
                "affinity": {
                    "nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                        "nodeSelectorTerms": [{"matchExpressions": [
                            {"key": CONTROL_PLANE, "operator": "DoesNotExist"},
                            {"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]},
                        ]}]
                    }},
                    "enablePodAntiAffinity": true,
                    "topologyKey": HOST_KEY,
                    "podAntiAffinityType": "required",
                },
                "topologySpreadConstraints": [spread(REGION_KEY), spread(HOST_KEY)],
                "resources": {
                    "requests": {"cpu": "50m", "memory": "192Mi"},
                    "limits": {"memory": "768Mi"},
                },
                // Only IAM reaches it: runc, in a namespace that requires
                // gVisor of IAM (#238).
                "inheritedMetadata": {"labels": super::sandbox::exempt()},
                // Only counts when the Cluster is made.
                "bootstrap": {"initdb": {
                    "database": NAME,
                    "owner": DB_USER,
                    "secret": {"name": DB_AUTH_SECRET},
                }},
            },
        })
    }

    fn statefulset(&self, smtp: Option<&str>, stripe: Option<&str>) -> Value {
        let secret = |name: &str, key: &str, optional: bool| json!({"secretKeyRef": {"name": name, "key": key, "optional": optional}});
        let mut env = vec![
            json!({"name": "DB_PASSWORD", "valueFrom": secret(DB_SECRET, "password", false)}),
            json!({"name": "UZ_IAM_DATABASE_URL",
                   "value": format!("postgres://{DB_USER}:$(DB_PASSWORD)@{DB_HOST}:{DB_PORT}/{NAME}")}),
            json!({"name": "UZ_IAM_SECRET_KEY", "valueFrom": secret(KEY_SECRET, "secret_key", false)}),
            json!({"name": "UZ_IAM_PUBLIC_URL", "value": format!("https://{}", self.host())}),
            json!({"name": "UZ_IAM_BIND", "value": format!("0.0.0.0:{PORT}")}),
            json!({"name": "UZ_IAM_HOME_URL", "value": self.home}),
            json!({"name": "UZ_IAM_SITE_URL", "value": self.site}),
            json!({"name": "UZ_IAM_OIDC_CLIENTS_DIR", "value": OIDC_CLIENTS_DIR}),
            json!({"name": "UZ_IAM_SMTP_HOST", "value": self.smtp_host}),
            json!({"name": "UZ_IAM_SMTP_PORT", "value": self.smtp_port.to_string()}),
            json!({"name": "UZ_IAM_SMTP_USER", "value": self.smtp_user}),
            json!({"name": "UZ_IAM_SMTP_PASSWORD", "valueFrom": secret(SMTP_SECRET, SMTP_PASSWORD, true)}),
        ];
        if let Some(owner) = &self.owner {
            env.push(json!({"name": "UZ_IAM_FIRST_OWNER", "value": owner}));
        }
        if let Some(brand) = &self.brand {
            env.push(json!({"name": "UZ_IAM_BRAND", "value": brand}));
        }
        // Optional: paying is off until a run has Stripe's key.
        env.extend(STRIPE_ENV.map(|key| {
            json!({"name": format!("UZ_IAM_{key}"), "valueFrom": secret(STRIPE_SECRET, key, true)})
        }));
        let mut sc = restricted_container();
        sc["readOnlyRootFilesystem"] = json!(true);
        json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": NAME, "namespace": NAMESPACE, "labels": {"app": NAME}},
            "spec": {
                "serviceName": NAME,
                "replicas": self.replicas,
                "podManagementPolicy": "Parallel",
                "selector": {"matchLabels": {"app": NAME}},
                "template": {
                    "metadata": {
                        "labels": {"app": NAME},
                        "annotations": {
                            SMTP_FINGERPRINT: smtp.unwrap_or("none"),
                            STRIPE_FINGERPRINT: stripe.unwrap_or("none"),
                        },
                    },
                    "spec": {
                        "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                            "nodeSelectorTerms": [{"matchExpressions": [
                                {"key": CONTROL_PLANE, "operator": "DoesNotExist"},
                            ]}]
                        }}},
                        "topologySpreadConstraints": ha::spread(&json!({"app": NAME})),
                        "securityContext": restricted_pod(UID),
                        // IAM never calls the Kubernetes API.
                        "automountServiceAccountToken": false,
                        // Optional: no site logs in with IAM until one adds itself.
                        "volumes": [{"name": OIDC_CLIENTS, "secret": {"secretName": OIDC_CLIENTS, "optional": true}}],
                        "containers": [{
                            "name": NAME,
                            "image": self.image,
                            "imagePullPolicy": if self.image.ends_with(":latest") { "Always" } else { "IfNotPresent" },
                            "ports": [{"containerPort": PORT, "name": "http"}],
                            "env": env,
                            "volumeMounts": [{"name": OIDC_CLIENTS, "mountPath": OIDC_CLIENTS_DIR, "readOnly": true}],
                            "readinessProbe": {"httpGet": {"path": "/health", "port": PORT}},
                            "livenessProbe": {
                                "httpGet": {"path": "/health", "port": PORT},
                                "initialDelaySeconds": 30,
                                "periodSeconds": 20,
                                "failureThreshold": 6,
                            },
                            "securityContext": sc,
                            // Each password check is 32 MiB of scrypt.
                            "resources": {
                                "requests": {"cpu": "50m", "memory": "64Mi"},
                                "limits": {"memory": "512Mi"},
                            },
                        }],
                    },
                },
            },
        })
    }
}

/// A variable of this run's environment, when it's set.
fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn meta_db() -> Value {
    json!({"name": DB, "namespace": NAMESPACE})
}

/// A short hash of a secret's value, for the annotation that says which
/// one the pods have, without the value itself.
fn fingerprint(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn tasks(
    plan: &mut Plan,
    cluster: &Arc<Cluster>,
    vars: &Vars,
    runtime_class: Option<String>,
) -> Result<()> {
    let mut settings = Settings::load(vars)?;
    settings.staff_from = groups::context_bastion_ips(&cluster.context)?;
    settings.runtime_class = runtime_class;
    let settings = Arc::new(settings);
    let start = plan.tasks().len();

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new("iam/report", "Plan IAM: its name, image and database")
            .tags(&["iam"])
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
        Task::new("iam/namespace", "Create the iam namespace")
            .tags(&["iam"])
            .after(["iam/report"])
            .run(move |ctx| async move { apply(&ctx, &c, &namespace).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "iam/db-secret",
            "Keep the database password in iam/iam-db, and its copy in iam-db-auth",
        )
        .tags(&["iam"])
        .after(["iam/namespace"])
        .run(move |ctx| async move { db_secret(&ctx, &c).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "iam/secret",
            "Keep what IAM's token signing key is made from in iam/iam-secret",
        )
        .tags(&["iam"])
        .after(["iam/namespace"])
        .run(move |ctx| async move { made_once(&ctx, &c, KEY_SECRET, "secret_key", 48).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "iam/smtp",
            "Keep the password of the mail account the codes come from in iam/iam-smtp",
        )
        .tags(&["iam"])
        .after(["iam/namespace"])
        .run(move |ctx| async move { smtp(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "iam/stripe",
            "Keep Stripe's key, the membership's price and the webhook's secret in iam/iam-stripe",
        )
        .tags(&["iam", "stripe"])
        .after(["iam/namespace", "iam/report"])
        .when(
            settings.stripe_key.is_some(),
            "no Stripe key in this run (STRIPE_SECRET_KEY, or stripe.secret_key in the default \
             store); iam-stripe stays as it is",
        )
        .run(move |ctx| async move { stripe(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "iam/uz-client",
            "Keep uz iam's client (public, back to the loopback address) in iam/oidc-clients",
        )
        .tags(&["iam"])
        .after(["iam/namespace"])
        .run(move |ctx| async move { put_client(&ctx, &c, UZ_CLIENT_ID, uz_client()).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "iam/uz-work-client",
            "Keep uz work's client (public, back to the loopback address) in iam/oidc-clients",
        )
        .tags(&["iam"])
        .after(["iam/namespace"])
        .run(move |ctx| async move {
            put_client(&ctx, &c, UZ_WORK_CLIENT_ID, uz_work_client()).await
        }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "iam/uz-kube-client",
            "Keep uz kube login's client (public, back to the loopback address) in iam/oidc-clients",
        )
        .tags(&["iam"])
        .after(["iam/namespace"])
        .run(move |ctx| async move {
            put_client(&ctx, &c, crate::kube::login::CLIENT_ID, uz_kube_client()).await
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "iam/pull-secret",
            "Keep the login to the cluster's registry in iam/registry",
        )
        .tags(&["iam"])
        .after(["iam/namespace"])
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

    let s = settings.clone();
    plan.add(
        Task::new("iam/dns", "Point IAM's name at the edge on Cloudflare")
            .tags(&["iam", "dns"])
            .after(["iam/report"])
            .when(
                settings.dns_target.is_some(),
                "iam_dns_target is not set; the name is yours to point at the edge",
            )
            .run(move |ctx| async move {
                let target = s.dns_target.as_deref().unwrap_or_default();
                dns(&ctx, s.host(), target, &s.dns_zone).await
            }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "iam/install",
            "Run IAM and its Postgres, two instances in two locations",
        )
        .tags(&["iam"])
        .after([
            "iam/db-secret",
            "iam/secret",
            "iam/smtp",
            "iam/stripe",
            "iam/pull-secret",
            // cert-manager asks Let's Encrypt as soon as the Gateway is
            // there, so the name has to resolve by then.
            "iam/dns",
            "hcloud_csi/storage-classes",
            cnpg::READY,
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
            "iam/verify",
            "Check IAM and its database run, have their certificate and answer",
        )
        .tags(&["iam"])
        .after(["iam/install"])
        .run(move |ctx| async move { verify(&ctx, &c, &s).await }),
    );

    plan.gate(
        start,
        settings.host.is_some(),
        &unset(cluster, "iam_host", "iam.clusterlean.com"),
    );
    Ok(())
}

async fn report(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    ctx.note(&format!(
        "https://{}: {} x{}, Postgres x{} ({}), {} of {} each",
        s.host(),
        s.image,
        s.replicas,
        s.db_instances,
        s.db_image,
        s.size,
        s.class
    ));
    ctx.note(&format!(
        "codes mailed from {} through {}:{}",
        s.smtp_user, s.smtp_host, s.smtp_port
    ));
    if let Some(owner) = &s.owner {
        ctx.note(&format!(
            "{owner} is made owner once they sign up at https://{}, while nobody is",
            s.host()
        ));
    }
    let class_known = cluster.storage_classes.iter().any(|c| c.name == s.class);
    if !class_known && s.class != GENERIC_CLASS && s.class != ANY_CLASS {
        bail!("the storage class {} does not exist", s.class);
    }
    if s.dns_target.is_none() {
        check_resolves(ctx, cluster, s.host()).await?;
    }
    Ok(Outcome::Ok)
}

/// Makes `name` with `key`, `len` random letters and digits, once. It is
/// never replaced.
async fn made_once(
    ctx: &Ctx,
    cluster: &Cluster,
    name: &str,
    key: &str,
    len: usize,
) -> Result<Outcome> {
    if secret_field(cluster, NAMESPACE, name, key).await.is_some() {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let value = password::generate(
        len,
        Charset {
            letters: true,
            digits: true,
            symbols: false,
        },
    )?;
    // `create`, not `apply`: apply would keep a copy in the last-applied
    // annotation.
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "namespace": NAMESPACE},
        "stringData": {key: value},
    });
    kubectl(ctx, cluster)
        .args(["create", "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// Writes `data` to the secret `name`, unless it has it already. The
/// values are read and written straight through kubectl's stdin, never
/// logged.
async fn keep(
    ctx: &Ctx,
    cluster: &Cluster,
    name: &str,
    kind: Option<&str>,
    data: &[(&str, &str)],
) -> Result<Outcome> {
    let mut same = true;
    let mut found = false;
    for (key, value) in data {
        let have = secret_field(cluster, NAMESPACE, name, key).await;
        found |= have.is_some();
        same &= have.as_deref() == Some(*value);
    }
    if same {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let data: serde_json::Map<String, Value> = data
        .iter()
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect();
    let mut secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "namespace": NAMESPACE},
        "stringData": data,
    });
    if let Some(kind) = kind {
        secret["type"] = json!(kind);
    }
    let verb = if found { "replace" } else { "create" };
    kubectl(ctx, cluster)
        .args([verb, "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

async fn db_secret(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let made = made_once(ctx, cluster, DB_SECRET, "password", 32).await?;
    let Some(password) = secret_field(cluster, NAMESPACE, DB_SECRET, "password").await else {
        // Under --check, not made yet.
        return Ok(made);
    };
    // The operator keeps the `iam` role's password to this one.
    let copied = keep(
        ctx,
        cluster,
        DB_AUTH_SECRET,
        Some("kubernetes.io/basic-auth"),
        &[("username", DB_USER), ("password", &password)],
    )
    .await?;
    Ok(made.and(copied))
}

/// This run's `SMTP_PASSWORD`, else the console's when IAM has none yet.
async fn smtp(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let password = match &s.smtp_password {
        Some(password) => password.clone(),
        None => {
            if secret_field(cluster, NAMESPACE, SMTP_SECRET, SMTP_PASSWORD)
                .await
                .is_some()
            {
                return Ok(Outcome::Ok);
            }
            match secret_field(
                cluster,
                CONSOLE_NAMESPACE,
                CONSOLE_SMTP_SECRET,
                SMTP_PASSWORD,
            )
            .await
            {
                Some(password) => {
                    ctx.note("the mail password is the console's (console/console-smtp)");
                    password
                }
                None => {
                    ctx.note(
                        "no SMTP_PASSWORD in this run's environment and none on the console: \
                         nobody can sign up or log in until there is one",
                    );
                    return Ok(Outcome::Ok);
                }
            }
        }
    };
    keep(
        ctx,
        cluster,
        SMTP_SECRET,
        None,
        &[(SMTP_PASSWORD, &password)],
    )
    .await
}

/// Stripe's key, the membership's price and the webhook endpoint's secret
/// in iam/iam-stripe: the price and the endpoint found at Stripe, or made
/// there, unless the run names them. Nothing is made under `--check`.
async fn stripe(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let Some(key) = &s.stripe_key else {
        return Ok(Outcome::Ok);
    };
    let have = |field: &'static str| secret_field(cluster, NAMESPACE, STRIPE_SECRET, field);
    let same_key = have(STRIPE_KEY).await.as_deref() == Some(key.as_str());
    let api = Stripe::new(key);
    ctx.note(if api.test_mode() {
        "paying through Stripe's sandbox (a test key): nobody is charged"
    } else {
        "paying through Stripe, live"
    });
    if ctx.check() {
        return Ok(if same_key {
            Outcome::Ok
        } else {
            Outcome::Changed
        });
    }
    let price = match &s.stripe_price {
        Some(price) => price.clone(),
        None => api.price().await?,
    };
    let webhook = match &s.stripe_webhook_secret {
        Some(secret) => Webhook {
            id: String::new(),
            secret: secret.clone(),
        },
        None => {
            let known = match (same_key, have(STRIPE_WEBHOOK_ID).await) {
                (true, Some(id)) => have(STRIPE_WEBHOOK_SECRET)
                    .await
                    .map(|secret| Webhook { id, secret }),
                _ => None,
            };
            let url = s.webhook_url();
            let (webhook, new) = api.webhook(&url, known.as_ref()).await?;
            if new {
                ctx.log(&format!("Stripe sends its events to {url} now"));
            }
            webhook
        }
    };
    let mut data = vec![
        (STRIPE_KEY, key.as_str()),
        (STRIPE_PRICE, price.as_str()),
        (STRIPE_WEBHOOK_SECRET, webhook.secret.as_str()),
    ];
    if !webhook.id.is_empty() {
        data.push((STRIPE_WEBHOOK_ID, webhook.id.as_str()));
    }
    keep(ctx, cluster, STRIPE_SECRET, None, &data).await
}

/// The fingerprint of iam/iam-stripe's keys, when it has all IAM reads.
async fn stripe_fingerprint(cluster: &Cluster) -> Option<String> {
    let mut all = String::new();
    for key in STRIPE_ENV {
        all.push_str(&secret_field(cluster, NAMESPACE, STRIPE_SECRET, key).await?);
        all.push('\0');
    }
    Some(fingerprint(&all))
}

/// What `install` applies on `cluster`: IAM, its database, and the
/// namespace kept to the edge once the edge is Envoy's.
fn applied(s: &Settings, cluster: &Cluster, smtp: Option<&str>, stripe: Option<&str>) -> Value {
    let manifest = envoy_gateway::with_traefik(s.manifest(smtp, stripe), cluster, &[s.site()]);
    envoy_gateway::guarded_gated(manifest, cluster, NAMESPACE, &[])
}

async fn install(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let smtp = secret_field(cluster, NAMESPACE, SMTP_SECRET, SMTP_PASSWORD)
        .await
        .map(|p| fingerprint(&p));
    let stripe = stripe_fingerprint(cluster).await;
    let manifest = applied(s, cluster, smtp.as_deref(), stripe.as_deref());
    let outcome = apply(ctx, cluster, &manifest.to_string()).await?;
    if ctx.check() || outcome == Outcome::Ok {
        return Ok(outcome);
    }
    // The first start makes the volumes, and IAM waits for its database.
    let waited = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "wait", "--for=condition=Ready"])
        .arg(format!("clusters.postgresql.cnpg.io/{DB}"))
        .arg("--timeout=600s")
        .any_code()
        .output()
        .await?;
    if !waited.success() {
        bail!("{DB} isn't ready: {}", waited.combined().trim());
    }
    let rollout = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "rollout", "status"])
        .arg(format!("statefulset/{NAME}"))
        .arg("--timeout=300s")
        .any_code()
        .output()
        .await?;
    if !rollout.success() {
        bail!(
            "statefulset/{NAME} isn't ready: {}\n(kubectl -n {NAMESPACE} logs statefulset/{NAME})",
            rollout.combined().trim()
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
        .arg(format!("statefulset/{NAME}"))
        .arg("--timeout=300s")
        .any_code()
        .read_only()
        .output()
        .await?;
    if !rollout.success() {
        bail!(
            "statefulset/{NAME} is not ready: {}",
            rollout.combined().trim()
        );
    }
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
            "the certificate for {} is not ready yet; once DNS points at the edge and the \
             {ISSUER} ClusterIssuer exists, cert-manager gets it \
             (kubectl -n {NAMESPACE} describe certificate {TLS_SECRET})",
            s.host()
        ));
        return Ok(Outcome::Ok);
    }
    let url = format!("https://{}/.well-known/openid-configuration", s.host());
    // graviola is pure Rust, see `kube::cloudflare::client`.
    let _ = rustls_graviola::default_provider().install_default();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    match client.get(&url).send().await {
        Ok(answer) if answer.status().is_success() => {
            ctx.log(&format!("{url} answers"));
        }
        Ok(answer) => ctx.note(&format!("{url} answers {}", answer.status())),
        Err(err) => ctx.note(&format!("{url} doesn't answer yet: {err}")),
    }
    if secret_field(cluster, NAMESPACE, SMTP_SECRET, SMTP_PASSWORD)
        .await
        .is_none()
    {
        ctx.note(&format!(
            "nobody can sign up or log in yet: the codes can't be mailed. Run again with \
             SMTP_PASSWORD set to the password of {}",
            s.smtp_user
        ));
    }
    if stripe_fingerprint(cluster).await.is_none() {
        ctx.note(&format!("paying for membership is off: {}", stripe::HINT));
    }
    Ok(Outcome::Ok)
}

/// Keeps a site's OpenID Connect client at IAM: its secret, made once at
/// random and kept in the site's own `own_ns`/`own_secret` (with
/// `own_data` making the secret's data from it), and its key in
/// iam/oidc-clients: `client` (the addresses, the permission or `anyone`,
/// ...) with the secret in it. Only that key changes; the other sites'
/// stay as they are.
pub(super) async fn keep_client(
    ctx: &Ctx,
    cluster: &Cluster,
    client_id: &str,
    own_ns: &str,
    own_secret: &str,
    own_data: impl Fn(&str) -> Value,
    client: Value,
) -> Result<Outcome> {
    let iam_ns = kubectl(ctx, cluster)
        .args(["get", "namespace", NAMESPACE, "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if !iam_ns.success() {
        bail!(
            "there is no {NAMESPACE} namespace for {client_id}'s client: \
             set up IAM first (uz kube sync -t iam)"
        );
    }
    let mut outcome = Outcome::Ok;
    let secret = match secret_field(cluster, own_ns, own_secret, "secret").await {
        Some(secret) => secret,
        None => {
            if ctx.check() {
                return Ok(Outcome::Changed);
            }
            let secret = password::generate(
                48,
                Charset {
                    letters: true,
                    digits: true,
                    symbols: false,
                },
            )?;
            // `create`, not `apply`: the secret is never replaced.
            let manifest = json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": own_secret, "namespace": own_ns},
                "stringData": own_data(&secret),
            });
            kubectl(ctx, cluster)
                .args(["create", "-f", "-"])
                .stdin(manifest.to_string())
                .output()
                .await?;
            ctx.log(&format!(
                "made {client_id}'s client secret in {own_ns}/{own_secret}"
            ));
            outcome = Outcome::Changed;
            secret
        }
    };
    let mut want = client;
    want["secret"] = json!(secret);
    match put_client(ctx, cluster, client_id, want).await? {
        Outcome::Ok => Ok(outcome),
        changed => Ok(changed),
    }
}

/// `uz iam`'s client (#186): public, with no secret, back to the loopback
/// address on any port, for staff (`iam.manage`). Its tokens manage only
/// after a passkey touch.
pub const UZ_CLIENT_ID: &str = "uz";

fn uz_client() -> Value {
    json!({
        "public": true,
        "redirect_uris": ["http://127.0.0.1/callback"],
        "permission": "iam.manage",
    })
}

/// `uz work`'s client (#222): public, with no secret, back to the loopback
/// address on any port, for whoever holds `work.read`. The API takes its
/// access tokens next to the console's, so a package's log names the
/// person at the terminal.
pub const UZ_WORK_CLIENT_ID: &str = "uz-work";

fn uz_work_client() -> Value {
    json!({
        "public": true,
        "redirect_uris": ["http://127.0.0.1/callback"],
        "permission": "work.read",
    })
}

/// `uz kube login`'s client (#153): public, with no secret, back to the
/// loopback address on any port, for whoever may open an admin shell. A
/// token of its own isn't a way into the cluster: the controllers' signer
/// wants the machine's key too.
fn uz_kube_client() -> Value {
    json!({
        "public": true,
        "redirect_uris": ["http://127.0.0.1/callback"],
        "permission": "shell.admin",
    })
}

/// Keeps `client_id`'s key in iam/oidc-clients as `want`; the other
/// sites' stay as they are.
async fn put_client(ctx: &Ctx, cluster: &Cluster, client_id: &str, want: Value) -> Result<Outcome> {
    let have = secret_field(cluster, NAMESPACE, OIDC_CLIENTS, client_id)
        .await
        .and_then(|v| serde_json::from_str::<Value>(&v).ok());
    if have.as_ref() == Some(&want) {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let clients = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "secret", OIDC_CLIENTS, "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?;
    let data = json!({client_id: want.to_string()});
    if clients.success() {
        kubectl(ctx, cluster)
            .args([
                "-n",
                NAMESPACE,
                "patch",
                "secret",
                OIDC_CLIENTS,
                "--type",
                "merge",
            ])
            .args(["--patch-file", "/dev/stdin"])
            .stdin(json!({"stringData": data}).to_string())
            .output()
            .await?;
    } else {
        let manifest = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": OIDC_CLIENTS, "namespace": NAMESPACE},
            "stringData": data,
        });
        kubectl(ctx, cluster)
            .args(["create", "-f", "-"])
            .stdin(manifest.to_string())
            .output()
            .await?;
    }
    ctx.log(&format!(
        "{NAMESPACE}/{OIDC_CLIENTS} has the {client_id} client"
    ));
    Ok(Outcome::Changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            host: Some("iam.example.com".into()),
            image: "registry.example.com/uzcode-iam:latest".into(),
            registry: Some("registry.example.com".into()),
            replicas: 2,
            size: "10Gi".into(),
            class: ANY_CLASS.into(),
            db_instances: 2,
            db_image: DB_IMAGE.into(),
            dns_target: None,
            dns_zone: "example.com".into(),
            home: "https://example.com".into(),
            site: "https://uzcode.ai".into(),
            owner: None,
            brand: None,
            smtp_host: "mail.example.com".into(),
            smtp_port: 465,
            smtp_user: "no-reply@example.com".into(),
            smtp_password: None,
            stripe_key: None,
            stripe_price: None,
            stripe_webhook_secret: None,
            staff_from: vec!["198.51.100.7".parse().unwrap()],
            runtime_class: None,
        }
    }

    #[test]
    fn the_management_api_is_only_for_the_bastions() {
        let objects = settings().site().objects();
        let find = |kind: &str, name: &str| {
            objects
                .iter()
                .find(|o| o["kind"] == kind && o["metadata"]["name"] == name)
                .unwrap_or_else(|| panic!("no {kind} {name}"))
        };
        let hidden = &find("HTTPRoute", "iam")["spec"]["rules"][1];
        assert_eq!(
            hidden["matches"][0]["path"],
            json!({"type": "PathPrefix", "value": "/iam"})
        );
        let served = find("HTTPRoute", "iam-staff");
        assert_eq!(served["spec"]["hostnames"], json!(["iam.example.com"]));
        // Through the gate, as the site's own routes (#10).
        for route in ["iam", "iam-staff"] {
            for rule in find("HTTPRoute", route)["spec"]["rules"]
                .as_array()
                .unwrap()
            {
                for b in rule["backendRefs"].as_array().into_iter().flatten() {
                    assert_eq!(b["port"], mesh::PORT, "{route}");
                }
            }
        }
        assert_eq!(
            find("SecurityPolicy", "iam-staff")["spec"]["authorization"]["rules"][0]["principal"]["clientCIDRs"],
            json!(["198.51.100.7/32"])
        );
    }

    #[test]
    fn the_manifest_has_iam_its_database_and_its_site() {
        let manifest = settings().manifest(Some("abc"), Some("def"));
        let items = manifest["items"].as_array().unwrap();
        let kinds: Vec<&str> = items.iter().map(|i| i["kind"].as_str().unwrap()).collect();
        for kind in ["Cluster", "StatefulSet", "Service", "Gateway", "HTTPRoute"] {
            assert!(kinds.contains(&kind), "{kinds:?}");
        }
        let sts = items.iter().find(|i| i["kind"] == "StatefulSet").unwrap();
        let spec = &sts["spec"]["template"]["spec"];
        assert_eq!(spec["imagePullSecrets"][0]["name"], PULL_SECRET);
        let env = spec["containers"][0]["env"].as_array().unwrap();
        let value = |name: &str| {
            env.iter()
                .find(|e| e["name"] == name)
                .map(|e| e["value"].clone())
                .unwrap()
        };
        assert_eq!(value("UZ_IAM_PUBLIC_URL"), "https://iam.example.com");
        assert_eq!(
            value("UZ_IAM_DATABASE_URL"),
            "postgres://iam:$(DB_PASSWORD)@iam-db-rw:5432/iam"
        );
        assert_eq!(
            sts["spec"]["template"]["metadata"]["annotations"][SMTP_FINGERPRINT],
            "abc"
        );
        // Paying is on once iam/iam-stripe has the keys; a change restarts IAM.
        assert_eq!(
            sts["spec"]["template"]["metadata"]["annotations"][STRIPE_FINGERPRINT],
            "def"
        );
        let stripe = env
            .iter()
            .find(|e| e["name"] == "UZ_IAM_STRIPE_WEBHOOK_SECRET")
            .unwrap();
        assert_eq!(stripe["valueFrom"]["secretKeyRef"]["name"], STRIPE_SECRET);
        assert_eq!(stripe["valueFrom"]["secretKeyRef"]["optional"], true);
        assert_eq!(
            settings().webhook_url(),
            "https://iam.example.com/stripe/webhook"
        );
        // Without iam_owner and iam_brand, IAM's own defaults.
        for name in ["UZ_IAM_FIRST_OWNER", "UZ_IAM_BRAND"] {
            assert!(!env.iter().any(|e| e["name"] == name), "{name}");
        }
        let db = items.iter().find(|i| i["kind"] == "Cluster").unwrap();
        assert_eq!(db["spec"]["bootstrap"]["initdb"]["database"], "iam");
        assert_eq!(db["spec"]["instances"], 2);
        let gateway = items.iter().find(|i| i["kind"] == "Gateway").unwrap();
        assert_eq!(
            gateway["spec"]["listeners"][0]["hostname"],
            "iam.example.com"
        );
        // The edge goes through the gate, by the Envoys' certificate (#10).
        let service = items.iter().find(|i| i["kind"] == "Service").unwrap();
        assert_eq!(
            service["spec"]["ports"],
            json!([{"name": mesh::PORT_NAME, "port": mesh::PORT, "targetPort": mesh::PORT_NAME}])
        );
        assert!(items.iter().any(|i| i["kind"] == "BackendTLSPolicy"));
        assert_eq!(spec["initContainers"][0]["name"], "mesh-gate");
    }

    #[test]
    fn iam_runs_on_gvisor_when_there_is_a_class() {
        let spec = |s: &Settings| {
            let m = s.manifest(None, None);
            m["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["kind"] == "StatefulSet")
                .unwrap()["spec"]["template"]["spec"]
                .clone()
        };
        assert!(spec(&settings()).get("runtimeClassName").is_none());
        let on = Settings {
            runtime_class: Some("gvisor".into()),
            ..settings()
        };
        assert_eq!(spec(&on)["runtimeClassName"], "gvisor");
    }

    /// A company's own IAM (#205): the person it's for is its first owner,
    /// and it goes by the company's name.
    #[test]
    fn a_companys_iam_has_its_first_owner_and_its_name() {
        let s = Settings {
            host: Some("iam.mycompany.com".into()),
            owner: Some("ada@mycompany.com".into()),
            brand: Some("My Company".into()),
            site: "https://uz.mycompany.com".into(),
            ..settings()
        };
        let manifest = s.manifest(None, None);
        let sts = manifest["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == "StatefulSet")
            .unwrap();
        let env = sts["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
        let value = |name: &str| env.iter().find(|e| e["name"] == name).unwrap()["value"].clone();
        assert_eq!(value("UZ_IAM_PUBLIC_URL"), "https://iam.mycompany.com");
        assert_eq!(value("UZ_IAM_FIRST_OWNER"), "ada@mycompany.com");
        assert_eq!(value("UZ_IAM_BRAND"), "My Company");
        assert_eq!(value("UZ_IAM_SITE_URL"), "https://uz.mycompany.com");
    }

    #[test]
    fn the_zone_is_the_parent_of_the_name() {
        assert_eq!(zone_of("iam.clusterlean.com"), "clusterlean.com");
        assert_eq!(zone_of("clusterlean.com"), "clusterlean.com");
    }

    #[test]
    fn holds_no_kubernetes_api_token() {
        let m = settings().manifest(Some("abc"), Some("def"));
        assert_eq!(crate::kube::roles::tokens::workload_specs(&m).len(), 1);
        assert_eq!(
            crate::kube::roles::tokens::problems(&m),
            Vec::<String>::new()
        );
        // The database's pods, which the operator makes, keep theirs.
        assert!(crate::kube::roles::tokens::may_mount(
            NAMESPACE,
            &format!("Cluster/{DB}")
        ));
    }

    #[test]
    fn nothing_but_the_edge_and_the_operator_comes_in() {
        use crate::kube::roles::netpol;
        let m = applied(&settings(), &Cluster::default(), None, None);
        assert_eq!(netpol::problems(&m, &[NAMESPACE]), Vec::<String>::new());
        let edge = netpol::find(&m, NAMESPACE, envoy_gateway::EDGE_ONLY).unwrap();
        // The Envoys on the gate's port only.
        assert_eq!(
            edge["spec"]["ingress"][0]["ports"],
            json!([{"port": mesh::PORT, "protocol": "TCP"}])
        );
        assert!(netpol::find(&m, NAMESPACE, "from-the-cnpg-operator").is_some());
    }
}
