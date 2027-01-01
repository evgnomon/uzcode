// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `console`: uzcode.ai itself, the landing page, sign up and log
//! in (`lib/console`), and the uzcode API behind it (`lib/api`), with their
//! Postgres.
//!
//! The API holds everything with state: sessions, hosts and the rest of
//! what uzcode.ai keeps (identities and billing are IAM's). It runs as the StatefulSet `api` (so each instance keeps its name,
//! `api-0`, `api-1`, ..., which its tasks are filed under) on
//! `https://api.<console_host>`, with its own `api` database on the same
//! Postgres, which it makes and migrates itself. The console's pages call
//! it straight from the browser; the console only renders pages.
//!
//! Postgres, `console-db`, is a CloudNativePG `Cluster` (#109, the
//! [`cnpg`](super::cnpg) operator): a primary and a streaming replica, each
//! on its own Hetzner Cloud Volume (the `hcloud-volumes-any` class of
//! [`hcloud_csi`](super::hcloud_csi)), on two workers in two locations
//! where there are, with the operator's PodDisruptionBudgets. A node
//! that's drained (`uz kube group`'s rotations) has its primary switched
//! over to the replica first, in seconds; a primary that dies is failed
//! over to the replica by itself. The API reaches whichever is primary at
//! `console-db-rw`.
//!
//! A cluster from before had Postgres as one Deployment on one volume
//! (claim `console-db-data`). The first run with the operator moves it
//! over without losing a row: the API stops (it is the one writer), the
//! new cluster imports every database and the `console` role from the old
//! Postgres (`pg_dump`), the rows of every table are counted on both
//! sides, and only when they match does the API come back on the new one;
//! the old Deployment goes then. Its volume is kept, as the copy from
//! before the move. The console itself holds nothing and runs as several
//! replicas on the workers.
//!
//! It answers on `https://<console_host>` through the edge
//! ([`envoy_gateway`](super::envoy_gateway)), with a Let's Encrypt
//! certificate from its `letsencrypt` ClusterIssuer. The Envoys reach the
//! console and the API through their gates only, by their certificate
//! ([`mesh`](super::mesh), #10); the console calls the API on its own port,
//! inside the namespace. With `console_dns_target` the role
//! keeps the name a CNAME to it on Cloudflare's API; otherwise point it at
//! the workers yourself (`lib/infra/dns.sh <console_host>`).
//!
//! The console and the API run on gVisor's kernel, network stack and all
//! (`console_gvisor`, see [`sandbox`](super::sandbox), #237): both parse
//! what comes in from the internet, and nothing port-forwards to them.
//! Postgres stays on runc; only the API reaches it.
//!
//! Variables (`-e` or the user config):
//!
//! * `console_host`: the name the console answers on, e.g. `uzcode.ai`.
//!   Without it the role does nothing.
//! * `console_old_hosts`: names the console answered on before, kept while
//!   people move over, e.g. `[old.example]`. Each sends its pages to the
//!   same path on `console_host` with a 301, and its `api.` name keeps
//!   serving the API as it was (hosts out there call it, and a redirect
//!   can't carry their POSTs and websockets).
//! * `console_image`: the image `make -C lib/console push` pushed (default:
//!   `<registry_host>/uzcode-console:latest` when the cluster has
//!   [`registry`](super::registry), else
//!   `ghcr.io/evgnomon/uzcode-console:latest`). Pin a tag to roll out a
//!   given build; `:latest` is pulled again on every restart. An image on
//!   `registry_host` is pulled with the registry's login, which the role
//!   copies into console/registry.
//! * `console_replicas`: (default: 2).
//! * `console_api_image`: the image `make -C lib/api push` pushed (default:
//!   `<registry_host>/uzcode-api:latest`, else
//!   `ghcr.io/evgnomon/uzcode-api:latest`).
//! * `console_api_replicas`: (default: 2).
//! * `console_db_size`: each database instance's volume size (default:
//!   10Gi, Hetzner's smallest). It can grow later, never shrink.
//! * `console_db_instances`: Postgres instances, a primary and its
//!   replicas (default: 2).
//! * `console_db_image`: the Postgres image (default: CloudNativePG's
//!   PostgreSQL 17). A new minor version rolls out replica first, then a
//!   switchover.
//! * `console_storage_class`: (default: `hcloud-volumes-any`). A class
//!   pinned to one location keeps both instances there.
//! * `console_dns_target`, `console_dns_zone`: as `forgejo_dns_target` and
//!   `forgejo_dns_zone` in [`forgejo`](super::forgejo).
//!
//! * `console_services_url`: where services on uzcode are offered, for a
//!   company that has such a page (ours: `https://clusterlean.com/uzcode/`):
//!   the menu's "Services", and where `/pricing` goes. The pages name no
//!   price themselves (ADR-0007).
//! * `console_privacy_url`: your own privacy notice, for a console that isn't
//!   ours: the footer, the sign-up page and `/privacy` go there. Without it
//!   they show the one of uzcode.ai.
//!
//! Both are kept in the ConfigMap console/console-links, a key per link, which
//! is what the console reads: without its variable a link stays as it is
//! there, and an empty one takes it away.
//!
//! The other links out go by what the cluster has already: work packages'
//! issues and commits are on `https://<forgejo_host>`, and "Source on ..." is
//! your `uzcode_repo` ([`crate::endpoints`]), whose forge is also the one of
//! the work packages without a `forgejo_host`. Ours, unless set.
//!
//! Paying for membership is IAM's (the [`iam`](super::iam) role keeps the
//! Stripe keys); uzcode.ai sends people to its membership page.
//!
//! The API mails a parked work package to the person who approved it, and
//! nothing else to anyone. It comes from
//! `console_smtp_user` (default `no-reply@<console_dns_zone>`) through
//! `console_smtp_host` (default `mail_host`, else `mail.clusterlean.net`) on
//! `console_smtp_port` (default 465). The account's password comes from
//! `SMTP_PASSWORD` in the environment of a run, kept in
//! console/console-smtp. Until it is there nothing is mailed. The codes of
//! sign ups and logins are IAM's to mail, from the same account unless its
//! role says otherwise.
//!
//! The database password is made once, at random, and kept in
//! console/console-db: the secret is the source of truth, and
//! console/console-db-auth is its copy in the form the operator reads
//! (`kubernetes.io/basic-auth`), which it keeps the `console` role's
//! password to. So is the key the
//! API encrypts what it stores for users with, in console/api-secret.
//!
//! People log in to the console at the cluster's own IAM
//! (`https://<iam_host>`, the [`iam`](super::iam) role, #171), so a
//! console needs `iam_host` too: there's no falling back to
//! iam.clusterlean.com, as no customer's cluster may depend on ours
//! (ADR-0004, #205). The API is the OpenID Connect client
//! `uzcode-console` there, which anyone with an identity may log in to, and
//! whose first login starts the trial. The role keeps the client in
//! iam/oidc-clients and its secret in console/iam-client, which the API
//! reads; the API asks IAM what each identity holds with it too.
//!
//! On a cluster that runs Forgejo too (`forgejo_host`), work packages label
//! their linked issues with their state (#224): the role makes the Forgejo
//! account `uz-work` they do it as, a site admin so it reaches
//! every repo's issues, with one token that may touch issues only
//! (`write:issue`), kept in console/forgejo-work for the API. And it makes
//! the one drive works under, `uz-drive`, which sees and writes nothing by
//! itself: the API lets it into the repositories a package names, and
//! merges what's accepted, with a second token of `uz-work`'s for
//! repositories. What drive writes on issues goes through the API as well,
//! with a token of `uz-drive`'s for issues only. All three are kept in
//! console/forgejo-drive.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::endpoints::Repo;
use crate::kube::cluster::{CONTROL_PLANE, Cluster};
use crate::kube::groups;
use crate::kube::roles::cnpg;
use crate::kube::roles::envoy_gateway::{
    self, Exposure, ISSUER, Leftovers, Site, Staff, StaffPath, forget_traefik,
};
use crate::kube::roles::forgejo::{self, bytes, check_resolves, dns, volume_workers};
use crate::kube::roles::ha::{self, HOST_KEY, REGION_KEY};
use crate::kube::roles::hcloud_csi::{ANY_CLASS, DRIVER, GENERIC_CLASS, PROVIDER, PROVIDER_KEY};
use crate::kube::roles::iam::keep_client;
use crate::kube::roles::registry::{AUTH_SECRET, NAMESPACE as REGISTRY_NAMESPACE};
use crate::kube::roles::{mesh, sandbox};
use crate::kube::{apply, get_json, kubectl, restricted_container, restricted_pod, unset, var};
use crate::password::{self, Charset};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const NAMESPACE: &str = "console";
/// What the edge's WAF (Coraza, see [`envoy_gateway`](super::envoy_gateway))
/// skips on the console's sites, before the Core Rule Set. A heartbeat's
/// body is uzcoded's own status JSON, sent with the host's token: its
/// module names (`ssh`) and free-text details read as Unix commands to
/// the CRS (932250), which would turn every host's heartbeat down. The
/// URI and headers are still checked. The API takes `DELETE` (closing a
/// workspace, removing a host), which the CRS turns down unless it is one
/// of `tx.allowed_methods` (911100); set here, before the CRS's own
/// default (901160) would be. A work package's words (`/work`: prompts,
/// answers, comments, drive's summaries) name commands and quote code, like
/// a forge's, so their bodies aren't read either: a hand-in turned down here
/// left its package in progress. Who may write them is the API's to check.
/// That's on the API's names only (`api.`, the first rule of the chain): the
/// console's own site has a page at `/work`, which takes no text.
pub(super) const WAF_DIRECTIVES: &[&str] = &[
    r#"SecRule REQUEST_FILENAME "@streq /hosts/heartbeat" "id:10100,phase:1,pass,nolog,ctl:requestBodyAccess=Off""#,
    r#"SecRule REQUEST_HEADERS:Host "@rx (?i)^api\." "id:10102,phase:1,pass,nolog,chain""#,
    r#"SecRule REQUEST_FILENAME "@rx ^/work(/|$)" "ctl:requestBodyAccess=Off""#,
    r#"SecAction "id:10101,phase:1,pass,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'""#,
];
const NAME: &str = "console";
/// The CloudNativePG Cluster; before it, a Deployment and its Service.
pub const DB: &str = "console-db";
/// CloudNativePG's PostgreSQL, the major version the Deployment had.
pub const DB_IMAGE: &str = "ghcr.io/cloudnative-pg/postgresql:17.12-standard-trixie";
/// The Service the operator keeps on the primary.
const DB_HOST: &str = "console-db-rw";
/// The CloudNativePG API.
const DB_API: &str = "postgresql.cnpg.io/v1";
/// console/console-db's password as the operator reads it.
const DB_AUTH_SECRET: &str = "console-db-auth";
/// The ConfigMap with the console's links, each under the name of the
/// environment variable the console reads it from.
const LINKS: &str = "console-links";
const SERVICES_URL: &str = "SERVICES_URL";
const PRIVACY_URL: &str = "PRIVACY_URL";
/// The name the Cluster gives the Postgres from before, which it imports.
const DB_SOURCE: &str = "deployment";
/// The console image's `node` user.
const UID: u32 = 1000;
/// The API's: nobody.
const API_UID: u32 = 65534;
pub const DB_USER: &str = "console";
/// The Deployment's claim, kept after the move.
const CLAIM: &str = "console-db-data";
pub const DB_SECRET: &str = "console-db";
const SMTP_SECRET: &str = "console-smtp";
/// The environment variable with the mail account's password.
const SMTP_PASSWORD: &str = "SMTP_PASSWORD";
/// The annotation on console-smtp and the pods that says which password they have.
const SMTP_FINGERPRINT: &str = "uzcode.ai/smtp-fingerprint";
/// The login to `registry_host` the pods pull the console's image with.
const PULL_SECRET: &str = "registry";
const TLS_SECRET: &str = "console-tls";
/// The API: its StatefulSet, Service and Gateway, its database on console-db.
const API: &str = "api";
const API_PORT: u16 = 8000;
const API_TLS_SECRET: &str = "api-tls";
/// The key the API encrypts users' stored secrets with; made once.
const API_SECRET: &str = "api-secret";
/// The client the API is at IAM, and the secret its secret is kept in.
const IAM_CLIENT: &str = "uzcode-console";
const IAM_CLIENT_SECRET: &str = "iam-client";
/// The Forgejo account work packages tell their issues as, and the secret
/// its token is kept in.
const WORK_ACCOUNT: &str = "uz-work";
const FORGEJO_SECRET: &str = "forgejo-work";
/// Drive's own Forgejo account: `iam::DRIVE_USERNAME`, as the API has it.
const DRIVE_ACCOUNT: &str = "uz-drive";
/// The tokens drive's own Forgejo account works with: its own for
/// repositories (`token`) and for issues (`issue`), and the one that lets it
/// in and merges what's accepted (`merge`).
const FORGEJO_DRIVE_SECRET: &str = "forgejo-drive";
/// What's in it, and what the API knows each as.
const DRIVE_TOKENS: [(&str, &str); 3] = [
    ("DRIVE", "token"),
    ("MERGE", "merge"),
    ("ISSUE", ISSUE_TOKEN),
];
/// The one of `uz-drive` for issues, which came after the others.
const ISSUE_TOKEN: &str = "issue";
const PORT: u16 = 8080;
const DB_PORT: u16 = 5432;

/// The zone a console name is in, when the user didn't say: uzcode.ai is a
/// zone of its own; www.uzcode.ai is in it.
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
    /// `console_old_hosts`: they redirect to `host`.
    pub old_hosts: Vec<String>,
    /// The old hosts' `api.` names: they serve the API still.
    pub old_api_hosts: Vec<String>,
    pub image: String,
    /// `registry_host`, the cluster's own registry, when there is one.
    pub registry: Option<String>,
    pub replicas: u32,
    pub api_image: String,
    pub api_replicas: u32,
    pub size: String,
    pub class: String,
    /// `console_db_instances`: the primary and its replicas.
    pub db_instances: u32,
    pub db_image: String,
    /// The CNAME target for `host`, when the role manages its record.
    pub dns_target: Option<String>,
    pub dns_zone: String,
    /// Where the login codes are mailed from.
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_user: String,
    /// `SMTP_PASSWORD` from this run's environment.
    pub smtp_password: Option<String>,
    /// IAM, where people log in: `https://<iam_host>`.
    pub iam_url: String,
    /// Where staff calls come from: the bastions' Floating IPs
    /// ([`groups::bastion_ips`]).
    pub staff_from: Vec<IpAddr>,
    /// The RuntimeClass the console and the API run with
    /// ([`sandbox::Settings::console_class`], #237): gVisor, or runc
    /// without one.
    pub runtime_class: Option<String>,
    /// `forgejo_host`: Forgejo on this cluster, whose issues work packages
    /// tell how they move (#224).
    pub forgejo_host: Option<String>,
    /// `console_services_url`: where services on uzcode are offered; empty
    /// takes the link away, `None` leaves it as the cluster has it.
    pub services_url: Option<String>,
    /// `console_privacy_url`: the owner's privacy notice, as `services_url`.
    pub privacy_url: Option<String>,
    /// `uzcode_repo` ([`crate::endpoints`]): whose releases the API's
    /// install script takes uzcoded from, and the source the pages link to.
    pub repo: Repo,
}

/// What only staff call on the API: writing the catalog every user shares
/// (`catalog.sync`), served only to the mesh (ADR-0001's `staff` zone,
/// #185).
pub const API_STAFF_PATHS: &[StaffPath] = &[StaffPath::Exact("/servers/sync")];

/// Where the console's people log in: the cluster's own IAM, `iam_host`
/// (ADR-0004, #205). Never someone else's by default: a console without
/// `iam_host` would quietly send its people to iam.clusterlean.com.
fn iam_url(console_host: Option<&str>, iam_host: Option<&str>) -> Result<String> {
    match (console_host, iam_host) {
        (_, Some(iam)) => Ok(format!("https://{iam}")),
        (None, None) => Ok(String::new()),
        (Some(console), None) => bail!(
            "console_host is {console}, but iam_host isn't set: the console logs \
             in at the cluster's own IAM, so set iam_host too (e.g. iam.{})",
            zone_of(console)
        ),
    }
}

/// The link `name` (`console_services_url`) as given, when it's an address a
/// browser can go to or empty.
fn link_url(name: &str, given: Option<String>) -> Result<Option<String>> {
    let given = given.map(|url| url.trim().to_string());
    if let Some(url) = &given
        && !url.is_empty()
        && !["https://", "http://"].iter().any(|s| url.starts_with(s))
    {
        bail!("{name} is {url}, which isn't an http(s) address");
    }
    Ok(given)
}

impl Settings {
    pub fn load(vars: &Vars) -> Result<Settings> {
        let name = |v: Option<String>| {
            v.map(|n| n.trim().trim_end_matches('.').to_lowercase())
                .filter(|n| !n.is_empty())
        };
        let host = name(var(vars, "console_host")?);
        let old_hosts: Vec<String> = var::<Vec<String>>(vars, "console_old_hosts")?
            .unwrap_or_default()
            .into_iter()
            .filter_map(|h| name(Some(h)))
            .filter(|h| Some(h) != host.as_ref())
            .collect();
        let old_api_hosts = old_hosts.iter().map(|h| format!("api.{h}")).collect();
        let dns_target = name(var(vars, "console_dns_target")?);
        if dns_target.is_some() && dns_target == host {
            bail!("console_dns_target can't be console_host itself");
        }
        let dns_zone = name(var(vars, "console_dns_zone")?)
            .unwrap_or_else(|| zone_of(host.as_deref().unwrap_or_default()));
        let replicas = var(vars, "console_replicas")?.unwrap_or(2);
        if replicas == 0 {
            bail!("console_replicas has to be at least 1");
        }
        let api_replicas = var(vars, "console_api_replicas")?.unwrap_or(2);
        if api_replicas == 0 {
            bail!("console_api_replicas has to be at least 1");
        }
        let db_instances = var(vars, "console_db_instances")?.unwrap_or(2);
        if db_instances == 0 {
            bail!("console_db_instances has to be at least 1");
        }
        let registry = name(var(vars, "registry_host")?);
        let image = var(vars, "console_image")?.unwrap_or_else(|| match &registry {
            Some(registry) => format!("{registry}/uzcode-console:latest"),
            None => "ghcr.io/evgnomon/uzcode-console:latest".into(),
        });
        let api_image = var(vars, "console_api_image")?.unwrap_or_else(|| match &registry {
            Some(registry) => format!("{registry}/uzcode-api:latest"),
            None => "ghcr.io/evgnomon/uzcode-api:latest".into(),
        });
        let smtp_user =
            name(var(vars, "console_smtp_user")?).unwrap_or_else(|| format!("no-reply@{dns_zone}"));
        let iam_url = iam_url(host.as_deref(), name(var(vars, "iam_host")?).as_deref())?;
        let link = |name: &str| link_url(name, var(vars, name)?);
        Ok(Settings {
            host,
            old_hosts,
            old_api_hosts,
            image,
            registry,
            replicas,
            api_image,
            api_replicas,
            size: var(vars, "console_db_size")?.unwrap_or_else(|| "10Gi".into()),
            class: var(vars, "console_storage_class")?.unwrap_or_else(|| ANY_CLASS.into()),
            db_instances,
            db_image: var(vars, "console_db_image")?.unwrap_or_else(|| DB_IMAGE.into()),
            dns_target,
            dns_zone,
            smtp_host: name(var(vars, "console_smtp_host")?)
                .or(name(var(vars, "mail_host")?))
                .unwrap_or_else(|| "mail.clusterlean.net".into()),
            smtp_port: var(vars, "console_smtp_port")?.unwrap_or(465),
            smtp_user,
            smtp_password: std::env::var(SMTP_PASSWORD)
                .ok()
                .filter(|p| !p.trim().is_empty()),
            iam_url,
            staff_from: Vec::new(),
            runtime_class: None,
            forgejo_host: name(var(vars, "forgejo_host")?),
            services_url: link("console_services_url")?,
            privacy_url: link("console_privacy_url")?,
            repo: vars.endpoints.repo.clone(),
        })
    }

    /// The links this run was told, by their key in console/console-links;
    /// an empty one is to go.
    fn links(&self) -> Vec<(&'static str, &str)> {
        [
            (SERVICES_URL, &self.services_url),
            (PRIVACY_URL, &self.privacy_url),
        ]
        .into_iter()
        .filter_map(|(key, url)| Some((key, url.as_deref()?)))
        .collect()
    }

    /// The cluster's registry, when an image comes from it.
    pub fn pull_registry(&self) -> Option<&str> {
        self.registry.as_deref().filter(|r| {
            let ours = format!("{r}/");
            self.image.starts_with(&ours) || self.api_image.starts_with(&ours)
        })
    }

    /// The name the API answers on: `api.<console_host>`.
    pub fn api_host(&self) -> String {
        format!("api.{}", self.host.as_deref().unwrap_or_default())
    }

    /// The console's and the API's names, new and old, each with its zone:
    /// those the role keeps in DNS.
    pub fn names(&self) -> Vec<(String, String)> {
        let host = self.host.clone().unwrap_or_default();
        let mut names = vec![
            (host, self.dns_zone.clone()),
            (self.api_host(), self.dns_zone.clone()),
        ];
        for old in &self.old_hosts {
            names.push((old.clone(), zone_of(old)));
            names.push((format!("api.{old}"), zone_of(old)));
        }
        names
    }

    /// The SMTP password as console/console-smtp keeps it, when this run has it.
    pub fn smtp(&self) -> Option<Vec<(String, String)>> {
        let password = self.smtp_password.clone()?;
        Some(vec![(SMTP_PASSWORD.to_string(), password)])
    }

    /// The fingerprint of the SMTP password, when this run has it.
    pub fn smtp_fingerprint(&self) -> Option<String> {
        fingerprint(&self.smtp()?)
    }

    /// Everything the console is, as one kubectl `List`, with each
    /// database instance's volume at `size` and the Cluster's `bootstrap`
    /// (see [`Bootstrap`]). `smtp_fingerprint` is that of
    /// console/console-smtp, so a change to it restarts the console.
    pub fn manifest(
        &self,
        size: &str,
        smtp_fingerprint: Option<&str>,
        bootstrap: &Bootstrap,
    ) -> Value {
        let host = self.host.as_deref().unwrap_or_default();
        let meta = |name: &str| json!({"name": name, "namespace": NAMESPACE});
        let db_password = json!({"secretKeyRef": {"name": DB_SECRET, "key": "password"}});
        let workers = |hetzner: bool| {
            let mut exprs = vec![json!({"key": CONTROL_PLANE, "operator": "DoesNotExist"})];
            if hetzner {
                // Hetzner Cloud ones, which volumes reach.
                exprs.push(json!({"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]}));
            }
            json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                "nodeSelectorTerms": [{"matchExpressions": exprs}]
            }}})
        };

        let db = self.db_cluster(size, bootstrap, &workers(true)["nodeAffinity"]);
        // The operator asks each instance for its status, and the
        // namespace takes nothing from the rest of the cluster otherwise.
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

        let api_host = self.api_host();
        let link = |key: &str| {
            json!({"name": key, "valueFrom": {"configMapKeyRef": {
                "name": LINKS, "key": key, "optional": true,
            }}})
        };
        let mut env = vec![
            json!({"name": "PUBLIC_URL", "value": format!("https://{host}")}),
            json!({"name": "API_URL", "value": format!("https://{api_host}")}),
            json!({"name": "API_INTERNAL_URL", "value": format!("http://{API}:{API_PORT}")}),
            link(SERVICES_URL),
            link(PRIVACY_URL),
            // The rest is for consoles from before the API, until the new
            // one has rolled out; it no longer reads them.
            json!({"name": "PGHOST", "value": DB_HOST}),
            json!({"name": "PGPORT", "value": DB_PORT.to_string()}),
            json!({"name": "PGUSER", "value": DB_USER}),
            json!({"name": "PGDATABASE", "value": DB_USER}),
            json!({"name": "PGPASSWORD", "valueFrom": db_password}),
        ];
        if let Some(forge) = &self.forgejo_host {
            env.push(json!({"name": "FORGE_URL", "value": format!("https://{forge}")}));
        }
        if self.repo != Repo::default() {
            env.push(json!({"name": "REPO_URL", "value": self.repo.url()}));
        }
        env.extend([
            json!({"name": "SMTP_HOST", "value": self.smtp_host}),
            json!({"name": "SMTP_PORT", "value": self.smtp_port.to_string()}),
            json!({"name": "SMTP_USER", "value": self.smtp_user}),
            json!({"name": SMTP_PASSWORD, "valueFrom": {"secretKeyRef": {
                "name": SMTP_SECRET, "key": SMTP_PASSWORD, "optional": true,
            }}}),
        ]);
        let mut console = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": NAME, "namespace": NAMESPACE, "labels": {"app": NAME}},
            "spec": {
                "replicas": self.replicas,
                "selector": {"matchLabels": {"app": NAME}},
                "template": {
                    "metadata": {
                        "labels": {"app": NAME},
                        "annotations": {
                            SMTP_FINGERPRINT: smtp_fingerprint.unwrap_or("none"),
                        },
                    },
                    "spec": {
                        "affinity": workers(false),
                        // No Kubernetes API token: the console reaches the
                        // hosts through the API and the daemons' relay only.
                        "automountServiceAccountToken": false,
                        "securityContext": restricted_pod(UID),
                        // Never two on one node, and across locations.
                        "topologySpreadConstraints": ha::spread(&json!({"app": NAME})),
                        "containers": [{
                            "name": NAME,
                            "image": self.image,
                            "imagePullPolicy": if self.image.ends_with(":latest") { "Always" } else { "IfNotPresent" },
                            "ports": [{"containerPort": PORT, "name": "http"}],
                            "env": env,
                            "readinessProbe": {"httpGet": {"path": "/healthz", "port": PORT}},
                            "livenessProbe": {
                                "httpGet": {"path": "/healthz", "port": PORT},
                                "initialDelaySeconds": 30,
                                "periodSeconds": 20,
                                "failureThreshold": 6,
                            },
                            "securityContext": read_only(),
                            "resources": {
                                "requests": {"cpu": "50m", "memory": "96Mi"},
                                "limits": {"memory": "384Mi"},
                            },
                        }],
                    },
                },
            },
        });
        let class = self.runtime_class.as_deref();
        sandbox::put_on(&mut console["spec"]["template"]["spec"], class);
        let [gate, api_gate] = self.gates();
        gate.add_to(&mut console);
        let service = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta(NAME),
            "spec": {
                "selector": {"app": NAME},
                // The gate only: the console's own port takes nothing from
                // the edge.
                "ports": [gate.service_port()],
            },
        });
        let mut api = self.api_manifest(smtp_fingerprint);
        if self.pull_registry().is_some() {
            console["spec"]["template"]["spec"]["imagePullSecrets"] =
                json!([{"name": PULL_SECRET}]);
            api["spec"]["template"]["spec"]["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
        }
        sandbox::put_on(&mut api["spec"]["template"]["spec"], class);
        api_gate.add_to(&mut api);
        let api_service = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta(API),
            "spec": {
                "selector": {"app": API},
                // The gate for the edge; the API's own port for the console
                // (`API_INTERNAL_URL`), which the namespace's policy keeps
                // to its own pods.
                "ports": [
                    api_gate.service_port(),
                    {"name": "http", "port": API_PORT, "targetPort": API_PORT},
                ],
            },
        });
        let [site, api_site] = self.sites(&api_host);
        let items = [
            vec![
                db,
                db_operator,
                api,
                api_service,
                ha::pdb(API, NAMESPACE, &json!({"app": API})),
                console,
                service,
                ha::pdb(NAME, NAMESPACE, &json!({"app": NAME})),
            ],
            gate.objects(),
            api_gate.objects(),
            site.objects(),
            api_site.objects(),
        ]
        .concat();
        json!({"apiVersion": "v1", "kind": "List", "items": items})
    }

    /// The console's and the API's gates: the Envoys, by their
    /// certificate, and no one else.
    pub fn gates(&self) -> [mesh::Gate<'static>; 2] {
        [
            mesh::Gate::behind_the_edge(NAMESPACE, NAME, PORT),
            mesh::Gate::behind_the_edge(NAMESPACE, API, API_PORT),
        ]
    }

    /// Where the console and the API answer on the edge; `api_host` is
    /// [`api_host`](Self::api_host).
    pub fn sites<'a>(&'a self, api_host: &'a str) -> [Site<'a>; 2] {
        [
            Site {
                namespace: NAMESPACE,
                name: NAME,
                host: self.host.as_deref().unwrap_or_default(),
                tls_secret: TLS_SECRET,
                service: NAME,
                port: mesh::PORT,
                also: &[],
                moved: &self.old_hosts,
                exposure: Exposure::Public,
            },
            Site {
                namespace: NAMESPACE,
                name: API,
                host: api_host,
                tls_secret: API_TLS_SECRET,
                service: API,
                port: mesh::PORT,
                also: &self.old_api_hosts,
                moved: &[],
                exposure: Exposure::Staff(Staff {
                    paths: API_STAFF_PATHS,
                    from: &self.staff_from,
                }),
            },
        ]
    }

    /// The API's StatefulSet: named instances, on the `api` database of
    /// console-db.
    fn api_manifest(&self, smtp_fingerprint: Option<&str>) -> Value {
        let host = self.host.as_deref().unwrap_or_default();
        let secret = |name: &str, key: &str, optional: bool| json!({"secretKeyRef": {"name": name, "key": key, "optional": optional}});
        let env = vec![
            json!({"name": "DB_PASSWORD", "valueFrom": secret(DB_SECRET, "password", false)}),
            json!({"name": "UZCODE_AGENT_NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}}),
            json!({"name": "UZCODE_AGENT_DATABASE_URL",
                   "value": format!("postgres://{DB_USER}:$(DB_PASSWORD)@{DB_HOST}:{DB_PORT}/{API}")}),
            json!({"name": "UZCODE_AGENT_SECRET_KEY", "valueFrom": secret(API_SECRET, "secret_key", false)}),
            json!({"name": "UZCODE_AGENT_CONSOLE_URL", "value": format!("https://{host}")}),
            json!({"name": "UZCODE_AGENT_COOKIE_DOMAIN", "value": host}),
            json!({"name": "UZCODE_AGENT_PUBLIC_URL", "value": format!("https://{}", self.api_host())}),
            json!({"name": "UZCODE_AGENT_IAM_URL", "value": self.iam_url}),
            json!({"name": "UZCODE_AGENT_IAM_CLIENT_ID", "value": IAM_CLIENT}),
            json!({"name": "UZCODE_AGENT_IAM_CLIENT_SECRET",
                   "valueFrom": secret(IAM_CLIENT_SECRET, "secret", false)}),
            // Only the console's pages call it from a browser.
            json!({"name": "UZCODE_AGENT_CORS_ORIGINS", "value": "[]"}),
            // A parked work package, to who approved it; not before the
            // password is there.
            json!({"name": "UZCODE_AGENT_SMTP_HOST", "value": self.smtp_host}),
            json!({"name": "UZCODE_AGENT_SMTP_PORT", "value": self.smtp_port.to_string()}),
            json!({"name": "UZCODE_AGENT_SMTP_USER", "value": self.smtp_user}),
            json!({"name": "UZCODE_AGENT_SMTP_PASSWORD",
                   "valueFrom": secret(SMTP_SECRET, SMTP_PASSWORD, true)}),
        ];
        let mut env = env;
        if let Some(forge) = &self.forgejo_host {
            env.push(
                json!({"name": "UZCODE_AGENT_FORGEJO_URL", "value": format!("https://{forge}")}),
            );
            env.push(json!({"name": "UZCODE_AGENT_FORGEJO_TOKEN",
                            "valueFrom": secret(FORGEJO_SECRET, "token", true)}));
            for (name, key) in DRIVE_TOKENS {
                env.push(json!({"name": format!("UZCODE_AGENT_FORGEJO_{name}_TOKEN"),
                                "valueFrom": secret(FORGEJO_DRIVE_SECRET, key, true)}));
            }
        }
        if self.repo != Repo::default() {
            env.push(json!({"name": "UZCODE_AGENT_REPO_URL", "value": self.repo.url()}));
        }
        let probe = json!({"httpGet": {"path": "/health", "port": API_PORT}});
        json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": API, "namespace": NAMESPACE, "labels": {"app": API}},
            "spec": {
                "serviceName": API,
                "replicas": self.api_replicas,
                "podManagementPolicy": "Parallel",
                "selector": {"matchLabels": {"app": API}},
                "template": {
                    "metadata": {
                        "labels": {"app": API},
                        "annotations": {
                            SMTP_FINGERPRINT: smtp_fingerprint.unwrap_or("none"),
                        },
                    },
                    "spec": {
                        "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                            "nodeSelectorTerms": [{"matchExpressions": [
                                {"key": CONTROL_PLANE, "operator": "DoesNotExist"},
                            ]}]
                        }}},
                        "topologySpreadConstraints": ha::spread(&json!({"app": API})),
                        "securityContext": restricted_pod(API_UID),
                        // No Kubernetes API token: the hosts come to the API
                        // (the daemons' outbound relay), never the other way.
                        "automountServiceAccountToken": false,
                        "containers": [{
                            "name": API,
                            "image": self.api_image,
                            "imagePullPolicy": if self.api_image.ends_with(":latest") { "Always" } else { "IfNotPresent" },
                            "ports": [{"containerPort": API_PORT, "name": "http"}],
                            "env": env,
                            "readinessProbe": probe,
                            "livenessProbe": {
                                "httpGet": {"path": "/health", "port": API_PORT},
                                "initialDelaySeconds": 30,
                                "periodSeconds": 20,
                                "failureThreshold": 6,
                            },
                            "securityContext": read_only(),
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

impl Settings {
    /// console-db: the primary and its replicas, each on its own volume of
    /// `size`, on Hetzner workers (`node_affinity`), never two on one node,
    /// and in as many locations as the workers are in.
    fn db_cluster(&self, size: &str, bootstrap: &Bootstrap, node_affinity: &Value) -> Value {
        let instance = json!({"cnpg.io/cluster": DB, "cnpg.io/podRole": "instance"});
        let spread = |key: &str| {
            json!({
                "maxSkew": 1,
                "topologyKey": key,
                "whenUnsatisfiable": "DoNotSchedule",
                // Nodes the instances can't go to don't count.
                "nodeTaintsPolicy": "Honor",
                "labelSelector": {"matchLabels": instance},
            })
        };
        let mut spec = json!({
            "instances": self.db_instances,
            "imageName": self.db_image,
            // A new image or setting restarts the replicas first, then
            // moves the primary to one of them: seconds, not a restart.
            "primaryUpdateStrategy": "unsupervised",
            "primaryUpdateMethod": "switchover",
            // A drain of the primary's node waits for a switchover.
            "enablePDB": true,
            // The replica takes over a dead primary's lease once it has
            // seen it unrenewed this long: 8 s, not 15, so the API has a
            // primary again within 30 s of its node dying (detection takes
            // up to 15 s). The primary gives up its lease if it can't renew
            // it for 6 s, which the API server answers well within.
            "primaryLease": {
                "leaseDurationSeconds": 8,
                "renewDeadlineSeconds": 6,
                "retryPeriodSeconds": 1,
            },
            "storage": {"size": size, "storageClass": self.class},
            "affinity": {
                "nodeAffinity": node_affinity,
                "enablePodAntiAffinity": true,
                "topologyKey": HOST_KEY,
                "podAntiAffinityType": "required",
            },
            // The jobs that make an instance's volume are placed the same
            // way, so each volume is made in the location its instance
            // goes to: a second instance in a second location.
            "topologySpreadConstraints": [spread(REGION_KEY), spread(HOST_KEY)],
            "resources": {
                "requests": {"cpu": "100m", "memory": "256Mi"},
                "limits": {"memory": "1Gi"},
            },
            // Only the console's API reaches it: runc, in a namespace
            // that requires gVisor of the console (#238). On every pod and
            // job of the Cluster; a change relabels them in place.
            "inheritedMetadata": {"labels": super::sandbox::exempt()},
        });
        if let Value::Object(fields) = bootstrap.spec() {
            for (key, value) in fields {
                spec[key] = value;
            }
        }
        json!({
            "apiVersion": DB_API,
            "kind": "Cluster",
            "metadata": {"name": DB, "namespace": NAMESPACE},
            "spec": spec,
        })
    }
}

/// How console-db's first instance starts. It only counts when the
/// Cluster is made; after that the role carries over what the Cluster has.
#[derive(Debug, Clone)]
pub enum Bootstrap {
    /// An empty `api` database, owned by `console`.
    Fresh,
    /// Every database and the `console` role of the Postgres from before
    /// CloudNativePG, the Deployment behind the Service `console-db`.
    Import,
    /// The Cluster's own `bootstrap` and `externalClusters`, from its spec.
    Kept(Value),
}

impl Bootstrap {
    /// The fields of the Cluster's spec it sets.
    fn spec(&self) -> Value {
        // The operator keeps the owner's password to console-db-auth's.
        let initdb = json!({
            "database": API,
            "owner": DB_USER,
            "secret": {"name": DB_AUTH_SECRET},
        });
        match self {
            Bootstrap::Fresh => json!({"bootstrap": {"initdb": initdb}}),
            Bootstrap::Import => {
                let mut initdb = initdb;
                initdb["import"] = json!({
                    "type": "monolith",
                    "databases": ["*"],
                    "roles": [DB_USER],
                    "source": {"externalCluster": DB_SOURCE},
                });
                json!({
                    "bootstrap": {"initdb": initdb},
                    "externalClusters": [{
                        "name": DB_SOURCE,
                        "connectionParameters": {
                            "host": DB,
                            "port": DB_PORT.to_string(),
                            "user": DB_USER,
                            "dbname": "postgres",
                            "sslmode": "disable",
                        },
                        "password": {"name": DB_SECRET, "key": "password"},
                    }],
                })
            }
            Bootstrap::Kept(spec) => {
                let mut kept = serde_json::Map::new();
                for key in ["bootstrap", "externalClusters"] {
                    if !spec[key].is_null() {
                        kept.insert(key.to_string(), spec[key].clone());
                    }
                }
                Value::Object(kept)
            }
        }
    }
}

/// The console's and the API's containers: restricted, and writing
/// nothing but their volumes.
fn read_only() -> Value {
    let mut sc = restricted_container();
    sc["readOnlyRootFilesystem"] = json!(true);
    sc
}

/// A short hash of a secret's keys and values, for the annotation that says
/// which ones the secret and the pods have, without the values themselves.
fn fingerprint(keys: &[(String, String)]) -> Option<String> {
    let mut hash = Sha256::new();
    for (k, v) in keys {
        hash.update(k.as_bytes());
        hash.update([0]);
        hash.update(v.as_bytes());
        hash.update([0]);
    }
    Some(
        hash.finalize()
            .iter()
            .take(16)
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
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
        Task::new(
            "console/report",
            "Plan the console: its name, image and database volume",
        )
        .tags(&["console"])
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
        Task::new("console/namespace", "Create the console namespace")
            .tags(&["console"])
            .after(["console/report"])
            .run(move |ctx| async move { apply(&ctx, &c, &namespace).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "console/db-secret",
            "Keep the database password in console/console-db, and its copy in console-db-auth",
        )
        .tags(&["console"])
        .after(["console/namespace"])
        .run(move |ctx| async move { db_secret(&ctx, &c).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "console/api-secret",
            "Keep the key the API encrypts what it stores with in console/api-secret",
        )
        .tags(&["console"])
        .after(["console/namespace"])
        .run(move |ctx| async move { api_secret(&ctx, &c).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "console/smtp",
            "Keep the password of the mail account the codes come from in console/console-smtp",
        )
        .tags(&["console"])
        .after(["console/namespace"])
        .when(
            settings.smtp_password.is_some(),
            "SMTP_PASSWORD is not set; the mail password stays as it is",
        )
        .run(move |ctx| async move {
            let (Some(keys), Some(want)) = (s.smtp(), s.smtp_fingerprint()) else {
                return Ok(Outcome::Ok);
            };
            keep_secret(&ctx, &c, SMTP_SECRET, SMTP_FINGERPRINT, &keys, &want).await
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "console/iam-client",
            "Keep the API's client at IAM (uzcode-console), its secret in console/iam-client",
        )
        .tags(&["console"])
        .after(["console/namespace"])
        .run(move |ctx| async move {
            let host = s.host.as_deref().unwrap_or_default();
            keep_client(
                &ctx,
                &c,
                IAM_CLIENT,
                NAMESPACE,
                IAM_CLIENT_SECRET,
                |secret| json!({"secret": secret}),
                json!({
                    "redirect_uris": [format!("https://{}/auth/callback", s.api_host())],
                    "post_logout_redirect_uris": [format!("https://{host}/")],
                    // A new identity sees its account and how to get access.
                    "anyone": true,
                    "starts_trial": true,
                    // What a session or an API key may do is asked of IAM.
                    "subjects": true,
                }),
            )
            .await
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "console/forgejo-work",
            "Keep the Forgejo account work packages tell their issues as (uz-work), its token in console/forgejo-work",
        )
        .tags(&["console"])
        .after(["console/namespace", "forgejo/install"])
        .when(
            settings.forgejo_host.is_some(),
            "forgejo_host is not set; work packages tell no issues",
        )
        .run(move |ctx| async move { forgejo_work(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "console/forgejo-drive",
            "Keep the Forgejo account drive works under (uz-drive), let in only where a package says, its tokens in console/forgejo-drive",
        )
        .tags(&["console"])
        .after(["console/forgejo-work"])
        .when(
            settings.forgejo_host.is_some(),
            "forgejo_host is not set; drive has no account to work under",
        )
        .run(move |ctx| async move { forgejo_drive(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "console/pull-secret",
            "Keep the login to the cluster's registry in console/registry",
        )
        .tags(&["console"])
        .after(["console/namespace"])
        .when(
            settings.pull_registry().is_some(),
            "the image is not on registry_host; it is pulled without a login",
        )
        .run(move |ctx| async move { pull_secret(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "console/links",
            "Keep the console's links (services on uzcode, the privacy notice) in console/console-links",
        )
        .tags(&["console", "links"])
        .after(["console/namespace"])
        .when(
            !settings.links().is_empty(),
            "neither console_services_url nor console_privacy_url is set; the console's links stay as they are",
        )
        .run(move |ctx| async move { links(&ctx, &c, &s).await }),
    );

    let s = settings.clone();
    plan.add(
        Task::new(
            "console/dns",
            "Point the console's and the API's names at the workers on Cloudflare",
        )
        .tags(&["console", "dns"])
        .after(["console/report"])
        .when(
            settings.dns_target.is_some(),
            "console_dns_target is not set; the names are yours to point at the workers",
        )
        .run(move |ctx| async move {
            let target = s.dns_target.as_deref().unwrap_or_default();
            let mut outcome = Outcome::Ok;
            for (name, zone) in s.names() {
                if dns(&ctx, &name, target, &zone).await? == Outcome::Changed {
                    outcome = Outcome::Changed;
                }
            }
            Ok(outcome)
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "console/install",
            "Run the console, the API and their Postgres, two instances in two locations",
        )
        .tags(&["console"])
        .after([
            "console/db-secret",
            "console/api-secret",
            "console/smtp",
            "console/iam-client",
            "console/forgejo-work",
            "console/forgejo-drive",
            "console/pull-secret",
            "console/links",
            // cert-manager asks Let's Encrypt as soon as the Gateway is
            // there, so the name has to resolve by then.
            "console/dns",
            // Its volumes need the driver and the storage class.
            "hcloud_csi/storage-classes",
            // Its Postgres is the operator's.
            cnpg::READY,
            // Its Gateways need the class.
            envoy_gateway::READY,
            // Its kernel's RuntimeClass.
            sandbox::READY,
            // The gates' certificates come from the mesh's CA.
            "mesh/ca",
        ])
        .run(move |ctx| async move { install(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "console/traefik",
            "Delete what Traefik served the console and the API with",
        )
        .tags(&["console"])
        .after(["console/install"])
        .when(
            !cluster.traefik(),
            "Traefik still runs, and serves the console until it is off",
        )
        .run(move |ctx| async move {
            let left = Leftovers {
                namespace: NAMESPACE,
                ingresses: &[NAME, API],
                traefik: &[("middleware.traefik.io", envoy_gateway::TRAEFIK_REDIRECT)],
                gateways: &[NAME, API],
            };
            forget_traefik(&ctx, &c, &left).await
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "console/verify",
            "Check the console, the API and the database run and have their certificates",
        )
        .tags(&["console"])
        .after(["console/install", "console/traefik"])
        .run(move |ctx| async move { verify(&ctx, &c, &s).await }),
    );

    plan.gate(
        start,
        settings.host.is_some(),
        &unset(cluster, "console_host", "uzcode.ai"),
    );
    Ok(())
}

async fn report(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let host = s.host.clone().unwrap_or_default();
    ctx.note(&format!(
        "https://{host}: {} x{}, Postgres x{} ({}), {} of {} each",
        s.image, s.replicas, s.db_instances, s.db_image, s.size, s.class
    ));
    ctx.note(&format!(
        "https://{}: {} x{}",
        s.api_host(),
        s.api_image,
        s.api_replicas
    ));
    for old in &s.old_hosts {
        ctx.note(&format!(
            "https://{old} redirects to https://{host}; https://api.{old} serves the API too"
        ));
    }
    ctx.note(&format!(
        "login codes: from {} through {}:{}{}",
        s.smtp_user,
        s.smtp_host,
        s.smtp_port,
        if s.smtp_password.is_some() {
            ", with SMTP_PASSWORD from this run's environment"
        } else {
            "; no SMTP_PASSWORD in this run's environment, console-smtp stays as it is"
        }
    ));

    let mut problems = Vec::new();
    let class_known = cluster.storage_classes.iter().any(|c| c.name == s.class);
    // hcloud_csi makes `hcloud-volumes` and `hcloud-volumes-any` in the same run.
    if !class_known && s.class != GENERIC_CLASS && s.class != ANY_CLASS {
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

    // No claim is named console-db: each instance has its own, made where
    // the instance first lands.
    let (usable, place) =
        volume_workers(ctx, cluster, &s.class, class_known, (NAMESPACE, DB)).await?;
    let mut regions: Vec<&str> = usable
        .iter()
        .filter_map(|name| cluster.nodes.iter().find(|n| &n.name == name))
        .filter_map(|n| n.label(REGION_KEY))
        .collect();
    regions.sort();
    regions.dedup();
    if usable.is_empty() {
        problems.push(format!(
            "the console's database runs on Hetzner Cloud workers only, and there is none{place}: \
             add a worker there, or pick a class in a location that has one \
             (console_storage_class)"
        ));
    } else if (usable.len() as u32) < s.db_instances {
        ctx.note(&format!(
            "warning: {} worker(s) take volumes{place} ({}), for {} database instances: \
             the rest wait for a worker, never two on one node",
            usable.len(),
            usable.join(", "),
            s.db_instances
        ));
    } else if s.db_instances > 1 && regions.len() < 2 {
        ctx.note(&format!(
            "warning: the workers that take volumes are all in {}: the database's instances \
             run there, and losing that location takes the database with it",
            regions.join(", ")
        ));
    } else {
        ctx.note(&format!(
            "the database runs on the workers in {}: {}",
            regions.join(", "),
            usable.join(", ")
        ));
    }

    // console/dns sees to the name when it manages the record.
    if s.dns_target.is_none() {
        for (name, _) in s.names() {
            check_resolves(ctx, cluster, &name).await?;
        }
    }

    if problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!("fix these first:\n- {}", problems.join("\n- "))
}

async fn db_secret(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "secret", DB_SECRET, "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if found.success() {
        return db_auth_secret(ctx, cluster).await;
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let password = password::generate(
        32,
        Charset {
            letters: true,
            digits: true,
            symbols: false,
        },
    )?;
    // `create`, not `apply`: apply would keep a copy of the password in the
    // last-applied annotation.
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": DB_SECRET, "namespace": NAMESPACE},
        "stringData": {"password": password},
    });
    kubectl(ctx, cluster)
        .args(["create", "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    db_auth_secret(ctx, cluster).await?;
    Ok(Outcome::Changed)
}

/// Copies console/console-db's password into console/console-db-auth, the
/// `kubernetes.io/basic-auth` secret the operator keeps the `console`
/// role's password to. The password is read straight from kubectl, so it
/// is never logged.
async fn db_auth_secret(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let password = secret_field(cluster, NAMESPACE, DB_SECRET, "password").await;
    let have = (
        secret_field(cluster, NAMESPACE, DB_AUTH_SECRET, "username").await,
        secret_field(cluster, NAMESPACE, DB_AUTH_SECRET, "password").await,
    );
    if password.is_some() && have == (Some(DB_USER.to_string()), password.clone()) {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let Some(password) = password else {
        bail!("{NAMESPACE}/{DB_SECRET} has no password");
    };
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "kubernetes.io/basic-auth",
        "metadata": {"name": DB_AUTH_SECRET, "namespace": NAMESPACE},
        "stringData": {"username": DB_USER, "password": password},
    });
    // `create` or `replace`, never `apply`, which would keep a copy of the
    // password in the last-applied annotation.
    let verb = if have.0.is_some() || have.1.is_some() {
        "replace"
    } else {
        "create"
    };
    kubectl(ctx, cluster)
        .args([verb, "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// Makes the API's encryption key once. Losing it loses what users stored
/// encrypted (provider tokens), so the secret is never replaced.
async fn api_secret(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "secret", API_SECRET, "-o", "name"])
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
    let key = password::generate(
        48,
        Charset {
            letters: true,
            digits: true,
            symbols: false,
        },
    )?;
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": API_SECRET, "namespace": NAMESPACE},
        "stringData": {"secret_key": key},
    });
    kubectl(ctx, cluster)
        .args(["create", "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// The Forgejo account work packages label their issues as (#224), made
/// once: `uz-work`, a site admin so it reaches every repo's issues, with a
/// token that may touch issues only (`write:issue`), which is kept in
/// console/forgejo-work for the API. A token lost from the secret is
/// replaced with a new one; the account stays.
async fn forgejo_work(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let Some(host) = s.forgejo_host.as_deref() else {
        return Ok(Outcome::Ok);
    };
    if has_secret(ctx, cluster, FORGEJO_SECRET).await? {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    forgejo_account(ctx, cluster, host, WORK_ACCOUNT, "--admin").await?;
    let token = forgejo_token(ctx, cluster, WORK_ACCOUNT, "write:issue").await?;
    create_secret(ctx, cluster, FORGEJO_SECRET, json!({"token": token})).await?;
    Ok(Outcome::Changed)
}

/// Drive's own Forgejo account, made once: `uz-drive`, which sees only what
/// it's let into (`--restricted`) and has no room for a repository or a fork
/// of its own. The API lets it into the repositories a package names, as
/// `uz-work`, with a token for repositories that the API alone has, as it
/// has the account's own for issues; all three are kept in
/// console/forgejo-drive.
async fn forgejo_drive(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let Some(host) = s.forgejo_host.as_deref() else {
        return Ok(Outcome::Ok);
    };
    let made = has_secret(ctx, cluster, FORGEJO_DRIVE_SECRET).await?;
    let issue = secret_field(cluster, NAMESPACE, FORGEJO_DRIVE_SECRET, ISSUE_TOKEN).await;
    if made && issue.is_some() {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    if made {
        let issue = forgejo_token(ctx, cluster, DRIVE_ACCOUNT, "write:issue").await?;
        let more = json!({"stringData": {ISSUE_TOKEN: issue}});
        patch_secret(ctx, cluster, FORGEJO_DRIVE_SECRET, more).await?;
        return Ok(Outcome::Changed);
    }
    forgejo_account(ctx, cluster, host, WORK_ACCOUNT, "--admin").await?;
    forgejo_account(ctx, cluster, host, DRIVE_ACCOUNT, "--restricted").await?;
    forgejo::no_room(ctx, cluster, host, DRIVE_ACCOUNT).await?;
    let drive = forgejo_token(ctx, cluster, DRIVE_ACCOUNT, "write:repository").await?;
    let merge = forgejo_token(ctx, cluster, WORK_ACCOUNT, "write:repository").await?;
    let issue = forgejo_token(ctx, cluster, DRIVE_ACCOUNT, "write:issue").await?;
    let tokens = json!({"token": drive, "merge": merge, ISSUE_TOKEN: issue});
    create_secret(ctx, cluster, FORGEJO_DRIVE_SECRET, tokens).await?;
    Ok(Outcome::Changed)
}

/// Whether the console's namespace has the secret `name`.
async fn has_secret(ctx: &Ctx, cluster: &Cluster, name: &str) -> Result<bool> {
    let found = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "secret", name, "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?;
    Ok(found.success())
}

/// Makes the secret `name` in the console's namespace. What it holds goes
/// to kubectl's stdin, so it's never logged.
async fn create_secret(ctx: &Ctx, cluster: &Cluster, name: &str, data: Value) -> Result<()> {
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "namespace": NAMESPACE},
        "stringData": data,
    });
    kubectl(ctx, cluster)
        .args(["create", "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(())
}

/// Adds to the secret `name` in the console's namespace, through kubectl's
/// stdin as well.
async fn patch_secret(ctx: &Ctx, cluster: &Cluster, name: &str, more: Value) -> Result<()> {
    kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "patch", "secret", name])
        .args(["--type", "merge", "--patch-file", "/dev/stdin"])
        .stdin(more.to_string())
        .output()
        .await?;
    Ok(())
}

/// Makes the Forgejo account `name`, a program's, unless it's there; `kind`
/// is the flag that says what it may do.
async fn forgejo_account(
    ctx: &Ctx,
    cluster: &Cluster,
    host: &str,
    name: &str,
    kind: &str,
) -> Result<()> {
    let users = forgejo::forgejo(ctx, cluster, &["admin", "user", "list"], true).await?;
    if forgejo::usernames(&users).iter().any(|u| u == name) {
        return Ok(());
    }
    let email = format!("{name}@{host}");
    forgejo::forgejo(
        ctx,
        cluster,
        &[
            "admin",
            "user",
            "create",
            "--username",
            name,
            "--email",
            &email,
            "--random-password",
            kind,
            "--must-change-password=false",
        ],
        false,
    )
    .await?;
    ctx.log(&format!("made the Forgejo account {name}"));
    Ok(())
}

/// A new token of the Forgejo account `name` that may do `scopes`.
async fn forgejo_token(ctx: &Ctx, cluster: &Cluster, name: &str, scopes: &str) -> Result<String> {
    // Token names are one per account: a new one each time it's made.
    let made = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let label = format!("api-{made}");
    let out = forgejo::forgejo(
        ctx,
        cluster,
        &[
            "admin",
            "user",
            "generate-access-token",
            "--username",
            name,
            "--token-name",
            &label,
            "--scopes",
            scopes,
            "--raw",
        ],
        false,
    )
    .await?;
    let token = out.lines().rev().map(str::trim).find(|l| !l.is_empty());
    token
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("forgejo printed no access token"))
}

/// Copies the registry's login into console/registry, as the
/// `.dockerconfigjson` the pods pull with. The secrets are read straight
/// from kubectl so that what they hold is never logged.
async fn pull_secret(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let Some(registry) = s.pull_registry() else {
        return Ok(Outcome::Ok);
    };
    registry_login(ctx, cluster, NAMESPACE, PULL_SECRET, registry)
        .await
        .context("or set console_image to an image the cluster can pull without a login")
}

/// The registry's login (`registry/registry-auth`), when it has one yet.
pub(super) async fn registry_auth(cluster: &Cluster) -> Option<(String, String)> {
    let field = |key: &'static str| secret_field(cluster, REGISTRY_NAMESPACE, AUTH_SECRET, key);
    match (field("username").await, field("password").await) {
        (Some(user), Some(password)) => Some((user, password)),
        _ => None,
    }
}

/// Copies the registry's login into `namespace`/`name`, as the
/// `.dockerconfigjson` for pulling from `registry`. The secrets are read
/// straight from kubectl so that what they hold is never logged.
pub(super) async fn registry_login(
    ctx: &Ctx,
    cluster: &Cluster,
    namespace: &str,
    name: &str,
    registry: &str,
) -> Result<Outcome> {
    let Some((user, password)) = registry_auth(cluster).await else {
        bail!(
            "{REGISTRY_NAMESPACE}/{AUTH_SECRET} has no login yet: run `uz kube sync -t registry` \
             first"
        );
    };
    use base64::Engine;
    let auth = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    let config =
        json!({"auths": {registry: {"username": user, "password": password, "auth": auth}}})
            .to_string();
    let have = secret_field(cluster, namespace, name, ".dockerconfigjson").await;
    if have.as_deref() == Some(config.as_str()) {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "kubernetes.io/dockerconfigjson",
        "metadata": {"name": name, "namespace": namespace},
        "stringData": {".dockerconfigjson": config},
    });
    // `create` or `replace`, never `apply`, which would keep a copy of the
    // password in the last-applied annotation.
    let verb = if have.is_some() { "replace" } else { "create" };
    kubectl(ctx, cluster)
        .args([verb, "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// One field of a secret, decoded, if the secret has it. kubectl runs
/// directly, not through the task's logged runner.
pub(super) async fn secret_field(
    cluster: &Cluster,
    namespace: &str,
    name: &str,
    key: &str,
) -> Option<String> {
    use base64::Engine;
    let key = key.replace('.', "\\.");
    let out = tokio::process::Command::new("kubectl")
        .args([
            "--context",
            &cluster.context,
            "-n",
            namespace,
            "get",
            "secret",
            name,
        ])
        .arg(format!("-o=jsonpath={{.data.{key}}}"))
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())?;
    let value = base64::engine::general_purpose::STANDARD
        .decode(out.stdout.trim_ascii())
        .ok()?;
    String::from_utf8(value).ok().filter(|v| !v.is_empty())
}

/// The fingerprint console/console-smtp was written with, if it exists.
async fn smtp_fingerprint(ctx: &Ctx, cluster: &Cluster) -> Result<Option<String>> {
    secret_fingerprint(ctx, cluster, SMTP_SECRET, SMTP_FINGERPRINT).await
}

/// The `annotation` a secret was written with, if it exists. Only the
/// annotation is read: what kubectl prints is logged.
async fn secret_fingerprint(
    ctx: &Ctx,
    cluster: &Cluster,
    secret: &str,
    annotation: &str,
) -> Result<Option<String>> {
    let out = kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "get",
            "secret",
            secret,
            "--ignore-not-found",
        ])
        .arg(format!(
            "-o=jsonpath={{.metadata.annotations.{}}}",
            annotation.replace('.', "\\.")
        ))
        .read_only()
        .output()
        .await?;
    let fp = out.stdout.trim();
    Ok((!fp.is_empty()).then(|| fp.to_string()))
}

/// Writes `keys` to the secret `name`, with `want`, their fingerprint, in
/// `annotation`, unless it has them already.
async fn keep_secret(
    ctx: &Ctx,
    cluster: &Cluster,
    name: &str,
    annotation: &str,
    keys: &[(String, String)],
    want: &str,
) -> Result<Outcome> {
    let have = secret_fingerprint(ctx, cluster, name, annotation).await?;
    if have.as_deref() == Some(want) {
        return Ok(Outcome::Ok);
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let data: serde_json::Map<String, Value> = keys
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    let secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": name,
            "namespace": NAMESPACE,
            "annotations": {annotation: want},
        },
        "stringData": data,
    });
    // `create` or `replace`, never `apply`, which would keep a copy of the
    // keys in the last-applied annotation.
    let verb = if have.is_some() { "replace" } else { "create" };
    kubectl(ctx, cluster)
        .args([verb, "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// console/console-links: what it has (`data`, null without it), with this
/// run's links over it.
fn links_config(data: &Value, links: &[(&'static str, &str)]) -> Value {
    let mut data = data.as_object().cloned().unwrap_or_default();
    for (key, url) in links {
        match *url {
            "" => data.remove(*key),
            url => data.insert(key.to_string(), json!(url)),
        };
    }
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": LINKS, "namespace": NAMESPACE},
        "data": data,
    })
}

/// Keeps the console's links; a console that runs already reads them only
/// when it starts, so a change starts it again, one pod at a time.
async fn links(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let have = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "configmap", LINKS])
        .args(["--ignore-not-found", "-o", "json"])
        .read_only()
        .output()
        .await?
        .stdout;
    let have: Value = match have.trim() {
        "" => Value::Null,
        json => serde_json::from_str(json).with_context(|| format!("reading {LINKS}"))?,
    };
    let config = links_config(&have["data"], &s.links());
    let outcome = apply(ctx, cluster, &config.to_string()).await?;
    if outcome == Outcome::Ok || ctx.check() {
        return Ok(outcome);
    }
    let running = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "deployment", NAME])
        .args(["--ignore-not-found", "-o", "name"])
        .read_only()
        .output()
        .await?;
    if !running.stdout.trim().is_empty() {
        kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "rollout", "restart", "deployment", NAME])
            .output()
            .await?;
    }
    Ok(outcome)
}

/// What `install` applies on `cluster` of the console's `manifest`: its
/// sites, and the namespace kept to the edge once the edge is Envoy's.
fn applied(cluster: &Cluster, manifest: Value, sites: &[Site]) -> Value {
    let manifest = envoy_gateway::with_traefik(manifest, cluster, sites);
    envoy_gateway::guarded_gated(manifest, cluster, NAMESPACE, &[])
}

async fn install(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let mut existing = db_spec(ctx, cluster).await?;
    let deployment = has_deployment(ctx, cluster).await?;
    let size = db_size(ctx, cluster, s, existing.as_ref()).await?;
    // This run's password, else the one the cluster already has.
    let smtp = match s.smtp_fingerprint() {
        Some(fp) => Some(fp),
        None => smtp_fingerprint(ctx, cluster).await?,
    };
    let api_host = s.api_host();
    let manifest = |bootstrap: &Bootstrap| {
        applied(
            cluster,
            s.manifest(&size, smtp.as_deref(), bootstrap),
            &s.sites(&api_host),
        )
    };

    let mut outcome = Outcome::Ok;
    // The Postgres from before CloudNativePG is still the API's.
    if deployment && !switched(ctx, cluster).await? {
        if ctx.check() {
            return Ok(Outcome::Changed);
        }
        let db_only = only_db(&manifest(&Bootstrap::Import));
        move_data(ctx, cluster, s, existing.is_some(), &db_only).await?;
        existing = db_spec(ctx, cluster).await?;
        outcome = Outcome::Changed;
    }

    let bootstrap = match existing {
        Some(spec) => Bootstrap::Kept(spec),
        None => Bootstrap::Fresh,
    };
    outcome = outcome.and(apply(ctx, cluster, &manifest(&bootstrap).to_string()).await?);
    if ctx.check() || (outcome == Outcome::Ok && !deployment) {
        return Ok(outcome);
    }
    // The first start attaches new volumes, and the API waits for the
    // database before it answers.
    let waited = async {
        wait_db(ctx, cluster, 1, Duration::from_secs(600)).await?;
        for (kind, name) in WORKLOADS {
            wait_ready(ctx, cluster, kind, name).await?;
        }
        anyhow::Ok(())
    };
    if let Err(err) = waited.await {
        bail!("{err:#}\n\n{}", logs(ctx, cluster).await);
    }
    if deployment {
        drop_deployment(ctx, cluster).await?;
        outcome = Outcome::Changed;
    }
    Ok(outcome)
}

/// console-db's Cluster's spec, once there is one.
async fn db_spec(ctx: &Ctx, cluster: &Cluster) -> Result<Option<Value>> {
    let found = get_json(
        ctx,
        cluster,
        &[
            "-n",
            NAMESPACE,
            "get",
            "clusters.postgresql.cnpg.io",
            "--field-selector",
            &format!("metadata.name={DB}"),
        ],
    )
    .await?;
    Ok(found["items"]
        .as_array()
        .and_then(|items| items.first())
        .map(|c| c["spec"].clone()))
}

/// Whether the Deployment that ran console-db before CloudNativePG is
/// still there.
async fn has_deployment(ctx: &Ctx, cluster: &Cluster) -> Result<bool> {
    let found = kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "get",
            "deployment",
            DB,
            "--ignore-not-found",
        ])
        .args(["-o", "name"])
        .read_only()
        .output()
        .await?;
    Ok(!found.stdout.trim().is_empty())
}

/// Whether the API already reaches the CloudNativePG primary.
async fn switched(ctx: &Ctx, cluster: &Cluster) -> Result<bool> {
    let found = get_json(
        ctx,
        cluster,
        &[
            "-n",
            NAMESPACE,
            "get",
            "statefulsets",
            "--field-selector",
            &format!("metadata.name={API}"),
        ],
    )
    .await?;
    Ok(
        found["items"][0]["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| {
                e["name"] == "UZCODE_AGENT_DATABASE_URL"
                    && e["value"]
                        .as_str()
                        .is_some_and(|url| url.contains(&format!("@{DB_HOST}:")))
            }),
    )
}

/// The size each instance's volume gets: `console_db_size`, unless the
/// Cluster's volumes (or, before it, the Deployment's) are bigger already.
async fn db_size(
    ctx: &Ctx,
    cluster: &Cluster,
    s: &Settings,
    existing: Option<&Value>,
) -> Result<String> {
    let current = match existing.and_then(|spec| spec["storage"]["size"].as_str()) {
        Some(size) => size.to_string(),
        None => {
            let claim = kubectl(ctx, cluster)
                .args(["-n", NAMESPACE, "get", "pvc", CLAIM, "--ignore-not-found"])
                .args(["-o", "jsonpath={.spec.resources.requests.storage}"])
                .read_only()
                .output()
                .await?;
            claim.stdout.trim().to_string()
        }
    };
    if !current.is_empty() && bytes(&current) > bytes(&s.size) {
        ctx.note(&format!(
            "console-db keeps its {current}: a volume grows, never shrinks, so \
             console_db_size={} only applies to a bigger one",
            s.size
        ));
        return Ok(current);
    }
    Ok(s.size.clone())
}

/// The Cluster and the operator's way in, out of the whole manifest.
fn only_db(manifest: &Value) -> Value {
    let items: Vec<Value> = manifest["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|i| {
            i["kind"] == "Cluster"
                || (i["kind"] == "NetworkPolicy"
                    && i["metadata"]["name"] == "from-the-cnpg-operator")
        })
        .cloned()
        .collect();
    json!({"apiVersion": "v1", "kind": "List", "items": items})
}

/// Moves console-db's data from the Deployment into the Cluster
/// (`db_only`, made with [`Bootstrap::Import`]) with the API stopped, so
/// nothing is written in between, and checks every table has as many
/// rows on both. A Cluster from an earlier try that has fewer is made
/// again. On any failure the API comes back on the Deployment.
async fn move_data(
    ctx: &Ctx,
    cluster: &Cluster,
    s: &Settings,
    exists: bool,
    db_only: &Value,
) -> Result<()> {
    ctx.log(&format!(
        "moving console-db from its Deployment to CloudNativePG; the API stops until the \
         data is over ({NAMESPACE}/{CLAIM} is kept)"
    ));
    scale_api(ctx, cluster, 0).await?;
    let moved = async {
        let before = row_counts(ctx, cluster, Side::Deployment).await?;
        if exists {
            wait_db(ctx, cluster, 1, Duration::from_secs(900)).await?;
            let copied = row_counts(ctx, cluster, Side::Cluster).await?;
            if copied == before {
                return anyhow::Ok(());
            }
            ctx.log("the Cluster from an earlier try has older data; making it again");
            drop_cluster(ctx, cluster).await?;
        }
        apply(ctx, cluster, &db_only.to_string()).await?;
        wait_db(ctx, cluster, 1, Duration::from_secs(900)).await?;
        let copied = row_counts(ctx, cluster, Side::Cluster).await?;
        if copied != before {
            bail!(
                "the rows console-db's Cluster has are not the Deployment's:\n\
                 Deployment:\n{before}\nCluster:\n{copied}"
            );
        }
        ctx.log(&format!(
            "every table has as many rows in the Cluster as in the Deployment ({} tables)",
            before.lines().filter(|l| l.contains('\t')).count()
        ));
        Ok(())
    };
    if let Err(err) = moved.await {
        // Back on the Deployment, which has everything still.
        scale_api(ctx, cluster, s.api_replicas).await?;
        bail!(
            "{err:#}\nThe API runs on the Deployment's Postgres again.\n\n{}",
            logs(ctx, cluster).await
        );
    }
    Ok(())
}

/// Scales the API to `replicas`, and waits for its pods to go when that
/// is none.
async fn scale_api(ctx: &Ctx, cluster: &Cluster, replicas: u32) -> Result<()> {
    kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "scale", "statefulset", API])
        .arg(format!("--replicas={replicas}"))
        .output()
        .await?;
    if replicas == 0 {
        kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "wait", "--for=delete", "pod"])
            .args(["-l", &format!("app={API}"), "--timeout=180s"])
            // None left is fine too: kubectl says so with an error.
            .any_code()
            .output()
            .await?;
    }
    Ok(())
}

/// Deletes console-db's Cluster and its volumes, a copy that didn't make
/// it: the Deployment still has the data.
async fn drop_cluster(ctx: &Ctx, cluster: &Cluster) -> Result<()> {
    kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "delete", "clusters.postgresql.cnpg.io", DB])
        .args(["--ignore-not-found", "--wait", "--timeout=300s"])
        .output()
        .await?;
    kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "delete", "pvc", "-l"])
        .arg(format!("cnpg.io/cluster={DB}"))
        .args(["--ignore-not-found", "--wait", "--timeout=300s"])
        .output()
        .await?;
    Ok(())
}

/// Deletes the Deployment and the Service console-db ran as before
/// CloudNativePG, once the API is on the Cluster. Its claim stays.
async fn drop_deployment(ctx: &Ctx, cluster: &Cluster) -> Result<()> {
    ctx.log(&format!(
        "the API runs on the Cluster: the Deployment {DB} goes, its claim {CLAIM} stays"
    ));
    kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "delete",
            "deployment",
            DB,
            "--ignore-not-found",
        ])
        .output()
        .await?;
    kubectl(ctx, cluster)
        .args([
            "-n",
            NAMESPACE,
            "delete",
            "service",
            DB,
            "--ignore-not-found",
        ])
        .output()
        .await?;
    Ok(())
}

/// Waits for `want` of console-db's instances to be ready, which the
/// first is only once its data is in (an import included).
async fn wait_db(ctx: &Ctx, cluster: &Cluster, want: u64, wait: Duration) -> Result<Value> {
    let deadline = Instant::now() + wait;
    loop {
        let db = get_json(
            ctx,
            cluster,
            &["-n", NAMESPACE, "get", "clusters.postgresql.cnpg.io", DB],
        )
        .await?;
        let ready = db["status"]["readyInstances"].as_u64().unwrap_or(0);
        if ready >= want && db["status"]["currentPrimary"].as_str().is_some() {
            return Ok(db);
        }
        if Instant::now() > deadline {
            bail!(
                "console-db has {ready} ready instance(s) of {want} after {} minutes: {}",
                wait.as_secs() / 60,
                db["status"]["phase"].as_str().unwrap_or("no status yet")
            );
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Which Postgres [`row_counts`] asks.
#[derive(Debug, Clone, Copy)]
enum Side {
    /// The Deployment from before CloudNativePG.
    Deployment,
    /// The Cluster's primary.
    Cluster,
}

/// Every table of a database and its rows, one per line, the same on both
/// sides when nothing was lost.
const COUNT_ROWS: &str = "select n.nspname || '.' || c.relname || E'\\t' || \
    (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', \
    n.nspname, c.relname), false, true, '')))[1]::text \
    from pg_class c join pg_namespace n on n.oid = c.relnamespace \
    where c.relkind in ('r', 'p') and n.nspname not in ('pg_catalog', 'information_schema') \
    and n.nspname not like 'pg\\_%' order by 1";

/// What [`COUNT_ROWS`] says in each database of `side`, but `postgres`.
async fn row_counts(ctx: &Ctx, cluster: &Cluster, side: Side) -> Result<String> {
    let target: Vec<String> = match side {
        Side::Deployment => [&format!("deployment/{DB}"), "--", "psql", "-U", DB_USER]
            .map(|a| a.to_string())
            .to_vec(),
        Side::Cluster => {
            let db = wait_db(ctx, cluster, 1, Duration::from_secs(0)).await?;
            let primary = db["status"]["currentPrimary"].as_str().unwrap_or_default();
            [primary, "-c", "postgres", "--", "psql"]
                .map(|a| a.to_string())
                .to_vec()
        }
    };
    let psql = |database: String, query: &'static str| {
        kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "exec"])
            .args(target.iter().map(String::as_str))
            .args(["-X", "-v", "ON_ERROR_STOP=1", "-At", "-d"])
            .arg(database)
            .args(["-c", query])
            .read_only()
            .output()
    };
    let databases = psql(
        "postgres".into(),
        "select datname from pg_database where datallowconn and not datistemplate \
         and datname <> 'postgres' order by 1",
    )
    .await
    .with_context(|| format!("listing the databases of console-db's {side:?}"))?;
    let mut counts = String::new();
    for database in databases
        .stdout
        .lines()
        .map(str::trim)
        .filter(|d| !d.is_empty())
    {
        let rows = psql(database.to_string(), COUNT_ROWS)
            .await
            .with_context(|| format!("counting the rows of {database} in console-db's {side:?}"))?;
        counts.push_str(&format!("{database}:\n{}\n", rows.stdout.trim_end()));
    }
    Ok(counts)
}

/// What runs on the database, in the order it comes up: the API, the console.
const WORKLOADS: [(&str, &str); 2] = [("statefulset", API), ("deployment", NAME)];

/// Waits up to ten minutes for a deployment or statefulset to roll out, and
/// gives up at once when its image can't be pulled, which waiting doesn't
/// fix.
async fn wait_ready(ctx: &Ctx, cluster: &Cluster, kind: &str, deployment: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(600);
    loop {
        let rollout = kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "rollout", "status"])
            .arg(format!("{kind}/{deployment}"))
            .arg("--timeout=10s")
            .any_code()
            .read_only()
            .output()
            .await?;
        if rollout.success() {
            return Ok(());
        }
        let selector = format!("app={deployment}");
        let pods = get_json(
            ctx,
            cluster,
            &["-n", NAMESPACE, "get", "pods", "-l", &selector],
        )
        .await?;
        let deploy = get_json(ctx, cluster, &["-n", NAMESPACE, "get", kind, deployment]).await?;
        if let Some(why) = pull_failure(&pods, &images(&deploy)) {
            bail!("{kind}/{deployment} can't pull its image: {why}");
        }
        if Instant::now() > deadline {
            bail!(
                "{kind}/{deployment} is not ready after 10 minutes: {}",
                rollout.combined().trim()
            );
        }
    }
}

/// The images a deployment runs now.
fn images(deploy: &Value) -> Vec<&str> {
    deploy["spec"]["template"]["spec"]["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c["image"].as_str())
        .collect()
}

/// The message of the first pod container stuck pulling one of `images`.
/// Pods of an older rollout that can't pull an image no longer used don't
/// count: they go once the new ones are ready.
fn pull_failure(pods: &Value, images: &[&str]) -> Option<String> {
    pods["items"]
        .as_array()?
        .iter()
        .flat_map(|pod| {
            pod["status"]["containerStatuses"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .filter(|status| {
            status["image"]
                .as_str()
                .is_some_and(|image| images.contains(&image))
        })
        .map(|status| &status["state"]["waiting"])
        .find(|waiting| {
            matches!(
                waiting["reason"].as_str(),
                Some("ImagePullBackOff" | "ErrImagePull" | "InvalidImageName")
            )
        })
        .map(|waiting| {
            format!(
                "{}: {}",
                waiting["reason"].as_str().unwrap_or_default(),
                waiting["message"].as_str().unwrap_or_default()
            )
        })
}

/// The tail of the console's and the database's logs and the claim's
/// events, for a failure message.
async fn logs(ctx: &Ctx, cluster: &Cluster) -> String {
    let console = format!("deployment/{NAME}");
    let api = format!("statefulset/{API}");
    let db = format!("cnpg.io/cluster={DB}");
    let mut text = String::new();
    for args in [
        vec!["logs", console.as_str(), "--all-containers", "--tail=30"],
        vec!["logs", api.as_str(), "--tail=30"],
        vec!["get", "clusters.postgresql.cnpg.io", DB, "-o", "wide"],
        vec!["get", "pods,pvc", "-l", db.as_str(), "-o", "wide"],
        vec![
            "logs",
            "-l",
            db.as_str(),
            "--all-containers",
            "--prefix",
            "--tail=20",
        ],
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

/// Each of console-db's instances: its pod, its node and the node's location.
async fn db_places(ctx: &Ctx, cluster: &Cluster) -> Result<Vec<(String, String, String)>> {
    let selector = format!("cnpg.io/cluster={DB},cnpg.io/podRole=instance");
    let pods = get_json(
        ctx,
        cluster,
        &["-n", NAMESPACE, "get", "pods", "-l", &selector],
    )
    .await?;
    let nodes = get_json(ctx, cluster, &["get", "nodes"]).await?;
    let region = |node: &str| {
        nodes["items"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|n| n["metadata"]["name"] == node)
            .and_then(|n| n["metadata"]["labels"][REGION_KEY].as_str())
            .unwrap_or("an unknown location")
            .to_string()
    };
    Ok(pods["items"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| {
            let node = p["spec"]["nodeName"].as_str().unwrap_or("no node yet");
            (
                p["metadata"]["name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                node.to_string(),
                region(node),
            )
        })
        .collect())
}

async fn verify(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Skipped("checked once it is installed".into()));
    }
    let mut problems = Vec::new();
    for (kind, name) in WORKLOADS {
        let rollout = kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "rollout", "status"])
            .arg(format!("{kind}/{name}"))
            .arg("--timeout=300s")
            .any_code()
            .read_only()
            .output()
            .await?;
        if !rollout.success() {
            problems.push(format!(
                "{kind}/{name} is not ready: {}",
                rollout.combined().trim()
            ));
        }
    }

    match wait_db(
        ctx,
        cluster,
        s.db_instances.into(),
        Duration::from_secs(300),
    )
    .await
    {
        Ok(db) => {
            let primary = db["status"]["currentPrimary"].as_str().unwrap_or_default();
            let places = db_places(ctx, cluster).await?;
            ctx.log(&format!(
                "console-db: {} (primary {primary})",
                places
                    .iter()
                    .map(|(pod, node, region)| format!("{pod} on {node} in {region}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            let regions: std::collections::BTreeSet<&str> =
                places.iter().map(|(_, _, r)| r.as_str()).collect();
            if s.db_instances > 1 && regions.len() < 2 {
                ctx.note(&format!(
                    "console-db's instances are all in {}: the workers that take volumes \
                     are in one location, and losing it takes the database with it",
                    regions.into_iter().collect::<Vec<_>>().join(", ")
                ));
            }
        }
        Err(err) => problems.push(format!("{err:#}")),
    }
    if kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "pvc", CLAIM, "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?
        .success()
    {
        ctx.note(&format!(
            "{NAMESPACE}/{CLAIM}, the volume console-db had before CloudNativePG, is kept as \
             the copy from before the move; nothing uses it"
        ));
    }

    let host = s.host.as_deref().unwrap_or_default();
    let api_host = s.api_host();
    let certs: Vec<(String, String)> = s
        .sites(&api_host)
        .iter()
        .flat_map(Site::certificates)
        .collect();
    for (name, secret) in certs {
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
                "the certificate for {name} is not ready yet; once DNS points at the workers \
                 and the {ISSUER} ClusterIssuer exists, cert-manager gets it \
                 (kubectl -n {NAMESPACE} describe certificate {secret})"
            ));
        }
    }

    if !problems.is_empty() {
        bail!("{}\n\n{}", problems.join("\n"), logs(ctx, cluster).await);
    }
    ctx.log(&format!(
        "https://{host} and https://{} are up",
        s.api_host()
    ));
    if smtp_fingerprint(ctx, cluster).await?.is_none() {
        ctx.note(&format!(
            "nobody can sign up or log in yet: the codes can't be mailed. Run again with \
             SMTP_PASSWORD set to the password of {}",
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
            host: Some("uzcode.ai".into()),
            old_hosts: Vec::new(),
            old_api_hosts: Vec::new(),
            image: "ghcr.io/evgnomon/uzcode-console:abc123".into(),
            registry: None,
            replicas: 2,
            api_image: "ghcr.io/evgnomon/uzcode-api:abc123".into(),
            api_replicas: 2,
            size: "10Gi".into(),
            class: ANY_CLASS.into(),
            db_instances: 2,
            db_image: DB_IMAGE.into(),
            dns_target: None,
            dns_zone: "uzcode.ai".into(),
            smtp_host: "mail.clusterlean.net".into(),
            smtp_port: 465,
            smtp_user: "no-reply@uzcode.ai".into(),
            smtp_password: None,
            iam_url: "https://iam.clusterlean.com".into(),
            staff_from: vec!["198.51.100.7".parse().unwrap()],
            runtime_class: None,
            forgejo_host: None,
            services_url: None,
            privacy_url: None,
            repo: Repo::default(),
        }
    }

    fn item<'a>(list: &'a Value, kind: &str, name: &str) -> &'a Value {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == kind && i["metadata"]["name"] == name)
            .unwrap()
    }

    /// A console logs in at its own cluster's IAM, never at ours by
    /// default (#205).
    #[test]
    fn the_console_logs_in_at_its_own_iam() {
        assert_eq!(
            iam_url(Some("console.mycompany.com"), Some("iam.mycompany.com")).unwrap(),
            "https://iam.mycompany.com"
        );
        let err = iam_url(Some("console.mycompany.com"), None).unwrap_err();
        assert!(err.to_string().contains("iam.mycompany.com"), "{err}");
        assert!(!err.to_string().contains("clusterlean"), "{err}");
        // No console, nothing to point.
        assert_eq!(iam_url(None, None).unwrap(), "");
    }

    #[test]
    fn runs_under_restricted_pod_security() {
        let s = settings();
        let m = s.manifest(&s.size, None, &Bootstrap::Fresh);
        let pods = crate::kube::pod_specs(&m);
        // The console and the API; the operator makes console-db's.
        assert_eq!(pods.len(), 2);
        for (name, pod) in pods {
            assert_eq!(
                crate::kube::restricted_violations(pod),
                Vec::<String>::new(),
                "{name}"
            );
        }
    }

    #[test]
    fn two_copies_on_two_nodes_with_budgets() {
        let s = settings();
        let m = s.manifest(&s.size, None, &Bootstrap::Fresh);
        let found = ha::findings(&m, &m);
        assert!(found.problems.is_empty(), "{:?}", found.problems);
        assert_eq!(found.ok, 2);
        assert!(found.single.is_empty(), "{:?}", found.single);
    }

    #[test]
    fn holds_no_kubernetes_api_token() {
        let s = settings();
        let m = s.manifest(&s.size, None, &Bootstrap::Fresh);
        assert_eq!(crate::kube::roles::tokens::workload_specs(&m).len(), 2);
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
    fn two_database_instances_in_two_locations() {
        let s = settings();
        let m = s.manifest(&s.size, None, &Bootstrap::Fresh);
        let db = item(&m, "Cluster", DB);
        assert_eq!(db["apiVersion"], DB_API);
        let spec = &db["spec"];
        assert_eq!(spec["instances"], 2);
        assert_eq!(spec["imageName"], DB_IMAGE);
        assert_eq!(spec["enablePDB"], true);
        assert_eq!(spec["primaryUpdateMethod"], "switchover");
        // Shorter than the operator's 15 s, longer than the renew deadline.
        let lease = &spec["primaryLease"];
        assert!(lease["leaseDurationSeconds"].as_u64() < Some(15));
        assert!(lease["leaseDurationSeconds"].as_u64() > lease["renewDeadlineSeconds"].as_u64());
        assert_eq!(spec["storage"]["storageClass"], ANY_CLASS);
        assert_eq!(spec["storage"]["size"], "10Gi");
        // Never two on one node, and one per location while there are two.
        assert_eq!(spec["affinity"]["podAntiAffinityType"], "required");
        assert_eq!(spec["affinity"]["topologyKey"], HOST_KEY);
        let spread = spec["topologySpreadConstraints"].as_array().unwrap();
        let region = spread
            .iter()
            .find(|c| c["topologyKey"] == REGION_KEY)
            .unwrap();
        assert_eq!(region["whenUnsatisfiable"], "DoNotSchedule");
        assert_eq!(
            region["labelSelector"]["matchLabels"]["cnpg.io/cluster"],
            DB
        );
        assert_eq!(
            region["labelSelector"]["matchLabels"]["cnpg.io/podRole"],
            "instance"
        );
        let exprs = &spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
            ["nodeSelectorTerms"][0]["matchExpressions"];
        assert!(exprs.as_array().unwrap().contains(&json!(
            {"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]}
        )));
        // The operator reaches the instances through the namespace's policy.
        let policy = item(&m, "NetworkPolicy", "from-the-cnpg-operator");
        assert_eq!(
            policy["spec"]["podSelector"]["matchLabels"]["cnpg.io/cluster"],
            DB
        );
        assert_eq!(
            policy["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            cnpg::NAMESPACE
        );
    }

    #[test]
    fn a_new_database_is_the_apis_owned_by_console() {
        let spec = Bootstrap::Fresh.spec();
        let initdb = &spec["bootstrap"]["initdb"];
        assert_eq!(initdb["database"], API);
        assert_eq!(initdb["owner"], DB_USER);
        assert_eq!(initdb["secret"]["name"], DB_AUTH_SECRET);
        assert!(initdb["import"].is_null());
        assert!(spec["externalClusters"].is_null());
    }

    #[test]
    fn the_deployments_data_is_imported_whole() {
        let spec = Bootstrap::Import.spec();
        let import = &spec["bootstrap"]["initdb"]["import"];
        assert_eq!(import["type"], "monolith");
        assert_eq!(import["databases"], json!(["*"]));
        assert_eq!(import["roles"], json!([DB_USER]));
        assert_eq!(import["source"]["externalCluster"], DB_SOURCE);
        let source = &spec["externalClusters"][0];
        assert_eq!(source["name"], DB_SOURCE);
        assert_eq!(source["connectionParameters"]["host"], DB);
        assert_eq!(source["connectionParameters"]["port"], "5432");
        assert_eq!(source["password"]["name"], DB_SECRET);
        // Only the Cluster and its policy are applied for the move.
        let s = settings();
        let db = only_db(&s.manifest(&s.size, None, &Bootstrap::Import));
        let kinds: Vec<_> = db["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["kind"].clone())
            .collect();
        assert_eq!(kinds, [json!("Cluster"), json!("NetworkPolicy")]);
    }

    #[test]
    fn a_clusters_bootstrap_is_carried_over() {
        let spec = json!({
            "instances": 2,
            "bootstrap": {"initdb": {"database": "api", "import": {"type": "monolith"}}},
            "externalClusters": [{"name": "deployment"}],
        });
        let s = settings();
        let m = s.manifest(&s.size, None, &Bootstrap::Kept(spec.clone()));
        let db = item(&m, "Cluster", DB);
        assert_eq!(db["spec"]["bootstrap"], spec["bootstrap"]);
        assert_eq!(db["spec"]["externalClusters"], spec["externalClusters"]);
        let fresh = Bootstrap::Kept(json!({"bootstrap": {"initdb": {"database": "api"}}})).spec();
        assert!(fresh.get("externalClusters").is_none());
    }

    #[test]
    fn the_console_finds_its_database_and_its_keys() {
        let m = settings().manifest("10Gi", Some("def"), &Bootstrap::Fresh);
        let console = item(&m, "Deployment", NAME);
        assert_eq!(console["spec"]["replicas"], 2);
        let pod = &console["spec"]["template"];
        assert_eq!(pod["metadata"]["annotations"][SMTP_FINGERPRINT], "def");
        let container = &pod["spec"]["containers"][0];
        assert_eq!(container["imagePullPolicy"], "IfNotPresent");
        let env = container["env"].as_array().unwrap();
        let get = |name: &str| env.iter().find(|e| e["name"] == name).unwrap();
        assert_eq!(get("PUBLIC_URL")["value"], "https://uzcode.ai");
        assert_eq!(get("PGHOST")["value"], DB_HOST);
        assert_eq!(
            get("PGPASSWORD")["valueFrom"]["secretKeyRef"]["name"],
            DB_SECRET
        );
        assert!(!env.iter().any(|e| e["name"] == "STRIPE_SECRET_KEY"));
        // Its links are the cluster's to say; without any it starts too.
        for key in [SERVICES_URL, PRIVACY_URL] {
            let link = &get(key)["valueFrom"]["configMapKeyRef"];
            assert_eq!(link["name"], LINKS);
            assert_eq!(link["key"], key);
            assert_eq!(link["optional"], true);
        }
        assert_eq!(get("SMTP_HOST")["value"], "mail.clusterlean.net");
        assert_eq!(get("SMTP_PORT")["value"], "465");
        assert_eq!(get("SMTP_USER")["value"], "no-reply@uzcode.ai");
        assert_eq!(
            get(SMTP_PASSWORD)["valueFrom"]["secretKeyRef"]["name"],
            SMTP_SECRET
        );
    }

    #[test]
    fn the_links_are_kept_in_a_config_map() {
        let ours = "https://clusterlean.com/uzcode/";
        let url = |given: &str| link_url("console_services_url", Some(given.into()));
        assert_eq!(link_url("console_services_url", None).unwrap(), None);
        assert_eq!(url(&format!(" {ours} ")).unwrap().as_deref(), Some(ours));
        assert_eq!(url("").unwrap().as_deref(), Some(""));
        assert!(url("javascript:alert(1)").is_err());

        // A run told one link leaves the other as the cluster has it.
        let notice = "https://acme.example/privacy";
        let s = Settings {
            privacy_url: Some(notice.into()),
            ..settings()
        };
        assert!(settings().links().is_empty());
        let data = |have: Value, s: &Settings| links_config(&have, &s.links())["data"].clone();
        assert_eq!(data(Value::Null, &s), json!({PRIVACY_URL: notice}));
        let both = json!({SERVICES_URL: ours, PRIVACY_URL: notice});
        assert_eq!(data(json!({SERVICES_URL: ours}), &s), both);
        let without = Settings {
            services_url: Some("".into()),
            ..settings()
        };
        assert_eq!(data(both, &without), json!({PRIVACY_URL: notice}));
    }

    #[test]
    fn the_pages_link_to_the_owners_forge_and_source() {
        let links = |s: &Settings| {
            let m = s.manifest("10Gi", None, &Bootstrap::Fresh);
            let pod = &item(&m, "Deployment", NAME)["spec"]["template"]["spec"];
            let env = pod["containers"][0]["env"].as_array().unwrap().clone();
            ["FORGE_URL", "REPO_URL"].map(|name| {
                env.iter()
                    .find(|e| e["name"] == name)
                    .map(|e| e["value"].as_str().unwrap().to_string())
            })
        };
        // Not told any, the console has ours.
        assert_eq!(links(&settings()), [None, None]);
        let own = Settings {
            forgejo_host: Some("git.acme.example".into()),
            repo: Repo::parse("https://code.acme.example/it/uz.git").unwrap(),
            ..settings()
        };
        assert_eq!(
            links(&own),
            [
                Some("https://git.acme.example".into()),
                Some("https://code.acme.example/it/uz".into())
            ]
        );
    }

    #[test]
    fn latest_is_pulled_again() {
        let s = Settings {
            image: "ghcr.io/evgnomon/uzcode-console:latest".into(),
            ..settings()
        };
        let m = s.manifest("10Gi", None, &Bootstrap::Fresh);
        let c = &item(&m, "Deployment", NAME)["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(c["imagePullPolicy"], "Always");
    }

    #[test]
    fn pulls_from_the_cluster_registry_with_its_login() {
        let pull_secrets = |s: &Settings| {
            let m = s.manifest("10Gi", None, &Bootstrap::Fresh);
            item(&m, "Deployment", NAME)["spec"]["template"]["spec"]["imagePullSecrets"].clone()
        };
        let ours = Settings {
            image: "registry.example.com/uzcode-console:latest".into(),
            registry: Some("registry.example.com".into()),
            ..settings()
        };
        assert_eq!(ours.pull_registry(), Some("registry.example.com"));
        assert_eq!(pull_secrets(&ours), json!([{"name": PULL_SECRET}]));
        let m = ours.manifest("10Gi", None, &Bootstrap::Fresh);
        assert_eq!(
            item(&m, "StatefulSet", API)["spec"]["template"]["spec"]["imagePullSecrets"],
            json!([{"name": PULL_SECRET}])
        );
        let ghcr = Settings {
            registry: Some("registry.example.com".into()),
            ..settings()
        };
        assert_eq!(ghcr.pull_registry(), None);
        assert!(pull_secrets(&ghcr).is_null());
    }

    #[test]
    fn the_api_runs_named_on_its_own_database() {
        let m = settings().manifest("10Gi", Some("def"), &Bootstrap::Fresh);
        let api = item(&m, "StatefulSet", API);
        assert_eq!(api["spec"]["replicas"], 2);
        assert_eq!(
            api["spec"]["template"]["metadata"]["annotations"][SMTP_FINGERPRINT],
            "def"
        );
        let container = &api["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(container["image"], "ghcr.io/evgnomon/uzcode-api:abc123");
        let env = container["env"].as_array().unwrap();
        let get = |name: &str| env.iter().find(|e| e["name"] == name).unwrap();
        assert_eq!(
            get("UZCODE_AGENT_NODE_NAME")["valueFrom"]["fieldRef"]["fieldPath"],
            "metadata.name"
        );
        assert_eq!(
            get("UZCODE_AGENT_DATABASE_URL")["value"],
            "postgres://console:$(DB_PASSWORD)@console-db-rw:5432/api"
        );
        // DB_PASSWORD comes first, so the URL can use it.
        assert_eq!(env[0]["name"], "DB_PASSWORD");
        assert_eq!(
            get("UZCODE_AGENT_CONSOLE_URL")["value"],
            "https://uzcode.ai"
        );
        assert_eq!(get("UZCODE_AGENT_COOKIE_DOMAIN")["value"], "uzcode.ai");
        assert_eq!(
            get("UZCODE_AGENT_PUBLIC_URL")["value"],
            "https://api.uzcode.ai"
        );
        // People log in at IAM, as the client this role keeps there.
        assert_eq!(
            get("UZCODE_AGENT_IAM_URL")["value"],
            "https://iam.clusterlean.com"
        );
        assert_eq!(get("UZCODE_AGENT_IAM_CLIENT_ID")["value"], IAM_CLIENT);
        assert_eq!(
            get("UZCODE_AGENT_IAM_CLIENT_SECRET")["valueFrom"]["secretKeyRef"]["name"],
            IAM_CLIENT_SECRET
        );
        // A parked package is mailed from the console's account.
        assert_eq!(
            get("UZCODE_AGENT_SMTP_HOST")["value"],
            "mail.clusterlean.net"
        );
        assert_eq!(get("UZCODE_AGENT_SMTP_PORT")["value"], "465");
        assert_eq!(get("UZCODE_AGENT_SMTP_USER")["value"], "no-reply@uzcode.ai");
        let password = &get("UZCODE_AGENT_SMTP_PASSWORD")["valueFrom"]["secretKeyRef"];
        assert_eq!(password["name"], SMTP_SECRET);
        assert_eq!(password["key"], SMTP_PASSWORD);
        // Until it's there, the API runs without mail.
        assert_eq!(password["optional"], true);
        // Paying is IAM's.
        assert!(
            !env.iter()
                .any(|e| e["name"] == "UZCODE_AGENT_STRIPE_SECRET_KEY")
        );
        assert_eq!(
            get("UZCODE_AGENT_SECRET_KEY")["valueFrom"]["secretKeyRef"]["name"],
            API_SECRET
        );

        let console = item(&m, "Deployment", NAME);
        let env = console["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
        let get = |name: &str| env.iter().find(|e| e["name"] == name).unwrap();
        assert_eq!(get("API_URL")["value"], "https://api.uzcode.ai");
        assert_eq!(get("API_INTERNAL_URL")["value"], "http://api:8000");

        let gateway = item(&m, "Gateway", API);
        assert_eq!(gateway["spec"]["listeners"][0]["hostname"], "api.uzcode.ai");
        assert_eq!(
            gateway["spec"]["listeners"][0]["tls"]["certificateRefs"][0]["name"],
            API_TLS_SECRET
        );
        let route = item(&m, "HTTPRoute", API);
        assert_eq!(route["spec"]["rules"][0]["backendRefs"][0]["name"], API);
    }

    /// With Forgejo on the cluster, the API labels work packages' issues
    /// with their state, with uz-work's token (#224); without, it's not told
    /// where any forge is.
    #[test]
    fn the_api_reaches_forgejo_on_the_same_cluster() {
        let env = |s: &Settings| {
            let m = s.manifest("10Gi", None, &Bootstrap::Fresh);
            item(&m, "StatefulSet", API)["spec"]["template"]["spec"]["containers"][0]["env"]
                .as_array()
                .unwrap()
                .clone()
        };
        let none = env(&settings());
        assert!(
            !none
                .iter()
                .any(|e| e["name"].as_str().unwrap().contains("FORGEJO"))
        );
        let with = Settings {
            forgejo_host: Some("git.clusterlean.com".into()),
            ..settings()
        };
        let env = env(&with);
        let get = |name: &str| env.iter().find(|e| e["name"] == name).unwrap();
        assert_eq!(
            get("UZCODE_AGENT_FORGEJO_URL")["value"],
            "https://git.clusterlean.com"
        );
        let token = &get("UZCODE_AGENT_FORGEJO_TOKEN")["valueFrom"]["secretKeyRef"];
        assert_eq!(token["name"], FORGEJO_SECRET);
        assert_eq!(token["key"], "token");
        // Until it's made, the API runs without it.
        assert_eq!(token["optional"], true);
        for (name, key) in [("DRIVE", "token"), ("MERGE", "merge"), ("ISSUE", "issue")] {
            let token = &get(&format!("UZCODE_AGENT_FORGEJO_{name}_TOKEN"))["valueFrom"];
            assert_eq!(token["secretKeyRef"]["name"], FORGEJO_DRIVE_SECRET);
            assert_eq!(token["secretKeyRef"]["key"], key);
            assert_eq!(token["secretKeyRef"]["optional"], true);
        }
    }

    #[test]
    fn hosts_get_uzcoded_from_your_own_repository() {
        let repo_url = |s: &Settings| {
            let m = s.manifest("10Gi", None, &Bootstrap::Fresh);
            item(&m, "StatefulSet", API)["spec"]["template"]["spec"]["containers"][0]["env"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["name"] == "UZCODE_AGENT_REPO_URL")
                .map(|e| e["value"].clone())
        };
        assert_eq!(repo_url(&settings()), None);
        let own = Settings {
            repo: Repo::parse("https://git.example.com/ada/uzcode.git").unwrap(),
            ..settings()
        };
        assert_eq!(
            repo_url(&own),
            Some(json!("https://git.example.com/ada/uzcode"))
        );
    }

    #[test]
    fn the_edge_goes_through_the_gates() {
        let m = settings().manifest("10Gi", None, &Bootstrap::Fresh);
        let ports = |name: &str| {
            item(&m, "Service", name)["spec"]["ports"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p["port"].as_u64().unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(ports(NAME), [u64::from(mesh::PORT)]);
        // The console still calls the API on its own port, in the namespace.
        assert_eq!(ports(API), [u64::from(mesh::PORT), u64::from(API_PORT)]);
        // The site's routes and the staff listener's go to the gate.
        for route in [NAME, API, "api-staff"] {
            let route = item(&m, "HTTPRoute", route);
            for rule in route["spec"]["rules"].as_array().unwrap() {
                for b in rule["backendRefs"].as_array().into_iter().flatten() {
                    assert_eq!(b["port"], mesh::PORT, "{route}");
                }
            }
        }
        for (kind, name) in [("Deployment", NAME), ("StatefulSet", API)] {
            item(&m, "BackendTLSPolicy", name);
            let pod = &item(&m, kind, name)["spec"]["template"]["spec"];
            assert_eq!(pod["initContainers"][0]["name"], "mesh-gate");
        }
    }

    #[test]
    fn the_console_and_the_api_run_on_gvisor_when_there_is_a_class() {
        let pods = |s: &Settings| {
            let m = s.manifest("10Gi", None, &Bootstrap::Fresh);
            [("Deployment", NAME), ("StatefulSet", API)]
                .map(|(kind, name)| item(&m, kind, name)["spec"]["template"]["spec"].clone())
        };
        for pod in pods(&settings()) {
            assert!(pod.get("runtimeClassName").is_none());
        }
        let on = Settings {
            runtime_class: Some("gvisor".into()),
            ..settings()
        };
        let m = on.manifest("10Gi", None, &Bootstrap::Fresh);
        for pod in pods(&on) {
            assert_eq!(pod["runtimeClassName"], "gvisor");
        }
        // Postgres stays on runc: the internet never reaches it.
        assert!(
            item(&m, "Cluster", DB)["spec"]
                .get("runtimeClassName")
                .is_none()
        );
    }

    #[test]
    fn serves_https_on_the_host() {
        let m = settings().manifest("10Gi", None, &Bootstrap::Fresh);
        let gateway = item(&m, "Gateway", NAME);
        assert_eq!(gateway["spec"]["listeners"][0]["hostname"], "uzcode.ai");
        assert_eq!(
            gateway["spec"]["listeners"][0]["tls"]["certificateRefs"][0]["name"],
            TLS_SECRET
        );
        let redirect = item(&m, "HTTPRoute", "console-redirect");
        assert_eq!(redirect["spec"]["hostnames"][0], "uzcode.ai");
    }

    #[test]
    fn old_names_redirect_and_their_api_still_serves() {
        let s = Settings {
            host: Some("uzcode.ai".into()),
            dns_zone: "uzcode.ai".into(),
            old_hosts: vec!["old.example".into()],
            old_api_hosts: vec!["api.old.example".into()],
            ..settings()
        };
        let m = s.manifest("10Gi", None, &Bootstrap::Fresh);
        let moved = item(&m, "HTTPRoute", "console-moved");
        assert_eq!(moved["spec"]["hostnames"], json!(["old.example"]));
        assert_eq!(
            moved["spec"]["rules"][0]["filters"][0]["requestRedirect"]["hostname"],
            "uzcode.ai"
        );
        let api = item(&m, "HTTPRoute", API);
        assert_eq!(
            api["spec"]["hostnames"],
            json!(["api.uzcode.ai", "api.old.example"])
        );
        let names: Vec<_> = s
            .names()
            .into_iter()
            .map(|(n, z)| format!("{n} in {z}"))
            .collect();
        assert_eq!(
            names,
            [
                "uzcode.ai in uzcode.ai",
                "api.uzcode.ai in uzcode.ai",
                "old.example in old.example",
                "api.old.example in old.example"
            ]
        );
    }

    #[test]
    fn the_fingerprint_follows_the_password() {
        let smtp = |p: &str| Settings {
            smtp_password: Some(p.into()),
            ..settings()
        };
        assert_eq!(settings().smtp_fingerprint(), None);
        assert_ne!(smtp("a").smtp_fingerprint(), smtp("b").smtp_fingerprint());
    }

    #[test]
    fn nothing_but_the_edge_and_the_operator_comes_in() {
        use crate::kube::roles::netpol;
        let s = settings();
        let api = s.api_host();
        let m = applied(
            &Cluster::default(),
            s.manifest(&s.size, None, &Bootstrap::Fresh),
            &s.sites(&api),
        );
        assert_eq!(netpol::problems(&m, &[NAMESPACE]), Vec::<String>::new());
        let edge = netpol::find(&m, NAMESPACE, envoy_gateway::EDGE_ONLY).unwrap();
        // The Envoys on the gates' port only; the namespace's own pods on any.
        assert_eq!(
            edge["spec"]["ingress"][0]["ports"],
            json!([{"port": mesh::PORT, "protocol": "TCP"}])
        );
        assert!(edge["spec"]["ingress"][1]["ports"].is_null());
        assert!(netpol::find(&m, NAMESPACE, "from-the-cnpg-operator").is_some());
    }
}
