// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! A small website of our own image behind the edge, as the
//! [`clusterlean`](super::clusterlean) and [`static_site`](super::static_site)
//! roles run theirs: a Deployment `web` in a namespace of its own, copies on
//! different nodes with a PDB, through the edge
//! ([`envoy_gateway`](super::envoy_gateway)) with Let's Encrypt certificates
//! and the WAF, more names sent to the first, and connections from the
//! Envoys only, through the site's gate ([`mesh`](super::mesh)).
//!
//! The image answers HTTP on [`CONTAINER_PORT`], runs as any user but root
//! and writes nothing to its root.

use crate::configure::ctx::Ctx;
use crate::configure::engine::Outcome;
use crate::dns::{self, names, pdns::RRset};
use crate::kube::cluster::{CONTROL_PLANE, Cluster};
use crate::kube::roles::envoy_gateway::{self, Exposure, ISSUER, Site};
use crate::kube::roles::{ha, mail, mesh, sandbox};
use crate::kube::{apply, kubectl, restricted_container, restricted_pod};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

/// The Deployment, its Service, Gateway and routes.
pub const NAME: &str = "web";
pub const CONTAINER_PORT: u16 = 8080;
/// `node`, as our images run.
const UID: u32 = 1000;
/// The Secret with the login to the cluster's registry.
pub const PULL_SECRET: &str = "registry";
/// A short TTL, so a move of the edge lands soon.
const TTL: u32 = 300;

/// One site, and all that differs from one to the next.
#[derive(Debug, Clone)]
pub struct Web<'a> {
    pub namespace: &'a str,
    /// The name it answers on.
    pub host: &'a str,
    /// Names sent to `host`.
    pub moved: &'a [String],
    pub tls_secret: &'a str,
    pub image: &'a str,
    /// The image is pulled with the login in [`PULL_SECRET`].
    pub pull_secret: bool,
    pub replicas: u32,
    /// gVisor's RuntimeClass, or runc without one.
    pub runtime_class: Option<&'a str>,
    /// The path that says it's up.
    pub health: &'a str,
    /// The container's environment.
    pub env: Vec<Value>,
    /// What it calls through the mesh.
    pub caller: Option<mesh::Caller<'a>>,
}

/// The labels of the site's pods.
pub fn labels() -> Value {
    json!({"app.kubernetes.io/name": NAME})
}

impl<'a> Web<'a> {
    /// The site's gate: the Envoys, by their certificate, and no one else.
    pub fn gate(&self) -> mesh::Gate<'a> {
        mesh::Gate::behind_the_edge(self.namespace, NAME, CONTAINER_PORT)
    }

    /// Where the site answers on the edge.
    pub fn site(&self) -> Site<'a> {
        Site {
            namespace: self.namespace,
            name: NAME,
            host: self.host,
            tls_secret: self.tls_secret,
            service: NAME,
            port: mesh::PORT,
            also: &[],
            moved: self.moved,
            exposure: Exposure::Public,
        }
    }

    /// Every name the site answers on, the moved ones too.
    pub fn names(&self) -> Vec<&'a str> {
        std::iter::once(self.host)
            .chain(self.moved.iter().map(String::as_str))
            .collect()
    }

    /// Everything the site is, as one kubectl `List`.
    pub fn manifest(&self) -> Value {
        let mut web = self.deployment();
        let spec = &mut web["spec"]["template"]["spec"];
        if self.pull_secret {
            spec["imagePullSecrets"] = json!([{"name": PULL_SECRET}]);
        }
        if !self.env.is_empty() {
            spec["containers"][0]["env"] = json!(self.env);
        }
        sandbox::put_on(spec, self.runtime_class);
        let gate = self.gate();
        gate.add_to(&mut web);
        if let Some(caller) = &self.caller {
            caller.add_to(&mut web);
        }
        let service = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": NAME, "namespace": self.namespace},
            "spec": {
                "selector": labels(),
                // The gate only: the app's own port takes nothing from the
                // edge.
                "ports": [gate.service_port()],
            },
        });
        let items = [
            vec![web, service, ha::pdb(NAME, self.namespace, &labels())],
            gate.objects(),
            self.caller
                .as_ref()
                .map(|c| c.objects())
                .unwrap_or_default(),
            self.site().objects(),
        ]
        .concat();
        json!({"apiVersion": "v1", "kind": "List", "items": items})
    }

    /// What [`install`](Self::install) applies on `cluster`: the site, and
    /// the namespace kept to the edge once the edge is Envoy's.
    pub fn applied(&self, cluster: &Cluster) -> Value {
        let manifest = envoy_gateway::with_traefik(self.manifest(), cluster, &[self.site()]);
        envoy_gateway::guarded_gated(manifest, cluster, self.namespace, &[])
    }

    fn deployment(&self) -> Value {
        let mut sc = restricted_container();
        sc["readOnlyRootFilesystem"] = json!(true);
        let mut pod_labels = labels();
        pod_labels["app.kubernetes.io/part-of"] = json!(self.namespace);
        let pull = if self.image.ends_with(":latest") {
            "Always"
        } else {
            "IfNotPresent"
        };
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": NAME, "namespace": self.namespace, "labels": pod_labels},
            "spec": {
                "replicas": self.replicas,
                // clusterlean.com's old manifest made its Deployment with
                // this selector, which can't change.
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
                            "image": self.image,
                            "imagePullPolicy": pull,
                            "ports": [{"name": "http", "containerPort": CONTAINER_PORT}],
                            "readinessProbe": {"httpGet": {"path": self.health, "port": "http"}, "periodSeconds": 5},
                            "livenessProbe": {"httpGet": {"path": self.health, "port": "http"}, "periodSeconds": 20},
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

    /// Applies `manifest` ([`applied`](Self::applied), and what the role
    /// adds to it), and waits for the site when that changed something.
    pub async fn install(&self, ctx: &Ctx, cluster: &Cluster, manifest: &Value) -> Result<Outcome> {
        let outcome = apply(ctx, cluster, &manifest.to_string()).await?;
        if !ctx.check() && outcome != Outcome::Ok {
            self.rolled_out(ctx, cluster).await?;
        }
        Ok(outcome)
    }

    /// Fails while the Deployment isn't ready.
    async fn rolled_out(&self, ctx: &Ctx, cluster: &Cluster) -> Result<()> {
        let rollout = kubectl(ctx, cluster)
            .args(["-n", self.namespace, "rollout", "status"])
            .arg(format!("deployment/{NAME}"))
            .arg("--timeout=300s")
            .any_code()
            .read_only()
            .output()
            .await?;
        if !rollout.success() {
            bail!(
                "deployment/{NAME} isn't ready: {}\n(kubectl -n {} logs deployment/{NAME})",
                rollout.combined().trim(),
                self.namespace
            );
        }
        Ok(())
    }

    /// Checks the site runs, has its certificates and answers. One that
    /// waits for DNS or Let's Encrypt is a note, not a failure.
    pub async fn verify(&self, ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
        if ctx.check() && ctx.deps_changed() {
            return Ok(Outcome::Skipped("checked once it is installed".into()));
        }
        self.rolled_out(ctx, cluster).await?;
        for (host, secret) in self.site().certificates() {
            let cert = kubectl(ctx, cluster)
                .args([
                    "-n",
                    self.namespace,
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
                    "the certificate for {host} is not ready yet; once DNS points at the edge \
                     and the {ISSUER} ClusterIssuer exists, cert-manager gets it \
                     (kubectl -n {} describe certificate {secret})",
                    self.namespace
                ));
                return Ok(Outcome::Ok);
            }
        }
        let url = format!("https://{}{}", self.host, self.health);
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
        Ok(Outcome::Ok)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
