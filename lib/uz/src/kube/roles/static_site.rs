// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `static_site`: any website that is only pages, like clusterlean.org
//! (ADR-0007, WP-47). Bring an image that serves your pages, say its name
//! in a ConfigMap, and it's on the internet with two copies on two nodes and
//! a PDB, Let's Encrypt certificates, the WAF, and the `www.` name sent to
//! the apex, as [`web`](super::web) runs any site. It runs on gVisor
//! ([`sandbox`](super::sandbox)) as the Envoys do (`gvisor`).
//!
//! A site only answers: it takes connections from the Envoys, through its
//! gate, and its pods can open none, not even for DNS ([`no_way_out`]). One
//! that sends mail or asks an API needs a role of its own.
//!
//! The image serves HTTP on port 8080, with a 200 on `/`, as a user that
//! isn't root and on a root it can't write to. When it's on the cluster's
//! own [`registry`](super::registry), the role keeps the login to it.
//!
//! The settings are on the cluster, not in the user config: a site is a
//! namespace of its own with the label [`LABEL`], and the ConfigMap
//! [`CONFIG`] in it. As many as you like:
//!
//! ```yaml
//! apiVersion: v1
//! kind: Namespace
//! metadata:
//!   name: example-org
//!   labels: {uzcode.ai/static-site: "true"}
//! ---
//! apiVersion: v1
//! kind: ConfigMap
//! metadata: {name: site, namespace: example-org}
//! data:
//!   host: example.org
//!   image: registry.example.com/example-org:1
//!   dns_zone: example.org
//! ```
//!
//! * `host`: the name the site answers on.
//! * `image`: what serves it. A sync rolls out what this says, so a new
//!   version of the site is a new tag here.
//! * `replicas`: (default: 2).
//! * `moved`: names sent to `host`, with spaces between them (default:
//!   `www.<host>`; empty: none).
//! * `dns_zone`: the zone on the cluster's name servers (`uz dns`) the names
//!   are in, which has to be there already. The role then keeps their A
//!   records at the edge, and leaves the zone's others alone. Without it
//!   the names are yours to point there.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::kube::cluster::Cluster;
use crate::kube::roles::console::registry_login;
use crate::kube::roles::envoy_gateway::{self, Site};
use crate::kube::roles::forgejo::check_resolves;
use crate::kube::roles::web::{self, PULL_SECRET, Web};
use crate::kube::roles::{netpol, registry, sandbox, tokens};
use crate::kube::{apply, kubectl};
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

/// The label of a namespace that has a site, `true`.
pub const LABEL: &str = "uzcode.ai/static-site";
/// The ConfigMap with its settings.
pub const CONFIG: &str = "site";
const TLS_SECRET: &str = "web-tls";
const KEYS: [&str; 5] = ["host", "image", "replicas", "moved", "dns_zone"];

/// A site as the cluster has it: its namespace, and what its ConfigMap
/// says, when it's there.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Found {
    pub namespace: String,
    pub data: Option<BTreeMap<String, String>>,
}

/// Whether `namespace`, as the cluster has it, is a site's.
pub fn labelled(namespace: &Value) -> bool {
    namespace["metadata"]["labels"][LABEL] == "true"
}

/// The sites among `namespaces`, with their settings from `configmaps`.
pub fn found(namespaces: &Value, configmaps: &Value) -> Vec<Found> {
    let items = |list: &Value| list["items"].as_array().cloned().unwrap_or_default();
    let configmaps = items(configmaps);
    items(namespaces)
        .iter()
        .filter(|n| labelled(n))
        .filter_map(|n| n["metadata"]["name"].as_str())
        .map(|ns| Found {
            namespace: ns.to_string(),
            data: configmaps
                .iter()
                .find(|c| c["metadata"]["namespace"] == ns && c["metadata"]["name"] == CONFIG)
                .map(|c| serde_json::from_value(c["data"].clone()).unwrap_or_default()),
        })
        .collect()
}

/// The arguments of `kubectl get` for the ConfigMaps of [`found`].
pub const CONFIGMAPS: [&str; 4] = ["configmaps", "-A", "--field-selector", "metadata.name=site"];

/// What a site's ConfigMap says.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub namespace: String,
    pub host: String,
    pub image: String,
    pub replicas: u32,
    pub moved: Vec<String>,
    pub dns_zone: Option<String>,
    /// gVisor's RuntimeClass, or runc without one.
    pub runtime_class: Option<String>,
}

impl Settings {
    /// Reads them, and says what's wrong with them.
    pub fn read(site: &Found) -> Result<Settings> {
        let ns = &site.namespace;
        let at = format!("the ConfigMap {ns}/{CONFIG}");
        if netpol::CHECKED.iter().any(|(n, _)| n == ns) || netpol::K3S_NAMESPACES.contains(&&**ns) {
            bail!("{ns} is something else's namespace: a site has one of its own");
        }
        let Some(data) = &site.data else {
            bail!("{ns} has the label {LABEL}, but no ConfigMap {CONFIG}: it has host and image");
        };
        if let Some(key) = data.keys().find(|k| !KEYS.contains(&k.as_str())) {
            bail!("{at} has {key}, which isn't one of {}", KEYS.join(", "));
        }
        let text = |key: &str| data.get(key).map(|v| v.trim()).filter(|v| !v.is_empty());
        let needed = |key: &str| text(key).ok_or_else(|| anyhow!("{at} has no {key}"));
        let name = |raw: &str| raw.trim_end_matches('.').to_lowercase();
        let host = name(needed("host")?);
        let moved: Vec<String> = match data.get("moved") {
            Some(names) => names.split_whitespace().map(name).collect(),
            None => vec![format!("www.{host}")],
        };
        if moved.contains(&host) {
            bail!("moved in {at} can't have {host}, the host itself");
        }
        let replicas = match text("replicas") {
            None => 2,
            Some(n) => match n.parse() {
                Ok(n) if n > 0 => n,
                _ => bail!("replicas in {at} is {n:?}, not a number from 1 on"),
            },
        };
        let dns_zone = text("dns_zone").map(name);
        if let Some(zone) = &dns_zone
            && let Some(out) = std::iter::once(&host)
                .chain(&moved)
                .find(|n| *n != zone && !n.ends_with(&format!(".{zone}")))
        {
            bail!("{out} isn't in {zone}, the dns_zone in {at}");
        }
        Ok(Settings {
            namespace: ns.clone(),
            image: needed("image")?.to_string(),
            host,
            replicas,
            moved,
            dns_zone,
            runtime_class: None,
        })
    }

    fn web(&self, pull_secret: bool) -> Web<'_> {
        Web {
            namespace: &self.namespace,
            host: &self.host,
            moved: &self.moved,
            tls_secret: TLS_SECRET,
            image: &self.image,
            pull_secret,
            replicas: self.replicas,
            runtime_class: self.runtime_class.as_deref(),
            health: "/",
            env: Vec::new(),
            caller: None,
        }
    }

    /// Where the site answers on the edge.
    pub fn site(&self) -> Site<'_> {
        self.web(false).site()
    }

    /// What `install` applies on `cluster`: the site, kept to the edge, with
    /// no way out.
    fn applied(&self, cluster: &Cluster, pull_secret: bool) -> Value {
        let mut manifest = self.web(pull_secret).applied(cluster);
        if let Some(items) = manifest["items"].as_array_mut() {
            items.push(no_way_out(&self.namespace));
        }
        manifest
    }

    /// Its namespace, which keeps the label it was found by.
    fn namespace(&self) -> Value {
        tokens::namespace_without_token(sandbox::label(
            json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": self.namespace, "labels": {LABEL: "true"}},
            }),
            self.runtime_class.as_deref(),
        ))
    }

    /// The cluster's registry, when the image comes from it. The registry's
    /// own route says its name.
    async fn pull_registry(&self, ctx: &Ctx, cluster: &Cluster) -> Result<Option<String>> {
        let route = kubectl(ctx, cluster)
            .args(["-n", registry::NAMESPACE, "get", "httproute"])
            .args([registry::NAMESPACE, "--ignore-not-found"])
            .args(["-o", "jsonpath={.spec.hostnames[0]}"])
            .any_code()
            .read_only()
            .output()
            .await?;
        // A cluster without the Gateway API's CRDs has no registry of ours.
        let host = route.stdout.trim().to_string();
        let ours = route.success() && self.image.starts_with(&format!("{host}/"));
        Ok((ours && !host.is_empty()).then_some(host))
    }
}

/// The policy that lets the site's pods in `namespace` open no connection.
/// Answers to those they take go out all the same. It's for them alone: the
/// mesh's probe (`mesh/probe`) tries the gate from a pod beside them.
pub fn no_way_out(namespace: &str) -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "no-way-out", "namespace": namespace},
        "spec": {"podSelector": {"matchLabels": web::labels()}, "policyTypes": ["Egress"]},
    })
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>, runtime_class: Option<String>) {
    let count = cluster.static_sites.len();
    plan.add(
        Task::new("static_site/report", "Find the sites that are only pages")
            .tags(&["static_site"])
            .when(
                count > 0,
                format!("no namespace has the label {LABEL}: \"true\""),
            )
            .run(move |ctx| async move {
                ctx.note(&format!("{count} site(s), each in a namespace of its own"));
                Ok(Outcome::Ok)
            }),
    );
    for site in &cluster.static_sites {
        site_tasks(plan, cluster, site, runtime_class.clone());
    }
}

/// The tasks of one site. Settings that can't be read fail its own and
/// leave the other sites' alone.
fn site_tasks(
    plan: &mut Plan,
    cluster: &Arc<Cluster>,
    site: &Found,
    runtime_class: Option<String>,
) {
    let ns = &site.namespace;
    let id = |step: &str| format!("static_site/{step}-{ns}");
    let settings = match Settings::read(site) {
        Ok(settings) => Arc::new(Settings {
            runtime_class,
            ..settings
        }),
        Err(err) => {
            plan.add(
                Task::new(id("install"), format!("Run the site of {ns}"))
                    .tags(&["static_site", ns])
                    .run(move |_| async move { Err(err) }),
            );
            return;
        }
    };
    let host = &settings.host;

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(id("namespace"), format!("Keep the namespace of {host}"))
            .tags(&["static_site", ns])
            .after(["static_site/report"])
            .run(move |ctx| async move {
                ctx.note(&format!("https://{}: {} x{}", s.host, s.image, s.replicas));
                apply(&ctx, &c, &s.namespace().to_string()).await
            }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(id("dns"), format!("Point {host}'s names at the edge"))
            .tags(&["static_site", "dns", ns])
            .after(["static_site/report"])
            .run(move |ctx| async move {
                let web = s.web(false);
                let Some(zone) = &s.dns_zone else {
                    for host in web.names() {
                        check_resolves(&ctx, &c, host).await?;
                    }
                    return Ok(Outcome::Skipped(
                        "no dns_zone; the names are yours to point at the edge".into(),
                    ));
                };
                web::keep_names(&ctx, &c, zone, &web.names()).await
            }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(id("install"), format!("Run {host} behind the edge"))
            .tags(&["static_site", ns])
            .after([
                id("namespace"),
                // cert-manager asks Let's Encrypt as soon as the Gateway is
                // there, so the names have to resolve by then.
                id("dns"),
                envoy_gateway::READY.to_string(),
                // Its kernel's RuntimeClass.
                sandbox::READY.to_string(),
                // The gate's certificate comes from the mesh's CA.
                "mesh/ca".to_string(),
            ])
            .run(move |ctx| async move {
                let registry = s.pull_registry(&ctx, &c).await?;
                let login = match &registry {
                    Some(host) => registry_login(&ctx, &c, &s.namespace, PULL_SECRET, host).await?,
                    None => Outcome::Ok,
                };
                let manifest = s.applied(&c, registry.is_some());
                let web = s.web(registry.is_some());
                Ok(login.and(web.install(&ctx, &c, &manifest).await?))
            }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            id("verify"),
            format!("Check {host} runs, has its certificates and answers"),
        )
        .tags(&["static_site", ns])
        .after([id("install")])
        .run(move |ctx| async move { s.web(false).verify(&ctx, &c).await }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::roles::mesh;

    fn site(data: &[(&str, &str)]) -> Found {
        Found {
            namespace: "example-org".into(),
            data: Some(
                data.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ),
        }
    }

    const LEAST: [(&str, &str); 2] = [
        ("host", "example.org"),
        ("image", "registry.example.com/example-org:1"),
    ];

    fn settings() -> Settings {
        Settings::read(&site(&LEAST)).unwrap()
    }

    fn wrong(more: &[(&str, &str)]) -> String {
        let data = [&LEAST, more].concat();
        Settings::read(&site(&data)).unwrap_err().to_string()
    }

    #[test]
    fn the_sites_are_the_labelled_namespaces_with_their_configmaps() {
        let namespaces = json!({"items": [
            {"metadata": {"name": "example-org", "labels": {LABEL: "true"}}},
            {"metadata": {"name": "new", "labels": {LABEL: "true"}}},
            {"metadata": {"name": "shop"}},
        ]});
        let configmaps = json!({"items": [
            {"metadata": {"namespace": "shop", "name": CONFIG}, "data": {"host": "shop.example"}},
            {"metadata": {"namespace": "example-org", "name": CONFIG}, "data": {
                "host": "example.org", "image": "registry.example.com/example-org:1",
            }},
        ]});
        let sites = found(&namespaces, &configmaps);
        let no_settings = Found {
            namespace: "new".into(),
            data: None,
        };
        assert_eq!(sites, [site(&LEAST), no_settings.clone()]);
        let err = Settings::read(&no_settings).unwrap_err().to_string();
        assert!(err.starts_with("new has the label"), "{err}");
        assert_eq!(CONFIGMAPS[3], format!("metadata.name={CONFIG}"));
    }

    #[test]
    fn a_name_and_an_image_are_enough() {
        let s = settings();
        assert_eq!(s.replicas, 2);
        assert_eq!(s.moved, ["www.example.org"]);
        assert_eq!(s.dns_zone, None);
        let all = Settings::read(&site(&[
            ("host", "Open.Example.org."),
            ("image", "x"),
            ("replicas", "3"),
            ("moved", "old.example.org\nolder.example.org"),
            ("dns_zone", "example.org"),
        ]))
        .unwrap();
        assert_eq!(all.host, "open.example.org");
        assert_eq!(all.replicas, 3);
        assert_eq!(all.moved, ["old.example.org", "older.example.org"]);
        let none = Settings::read(&site(&[LEAST[0], LEAST[1], ("moved", "")])).unwrap();
        assert!(none.moved.is_empty());
    }

    #[test]
    fn what_is_wrong_with_the_settings_is_said() {
        let no_image = Settings::read(&site(&LEAST[..1])).unwrap_err().to_string();
        assert_eq!(no_image, "the ConfigMap example-org/site has no image");
        assert!(wrong(&[("hots", "x")]).contains("has hots, which isn't one of host"));
        assert!(wrong(&[("replicas", "0")]).contains("not a number from 1 on"));
        assert!(wrong(&[("moved", "example.org")]).contains("the host itself"));
        // `badexample.org` only ends like `example.org`.
        assert!(
            wrong(&[("moved", "badexample.org"), ("dns_zone", "example.org")])
                .starts_with("badexample.org isn't in example.org")
        );
        // Another role's namespace isn't taken over, whatever its label.
        for ns in ["mail", "kube-system"] {
            let taken = Found {
                namespace: ns.into(),
                ..site(&LEAST)
            };
            assert!(Settings::read(&taken).is_err(), "{ns}");
        }
    }

    #[test]
    fn it_takes_the_envoys_only_and_has_no_way_out() {
        let m = settings().applied(&Cluster::default(), true);
        assert_eq!(netpol::problems(&m, &["example-org"]), Vec::<String>::new());
        let edge = netpol::find(&m, "example-org", envoy_gateway::EDGE_ONLY).unwrap();
        let envoys = &edge["spec"]["ingress"][0];
        assert_eq!(
            envoys["ports"],
            json!([{"port": mesh::PORT, "protocol": "TCP"}])
        );
        let out = netpol::find(&m, "example-org", "no-way-out").unwrap();
        let web = m["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == "Deployment")
            .unwrap();
        assert_eq!(
            out["spec"]["podSelector"]["matchLabels"],
            web["spec"]["selector"]["matchLabels"]
        );
        assert_eq!(out["spec"]["policyTypes"], json!(["Egress"]));
        assert!(out["spec"]["egress"].is_null());
        // The policies add up, so no other one may let anything out.
        assert!(!netpol::EGRESS_HELD.contains(&"example-org"));
    }

    #[test]
    fn it_runs_as_clusterlean_com_does_without_the_form() {
        let mut s = settings();
        s.runtime_class = Some("gvisor".into());
        let m = s.applied(&Cluster::default(), true);
        let items = m["items"].as_array().unwrap();
        let find = |kind: &str, name: &str| {
            items
                .iter()
                .find(|i| i["kind"] == kind && i["metadata"]["name"] == name)
                .unwrap_or_else(|| panic!("no {kind} {name}"))
        };
        assert!(
            items
                .iter()
                .all(|i| i["metadata"]["namespace"] == "example-org")
        );
        let web = find("Deployment", "web");
        assert_eq!(web["spec"]["replicas"], 2);
        let pod = &web["spec"]["template"]["spec"];
        assert_eq!(pod["runtimeClassName"], "gvisor");
        assert_eq!(pod["imagePullSecrets"][0]["name"], PULL_SECRET);
        assert_eq!(
            crate::kube::restricted_violations(pod),
            Vec::<String>::new()
        );
        // The gate alone: nothing to call, and no settings or passwords.
        assert_eq!(pod["initContainers"].as_array().unwrap().len(), 1);
        assert!(pod["containers"][0]["env"].is_null());
        assert_eq!(tokens::problems(&m), Vec::<String>::new());
        find("PodDisruptionBudget", "web");
        find("BackendTLSPolicy", "web");
        find("HTTPRoute", "web-redirect");
        let moved = find("HTTPRoute", "web-moved");
        assert_eq!(moved["spec"]["hostnames"], json!(["www.example.org"]));

        let ns = s.namespace();
        let labels = &ns["items"][0]["metadata"]["labels"];
        assert!(labelled(&ns["items"][0]));
        assert_eq!(labels[sandbox::NAMESPACE_LABEL], sandbox::REQUIRED);
    }

    #[test]
    fn a_site_with_wrong_settings_leaves_the_others_alone() {
        let cluster = Arc::new(Cluster {
            static_sites: vec![
                site(&LEAST),
                Found {
                    namespace: "broken".into(),
                    data: None,
                },
            ],
            ..Cluster::default()
        });
        let mut plan = Plan::default();
        tasks(&mut plan, &cluster, None);
        let ids: Vec<&str> = plan.tasks().iter().map(|t| t.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "static_site/report",
                "static_site/namespace-example-org",
                "static_site/dns-example-org",
                "static_site/install-example-org",
                "static_site/verify-example-org",
                "static_site/install-broken",
            ]
        );
    }
}
