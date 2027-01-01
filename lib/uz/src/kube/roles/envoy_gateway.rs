// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `envoy_gateway`: the cluster's edge, [Envoy Gateway](https://gateway.envoyproxy.io)
//! (`oci://docker.io/envoyproxy/gateway-helm`), in place of k3s's Traefik
//! (ADR-0001).
//!
//! Traefik is controller and proxy in one, so the pod on the edge holds an
//! API token that reads Secrets. Here the two are apart: the controller runs
//! on the controllers (the `system` zone), and the Envoy proxies get their
//! config from it over xDS, with no Kubernetes permissions and no token the
//! API server takes (theirs is for the controller's audience only).
//!
//! What the role sets up:
//!
//! * The pinned chart in `envoy-gateway-system`, which is labelled
//!   `uzcode.ai/zone=ingress` so the proxies may tolerate the ingress
//!   zone's taint. Its own CRDs follow the chart on every run; the Gateway
//!   API CRDs it brings (the experimental channel, with `TCPRoute`,
//!   `UDPRoute` and `TLSRoute`) only go in where the cluster has none of its
//!   own, so the ones k3s's Traefik installed stay as they are.
//! * One `GatewayClass`, `uzcode`, whose `EnvoyProxy` merges every role's
//!   Gateway onto one fleet of Envoys behind one `LoadBalancer`, with
//!   `externalTrafficPolicy: Local` so the backends see who connected. The
//!   Envoys run on every ingress node when the cluster has an ingress zone,
//!   else on every worker, as Traefik does.
//! * The `edge` Gateway: port 80 for every name. The roles put their
//!   HTTP-to-HTTPS redirects on it, and cert-manager its HTTP-01 answers.
//!   Each role brings its own Gateway for 443 (see [`Site`]), so its
//!   certificate stays in its own namespace. A site says who it's for
//!   ([`Exposure`]): an internal one is on neither port (ADR-0006).
//! * The `letsencrypt` ClusterIssuer, answering HTTP-01 through the edge,
//!   once cert-manager is there (`lib/infra/k8s/cert-manager/install.sh`,
//!   which turns its Gateway API support on). With `envoy_gateway_dns01`
//!   set there's `letsencrypt-dns` too, for the internal sites: it answers
//!   DNS-01, so it needs nothing public but a DNS record.
//!
//! Every Gateway holds its connections to [`CONNECTION_LIMIT`] per Envoy
//! ([`connection_limit`], #29), so a flood on one site, or on mail, can't
//! take the Envoys' memory from the rest. Per address, the ingress nodes'
//! host firewall limits them before Envoy sees them.
//!
//! One connection carries any number of requests (keep-alive, HTTP/2), so
//! every HTTPS Gateway of the class, a role's or not, also holds each
//! client address to [`RATE_LIMIT`] requests a minute on each route
//! ([`Settings::traffic_policy`], #214): past it, 429, while everyone
//! else browses on. A route with a limit of its own (Forgejo's) keeps it.
//!
//! Ports that aren't HTTP (mail, DNS, git over SSH) are a [`Passthrough`]:
//! a role's own Gateway with TCP and UDP listeners, and routes that pass
//! the bytes through, with the PROXY protocol where the backend wants the
//! client's address. Once the edge is Envoy's alone, every backend's
//! namespace takes connections only from the Envoys ([`edge_policies`]).
//! The Envoys' own namespace takes anyone at the Envoys, and at the
//! controller only the Envoys, the API server and VictoriaMetrics
//! ([`own_policies`], [`netpol`]).
//!
//! While Traefik still runs, its ServiceLB pods hold ports 80 and 443, so
//! Envoy stays inert: the roles keep their Ingresses for Traefik next to
//! their Gateways, and the issuer keeps answering through Traefik. Once
//! Traefik is off (`uz kube traefik off`, on every controller), Envoy takes
//! the ports, and the next `uz kube sync` deletes what the roles left for
//! Traefik ([`forget_traefik`]), moves the issuer over, and moves mail and
//! DNS from their own `LoadBalancer`s onto the edge ([`release_lb`]).
//!
//! Every HTTPS Gateway in the class, a role's or not, runs behind
//! [Coraza](https://coraza.io), a web application firewall with the OWASP
//! Core Rule Set, as a Wasm filter in the Envoys themselves
//! ([coraza-proxy-wasm](https://github.com/corazawaf/coraza-proxy-wasm)).
//! No third party ends TLS or sees the traffic. Each Gateway gets an
//! `EnvoyExtensionPolicy` with `failOpen: false`, so a module that won't
//! load means a 5xx, never traffic that skipped the WAF.
//!
//! The module sits on each Envoy's own disk: the EnvoyProxy mounts the
//! image, pinned by digest, as an image volume, and registers the file
//! as the `coraza` module (`wasmModules`), which the policies name. The
//! kubelet pulls it from ghcr.io once per node, when an Envoy starts there,
//! and keeps it while an Envoy uses it. So the controller never fetches
//! anything (#135): a registry that moves, a leader that can't resolve
//! names, or ghcr.io being down never turns a running Envoy's WAF into a
//! 500. A new Envoy that can't pull it waits, and the old one on its node
//! keeps serving (the Envoys roll with a surge). Not the cluster's own
//! registry: it answers through the Envoys, so Envoys that all needed it
//! to start could never start. Floods are not Coraza's; nor is traffic
//! whose TLS ends in the app (mail, Forgejo SSH).
//!
//! Variables (`-e` or the user config):
//!
//! * `envoy_gateway_version`: the chart version (default: the one this role
//!   was written against).
//! * `envoy_gateway_memory`: the Envoys' memory limit (default: 3Gi with
//!   the WAF on, enough for about 10 namespaces of sites; 512Mi without).
//!   The WAF waits for Envoys with enough for its policies.
//! * `envoy_gateway_waf`: `off`, `detect` (log what the rules would block)
//!   or `block` (default: `block`).
//! * `envoy_gateway_waf_sites`: a Gateway's own mode, by its name or
//!   `namespace/name`, e.g. `{forgejo: detect, rustfs: off}`.
//! * `envoy_gateway_waf_directives`: Coraza directives of a namespace's
//!   own, by namespace, run before the Core Rule Set: exclusions such as
//!   `SecRule REQUEST_FILENAME "@beginsWith /upload" "id:10200,phase:1,pass,nolog,ctl:ruleRemoveById=920420"`.
//!   uz's own sites bring theirs (the console's in
//!   [`console::WAF_DIRECTIVES`](super::console::WAF_DIRECTIVES)).
//! * `envoy_gateway_rate_limit`: requests a minute per client address on
//!   each route of an HTTPS Gateway, or `off` (default: [`RATE_LIMIT`]).
//! * `envoy_gateway_rate_limits`: a Gateway's own, by its name or
//!   `namespace/name`, e.g. `{registry/registry: 6000, rustfs: off}`.
//! * `envoy_gateway_dns01`: how cert-manager answers DNS-01 for the zone
//!   the internal sites' names are in, a `dns01` solver as cert-manager
//!   takes it, e.g. `{cloudflare: {apiTokenSecretRef: {name:
//!   cloudflare-api-token, key: api-token}}}`. The Secret it names is in
//!   `cert-manager`. Without it there's no `letsencrypt-dns`, and an
//!   internal site gets no certificate.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::modules::copy;
use crate::configure::vars::Vars;
use crate::kube::cluster::{
    CONTROL_PLANE, Cluster, TRAEFIK_CLASS, ZONE_INGRESS, ZONE_LABEL, ZONE_TAINT_KEY,
};
use crate::kube::groups;
use crate::kube::oci::Repo;
use crate::kube::roles::{controllers, ha, mesh, netpol, sandbox};
use crate::kube::{apply, files_dir, get_json, helm, kubectl, var};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

pub const NAMESPACE: &str = "envoy-gateway-system";
const RELEASE: &str = "envoy-gateway";
const CHART: &str = "oci://docker.io/envoyproxy/gateway-helm";
/// The chart version this role was written against. It brings Gateway API
/// v1.6.1.
const CHART_VERSION: &str = "v1.10.0";
const CONTROLLER: &str = "gateway.envoyproxy.io/gatewayclass-controller";
/// The GatewayClass every role's Gateway is in, and its EnvoyProxy.
pub const CLASS: &str = "uzcode";
/// The Gateway that takes port 80.
pub const EDGE: &str = "edge";
/// Its one listener.
pub const EDGE_HTTP: &str = "http";
/// The ClusterIssuer every role's certificate comes from, but an internal
/// site's.
pub const ISSUER: &str = "letsencrypt";
/// The ClusterIssuer an [`Exposure::Internal`] site's certificate comes
/// from, by DNS-01 ([`Settings::dns_issuer`]).
pub const DNS_ISSUER: &str = "letsencrypt-dns";
/// The label EG puts on the Envoys and their Service.
pub const OWNING_CLASS: &str = "gateway.envoyproxy.io/owning-gatewayclass";
/// The labels ServiceLB puts on the pods that publish a `LoadBalancer`.
const LB_SERVICE: &str = "svccontroller.k3s.cattle.io/svcname";
const LB_NAMESPACE: &str = "svccontroller.k3s.cattle.io/svcnamespace";
/// ServiceLB (k3s's `LoadBalancer`) only runs on nodes with this label
/// once any node has it: `uz kube enable --zone ingress` gives it the
/// ingress nodes.
pub const ENABLE_LB: &str = "svccontroller.k3s.cattle.io/enablelb";
/// The tolerations ServiceLB's pods get for a Service.
const LB_TOLERATIONS: &str = "svccontroller.k3s.cattle.io/tolerations";
/// The taint hardened controllers carry, which `system` pods tolerate.
const CRITICAL_ADDONS: &str = "CriticalAddonsOnly";
use super::tokens::API_AUDIENCES;
/// The task the roles' Gateways wait for: the class and the edge exist.
pub const READY: &str = "envoy_gateway/edge";
/// The roles whose Gateways the WAF waits for, so a Gateway made in this
/// run gets its policy in this run too.
pub const SITE_ROLES: [&str; 9] = [
    "vaultwarden/*",
    "forgejo/*",
    "rustfs/*",
    "console/*",
    "iam/*",
    "clusterlean/*",
    "static_site/*",
    "mail/*",
    "registry/*",
];
/// Where coraza-proxy-wasm is published, and its repository.
const CORAZA_SOURCE: &str = "ghcr.io";
const CORAZA_REPO: &str = "corazawaf/coraza-proxy-wasm";
/// The release pinned: Coraza 3.3.3 with CRS 4.14.0.
const CORAZA_VERSION: &str = "0.6.0";
/// Its image manifest (`linux/amd64`; the module itself runs anywhere).
const CORAZA_DIGEST: &str = "65d6009b9da2e8965e592a08b74a86725435fc01aa39c756dce0bd5ea64b3f4e";
/// The module's name in the EnvoyProxy's `wasmModules`, which the
/// policies name, and the Envoys' image volume that holds it.
const CORAZA_MODULE: &str = "coraza";
/// Where the volume is mounted in the Envoy container, and the module in
/// the image.
const CORAZA_DIR: &str = "/var/lib/uzcode/coraza";
const CORAZA_FILE: &str = "plugin.wasm";
/// The label on every WAF policy the role made.
pub const WAF_LABEL: &str = "uzcode.ai/waf";
/// What the role made when the controller pulled the module from the
/// cluster's registry: the login, and the ReferenceGrant that let the
/// policies name it. Removed once the policies name the Envoys' own copy.
const WAF_PULL: &str = "waf-pull";
/// How much of a request body Envoy may hold for Coraza: more than the
/// 128KiB `SecRequestBodyLimit` of its recommended settings, plus a chunk.
/// A route's own `BackendTrafficPolicy` takes the place of its Gateway's
/// ([`Settings::traffic_policy`]), so one with a `requestBuffer` needs at
/// least this much for the WAF, and a rate limit of its own.
pub const WAF_BUFFER: &str = "1Mi";
/// Requests a minute each client address may send to each route of an
/// HTTPS Gateway, unless `envoy_gateway_rate_limit` says otherwise (#214):
/// 10 a second on average, with bursts of the whole minute's worth, far
/// above what a person browsing sends.
pub const RATE_LIMIT: u32 = 600;
/// The label on every Gateway's [`Settings::traffic_policy`].
pub const TRAFFIC_LABEL: &str = "uzcode.ai/edge-traffic";
/// The Envoys' memory limit, unless `envoy_gateway_memory` says otherwise.
const MEMORY: &str = "512Mi";
/// The default with the WAF on: about 10 policies' worth (see
/// [`waf_memory_mib`]); on core, 7 take each Envoy to ~1.2Gi.
const WAF_MEMORY: &str = "3Gi";

/// How the WAF treats a Gateway's requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Waf {
    /// No policy.
    Off,
    /// The rules run and log, and let everything through.
    Detect,
    /// A request the rules match gets 403.
    #[default]
    Block,
}

impl Waf {
    /// `off`, `detect` or `block`; YAML 1.1's `off` (false) too.
    fn parse(value: &Value) -> Result<Waf> {
        match value {
            Value::Bool(false) => Ok(Waf::Off),
            Value::String(s) => match s.trim().to_lowercase().as_str() {
                "off" | "false" => Ok(Waf::Off),
                "detect" => Ok(Waf::Detect),
                "block" => Ok(Waf::Block),
                other => bail!("{other:?} is not off, detect or block"),
            },
            other => bail!("{other} is not off, detect or block"),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Waf::Off => "off",
            Waf::Detect => "detect",
            Waf::Block => "block",
        }
    }

    /// Coraza's `SecRuleEngine` for it.
    fn engine(self) -> &'static str {
        match self {
            Waf::Off => "Off",
            Waf::Detect => "DetectionOnly",
            Waf::Block => "On",
        }
    }
}

/// What the user decided, from the variables, and what the cluster is.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub version: String,
    /// The ingress nodes, where the Envoys run; none means the workers.
    pub ingress_nodes: Vec<String>,
    /// k3s's Traefik still runs.
    pub traefik: bool,
    /// The WAF's mode for every HTTPS Gateway.
    pub waf: Waf,
    /// Gateways with a mode of their own, by `namespace/name` or name.
    pub waf_sites: BTreeMap<String, Waf>,
    /// Directives of a namespace's own, from `envoy_gateway_waf_directives`.
    pub waf_directives: BTreeMap<String, Vec<String>>,
    /// Requests a minute each address may send to each route of an HTTPS
    /// Gateway ([`RATE_LIMIT`], `envoy_gateway_rate_limit`); `None` is no
    /// limit.
    pub rate_limit: Option<u32>,
    /// Gateways with a limit of their own, by `namespace/name` or name
    /// (`envoy_gateway_rate_limits`).
    pub rate_limits: BTreeMap<String, Option<u32>>,
    /// The Envoys' memory limit.
    pub memory: String,
    /// The ingress groups' Floating IPs ([`groups::edge_ips`]). The Envoys'
    /// Service answers on them itself (`externalIPs`), like on its
    /// `LoadBalancer` addresses: kube-proxy hands what comes to one
    /// straight to the Envoy on the node holding it, keeping the client's
    /// address. Without that it went through ServiceLB's pod on the node,
    /// which masquerades: every client looked like that pod to the
    /// backends (spam checks, bans, rate limits), and one such pod dropped
    /// the mail ports altogether (#148).
    pub edge_ips: Vec<IpAddr>,
    /// The bastions' Floating IPs ([`groups::bastion_ips`]), the only ones
    /// the staff port takes. The Envoys' Service says them, with the port
    /// ([`STAFF_PORT_ANNOTATION`]), so the ingress nodes' daemons drop
    /// everyone else's connections to it (#187).
    pub staff_from: Vec<IpAddr>,
    /// The RuntimeClass the Envoys run with ([`sandbox::Settings::class`],
    /// #30): gVisor once every node has it, else none (runc).
    pub runtime_class: Option<String>,
    /// cert-manager's `dns01` solver for [`DNS_ISSUER`]
    /// (`envoy_gateway_dns01`); `None` is no such issuer.
    pub dns01: Option<Value>,
}

/// On the Envoys' Service: [`STAFF_PORT`], and who may reach it
/// ([`Settings::staff_from`], space-separated). Every ingress node's
/// daemon reads them with the Services it reads anyway and keeps the
/// port to those (and the cluster) in its firewall (`uzcoded`'s
/// `kube::STAFF_PORT_ANNOTATION`, the same names).
pub const STAFF_PORT_ANNOTATION: &str = "uzcode.ai/staff-port";
pub const STAFF_SOURCES_ANNOTATION: &str = "uzcode.ai/staff-sources";

impl Settings {
    pub fn load(vars: &Vars, cluster: &Cluster) -> Result<Settings> {
        let waf = match var::<Value>(vars, "envoy_gateway_waf")? {
            Some(v) => Waf::parse(&v).context("envoy_gateway_waf")?,
            None => Waf::default(),
        };
        let waf_sites = var::<BTreeMap<String, Value>>(vars, "envoy_gateway_waf_sites")?
            .unwrap_or_default()
            .into_iter()
            .map(|(site, v)| {
                let mode =
                    Waf::parse(&v).with_context(|| format!("envoy_gateway_waf_sites.{site}"))?;
                Ok((site, mode))
            })
            .collect::<Result<_>>()?;
        let rate_limit = match var::<Value>(vars, "envoy_gateway_rate_limit")? {
            Some(v) => parse_rate_limit(&v).context("envoy_gateway_rate_limit")?,
            None => Some(RATE_LIMIT),
        };
        let rate_limits = var::<BTreeMap<String, Value>>(vars, "envoy_gateway_rate_limits")?
            .unwrap_or_default()
            .into_iter()
            .map(|(site, v)| {
                let limit = parse_rate_limit(&v)
                    .with_context(|| format!("envoy_gateway_rate_limits.{site}"))?;
                Ok((site, limit))
            })
            .collect::<Result<_>>()?;
        let dns01 = var::<Value>(vars, "envoy_gateway_dns01")?
            .map(parse_dns01)
            .transpose()?;
        Ok(Settings {
            dns01,
            rate_limit,
            rate_limits,
            version: var(vars, "envoy_gateway_version")?.unwrap_or_else(|| CHART_VERSION.into()),
            memory: String::new(),
            ingress_nodes: cluster
                .ingress_nodes()
                .iter()
                .map(|n| n.name.clone())
                .collect(),
            traefik: cluster.traefik(),
            waf,
            waf_sites,
            waf_directives: var(vars, "envoy_gateway_waf_directives")?.unwrap_or_default(),
            edge_ips: groups::context_edge_ips(&cluster.context)?,
            staff_from: groups::context_bastion_ips(&cluster.context)?,
            runtime_class: None,
        }
        .with_memory(var(vars, "envoy_gateway_memory")?))
    }

    /// Sets the memory limit: the one given, else enough for the WAF when
    /// it's on anywhere.
    fn with_memory(mut self, memory: Option<String>) -> Settings {
        self.memory =
            memory.unwrap_or_else(|| if self.waf_used() { WAF_MEMORY } else { MEMORY }.into());
        self
    }

    /// The directives a namespace's WAF runs before the Core Rule Set:
    /// uz's own for its sites, then the user's.
    fn waf_extra(&self, namespace: &str) -> Vec<String> {
        let builtin: &[&str] = match namespace {
            super::console::NAMESPACE => super::console::WAF_DIRECTIVES,
            super::iam::NAMESPACE => super::iam::WAF_DIRECTIVES,
            super::mail::NAMESPACE => super::mail::WAF_DIRECTIVES,
            super::forgejo::NAMESPACE => super::forgejo::WAF_DIRECTIVES,
            super::registry::NAMESPACE => super::registry::WAF_DIRECTIVES,
            super::vaultwarden::NAMESPACE => super::vaultwarden::WAF_DIRECTIVES,
            _ => &[],
        };
        builtin
            .iter()
            .map(|d| d.to_string())
            .chain(
                self.waf_directives
                    .get(namespace)
                    .into_iter()
                    .flatten()
                    .cloned(),
            )
            .collect()
    }

    fn zoned(&self) -> bool {
        !self.ingress_nodes.is_empty()
    }

    /// The mode for the Gateway `namespace/name`.
    pub fn waf_for(&self, namespace: &str, name: &str) -> Waf {
        self.waf_sites
            .get(&format!("{namespace}/{name}"))
            .or_else(|| self.waf_sites.get(name))
            .copied()
            .unwrap_or(self.waf)
    }

    /// The rate limit for the Gateway `namespace/name`: requests a minute
    /// per address and route, `None` for none.
    pub fn rate_limit_for(&self, namespace: &str, name: &str) -> Option<u32> {
        self.rate_limits
            .get(&format!("{namespace}/{name}"))
            .or_else(|| self.rate_limits.get(name))
            .copied()
            .unwrap_or(self.rate_limit)
    }

    /// The Gateway `namespace/name`'s one `BackendTrafficPolicy`, when it
    /// needs one (#214). A Gateway takes one, so it holds both what the
    /// WAF needs and the rate limit:
    ///
    /// * With the WAF on, the request buffer: Envoy may hold as much of a
    ///   body as Coraza reads (the first 128KiB); past its own 32KiB,
    ///   Envoy turns the request down with 413. `LimitOnly` raises the
    ///   limit and buffers nothing itself, so uploads still stream.
    /// * The rate limit ([`rate_limit_rules`]): each client address gets
    ///   [`Settings::rate_limit_for`] requests a minute on each route,
    ///   counted by each Envoy on its own; past it, 429. The Envoys see the
    ///   client's own address: their Service keeps it
    ///   (`externalTrafficPolicy: Local`). #29's limits are per
    ///   connection, and one connection carries any number of requests.
    ///
    /// A route with a policy of its own (Forgejo's) goes by that one
    /// instead, limit and all.
    pub fn traffic_policy(&self, namespace: &str, name: &str) -> Option<Value> {
        let waf = self.waf_for(namespace, name) != Waf::Off;
        let limit = self.rate_limit_for(namespace, name);
        if !waf && limit.is_none() {
            return None;
        }
        let mut spec = json!({"targetRefs": targets(&[name.to_string()])});
        if waf {
            spec["requestBuffer"] = json!({"limit": WAF_BUFFER, "mode": "LimitOnly"});
        }
        if let Some(limit) = limit {
            spec["rateLimit"] = json!({"local": {"rules": rate_limit_rules(limit)}});
        }
        Some(json!({
            "apiVersion": "gateway.envoyproxy.io/v1alpha1",
            "kind": "BackendTrafficPolicy",
            "metadata": {
                "name": traffic_policy_name(name),
                "namespace": namespace,
                "labels": {TRAFFIC_LABEL: "gateway"},
            },
            "spec": spec,
        }))
    }

    /// Whether any Gateway can have the WAF on.
    fn waf_used(&self) -> bool {
        self.waf != Waf::Off || self.waf_sites.values().any(|m| *m != Waf::Off)
    }

    /// The module's image, by digest.
    pub fn waf_image(&self) -> String {
        format!("{CORAZA_SOURCE}/{CORAZA_REPO}@sha256:{CORAZA_DIGEST}")
    }

    /// What the EnvoyProxy adds to its Envoys for the WAF, when it is on
    /// anywhere: the module's image as a volume of each Envoy, read-only,
    /// and the file in it registered as [`CORAZA_MODULE`].
    fn waf_module(&self, spec: &mut Value) {
        if !self.waf_used() {
            return;
        }
        spec["wasmModules"] = json!([{
            "name": CORAZA_MODULE,
            "source": {"type": "Local", "local": {"path": format!("{CORAZA_DIR}/{CORAZA_FILE}")}},
        }]);
        let ds = &mut spec["provider"]["kubernetes"]["envoyDaemonSet"];
        ds["pod"]["volumes"] = json!([{
            "name": CORAZA_MODULE,
            // Pulled when an Envoy starts on a node without it, and kept
            // while one uses it.
            "image": {"reference": self.waf_image(), "pullPolicy": "IfNotPresent"},
        }]);
        ds["container"]["volumeMounts"] = json!([{
            "name": CORAZA_MODULE,
            "mountPath": CORAZA_DIR,
            "readOnly": true,
        }]);
    }

    /// The Gateways the WAF covers, by namespace and mode: each group is
    /// one policy, so one Coraza per Envoy thread, not one per Gateway.
    pub fn waf_groups(
        &self,
        gateways: &[(String, String)],
    ) -> BTreeMap<(String, Waf), Vec<String>> {
        let mut groups: BTreeMap<(String, Waf), Vec<String>> = BTreeMap::new();
        for (ns, name) in gateways {
            let mode = self.waf_for(ns, name);
            if mode != Waf::Off {
                groups
                    .entry((ns.clone(), mode))
                    .or_default()
                    .push(name.clone());
            }
        }
        groups
    }

    /// The `EnvoyExtensionPolicy` that puts Coraza in `mode` on the
    /// `gateways` of `namespace`.
    pub fn waf_policy(&self, namespace: &str, mode: Waf, gateways: &[String]) -> Value {
        json!({
            "apiVersion": "gateway.envoyproxy.io/v1alpha1",
            "kind": "EnvoyExtensionPolicy",
            "metadata": {
                "name": waf_policy_name(mode, self.waf),
                "namespace": namespace,
                "labels": {WAF_LABEL: mode.name()},
            },
            "spec": {
                "targetRefs": targets(gateways),
                "wasm": [{
                    // No `code`: the module on the Envoys' own disk, so
                    // the controller fetches nothing (see `waf_module`).
                    "name": CORAZA_MODULE,
                    "config": {
                        "directives_map": {"default": waf_directives(mode, &self.waf_extra(namespace))},
                        "default_directives": "default",
                    },
                    // A module that won't load means a 5xx, not traffic
                    // that skipped the WAF.
                    "failOpen": false,
                }],
            },
        })
    }

    /// The memory limit, in MiB, when it reads as a quantity.
    fn memory_mib(&self) -> Option<u64> {
        mebibytes(&self.memory)
    }

    /// The chart values: two copies of the controller on two controllers,
    /// one of which a drain may take at a time.
    pub fn values(&self) -> Value {
        let labels = json!({
            "control-plane": "envoy-gateway",
            "app.kubernetes.io/instance": RELEASE,
        });
        json!({
            "deployment": {
                "replicas": 2,
                "pod": {
                    "nodeSelector": {CONTROL_PLANE: "true"},
                    // It reads every Secret (the Gateways' certificates), so it
                    // runs where they are anyway: the controllers (#151).
                    "tolerations": [
                        {"key": CRITICAL_ADDONS, "operator": "Exists"},
                        controllers::toleration(),
                    ],
                    "topologySpreadConstraints": ha::spread(&labels),
                    // It talks to the API and the Envoys, never the
                    // internet: runc, in a namespace that requires gVisor
                    // of the Envoys (#238).
                    "labels": super::sandbox::exempt(),
                },
            },
            // The job that makes the controller's certificates, on
            // install and upgrade.
            "certgen": {"job": {"pod": {"labels": super::sandbox::exempt()}}},
            // The controller keeps its token: it turns Gateways and routes
            // into the Envoys' config (tokens::MAY_MOUNT). The Envoys get
            // none ([`token_problems`]).
            "podDisruptionBudget": {"maxUnavailable": 1},
            // For the UDP listeners' patch ([`Passthrough::objects`], #30):
            // the Gateway API has no say in how Envoy reads a UDP socket.
            // Only cluster-admins may make an EnvoyPatchPolicy.
            "config": {"envoyGateway": {"extensionApis": {"enableEnvoyPatchPolicy": true}}},
        })
    }

    /// The namespace, the EnvoyProxy, the GatewayClass and the edge.
    pub fn manifest(&self) -> Value {
        let ingress_toleration = json!({
            "key": ZONE_TAINT_KEY,
            "operator": "Equal",
            "value": ZONE_INGRESS,
            "effect": "NoExecute",
        });
        let (placement, tolerations) = if self.zoned() {
            (
                json!({"key": ZONE_LABEL, "operator": "In", "values": [ZONE_INGRESS]}),
                json!([ingress_toleration]),
            )
        } else {
            (
                json!({"key": CONTROL_PLANE, "operator": "DoesNotExist"}),
                json!([]),
            )
        };
        let mut service = json!({
            "type": "LoadBalancer",
            // Keeps the clients' addresses; every node ServiceLB answers on
            // runs an Envoy, so none drops what it takes.
            "externalTrafficPolicy": "Local",
        });
        // The ingress nodes' daemons keep the staff port to the bastions
        // (#187).
        let staff_from: Vec<String> = self.staff_from.iter().map(IpAddr::to_string).collect();
        service["annotations"] = json!({
            STAFF_PORT_ANNOTATION: STAFF_PORT.to_string(),
            STAFF_SOURCES_ANNOTATION: staff_from.join(" "),
        });
        if self.zoned() {
            // ServiceLB's pods run in kube-system, which may tolerate it.
            service["annotations"][LB_TOLERATIONS] = json!(json!([ingress_toleration]).to_string());
        }
        if !self.edge_ips.is_empty() {
            service["patch"] = json!({
                "type": "StrategicMerge",
                "value": {"spec": {"externalIPs": self.edge_ips}},
            });
        }
        let mut spec = json!({
                // One fleet and one LoadBalancer for every role's Gateway.
                "mergeGateways": true,
                "provider": {"type": "Kubernetes", "kubernetes": {
                    "envoyDaemonSet": {
                        // A node's new Envoy starts before its old one
                        // goes, so one that can't start (its module won't
                        // pull) leaves the old one serving.
                        "strategy": {"type": "RollingUpdate", "rollingUpdate": {
                            "maxSurge": 1,
                            "maxUnavailable": 0,
                        }},
                        "pod": {
                            "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                                "nodeSelectorTerms": [{"matchExpressions": [placement]}],
                            }}},
                            "tolerations": tolerations,
                        },
                        "container": {"resources": {
                            "requests": {"cpu": "50m", "memory": "64Mi"},
                            "limits": {"memory": self.memory},
                        }},
                    },
                    "envoyService": service,
                }},
        });
        self.waf_module(&mut spec);
        // On gVisor's kernel (#30): EnvoyProxy has no field for it, so a
        // patch of the DaemonSet. Its rolling update goes a node at a time,
        // the old Envoy serving until the new one is ready.
        if let Some(class) = &self.runtime_class {
            spec["provider"]["kubernetes"]["envoyDaemonSet"]["patch"] = json!({
                "type": "StrategicMerge",
                "value": {"spec": {"template": {"spec": {"runtimeClassName": class}}}},
            });
        }
        let proxy = json!({
            "apiVersion": "gateway.envoyproxy.io/v1alpha1",
            "kind": "EnvoyProxy",
            "metadata": {"name": CLASS, "namespace": NAMESPACE},
            "spec": spec,
        });
        let class = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {"name": CLASS},
            "spec": {
                "controllerName": CONTROLLER,
                "parametersRef": {
                    "group": "gateway.envoyproxy.io",
                    "kind": "EnvoyProxy",
                    "name": CLASS,
                    "namespace": NAMESPACE,
                },
            },
        });
        let edge = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": EDGE, "namespace": NAMESPACE},
            "spec": {
                "gatewayClassName": CLASS,
                "listeners": [{
                    "name": EDGE_HTTP,
                    "port": 80,
                    "protocol": "HTTP",
                    "allowedRoutes": {"namespaces": {"from": "All"}},
                }],
            },
        });
        let limit = connection_limit(NAMESPACE, EDGE, &[]);
        json!({"apiVersion": "v1", "kind": "List", "items": [proxy, class, edge, limit]})
    }

    /// The `letsencrypt` ClusterIssuer: HTTP-01 through Traefik while it
    /// runs, through the edge after.
    pub fn issuer(&self) -> Value {
        let solver = if self.traefik {
            json!({"ingress": {"ingressClassName": TRAEFIK_CLASS}})
        } else {
            json!({"gatewayHTTPRoute": {
                "parentRefs": [{
                    "kind": "Gateway",
                    "name": EDGE,
                    "namespace": NAMESPACE,
                    "sectionName": EDGE_HTTP,
                }],
                // The solver runs in the site's namespace, which takes pods
                // on gVisor only (#238), and cert-manager has no field for
                // a pod's RuntimeClass: without the exemption no
                // certificate there is made or renewed. It answers one
                // path with one string, for the minute that takes.
                "podTemplate": {"metadata": {"labels": super::sandbox::exempt()}},
            }})
        };
        json!({
            "apiVersion": "cert-manager.io/v1",
            "kind": "ClusterIssuer",
            "metadata": {"name": ISSUER},
            "spec": {"acme": {
                "server": "https://acme-v02.api.letsencrypt.org/directory",
                "privateKeySecretRef": {"name": "letsencrypt-account-key"},
                "solvers": [{"http01": solver}],
            }},
        })
    }

    /// The `letsencrypt-dns` ClusterIssuer, when `envoy_gateway_dns01` says
    /// how: DNS-01 and nothing else, so a name it certifies never has to
    /// answer on port 80 (ADR-0006).
    pub fn dns_issuer(&self) -> Option<Value> {
        let solver = self.dns01.as_ref()?;
        Some(json!({
            "apiVersion": "cert-manager.io/v1",
            "kind": "ClusterIssuer",
            "metadata": {"name": DNS_ISSUER},
            "spec": {"acme": {
                "server": "https://acme-v02.api.letsencrypt.org/directory",
                "privateKeySecretRef": {"name": "letsencrypt-dns-account-key"},
                "solvers": [{"dns01": solver}],
            }},
        }))
    }
}

/// `envoy_gateway_dns01`, which cert-manager checks further: a map with
/// the one provider in it.
fn parse_dns01(value: Value) -> Result<Value> {
    if value.as_object().is_none_or(|solver| solver.is_empty()) {
        bail!(
            "envoy_gateway_dns01 is a dns01 solver as cert-manager takes it, like \
             {{cloudflare: {{apiTokenSecretRef: {{name: ..., key: ...}}}}}}, not {value}"
        );
    }
    Ok(value)
}

/// The namespace the Envoys run in, labelled into the ingress zone, and
/// let onto the controllers for the controller (#151).
fn namespace() -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": NAMESPACE, "labels": {
            ZONE_TAINT_KEY: ZONE_INGRESS,
            controllers::NAMESPACE_LABEL: "true",
        }},
    })
}

/// The name of a namespace's WAF policies in `mode`: `waf` for the
/// cluster's own mode, `waf-<mode>` for sites set apart. Switching the
/// cluster's mode then changes the policy in place, which the Envoys take
/// at once; a new policy fails closed for a few seconds while they load
/// the module.
fn waf_policy_name(mode: Waf, default: Waf) -> String {
    if mode == default {
        "waf".into()
    } else {
        format!("waf-{}", mode.name())
    }
}

/// `targetRefs` for the Gateways `names`.
fn targets(names: &[String]) -> Value {
    names
        .iter()
        .map(|name| json!({"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": name}))
        .collect()
}

/// What the Envoys need, in MiB, for `policies` WAF policies: Envoy
/// itself, and one Coraza with the Core Rule Set per policy per thread
/// (3 threads on 2 CPUs), with room to grow. On core, 7 policies take
/// each Envoy to ~1.15Gi, about 160MiB a policy; this asks for 256MiB.
fn waf_memory_mib(policies: usize) -> u64 {
    256 + 256 * policies as u64
}

/// A Kubernetes memory quantity in MiB: `512Mi`, `3Gi`, `1G`, bytes.
fn mebibytes(quantity: &str) -> Option<u64> {
    let q = quantity.trim();
    let split = q
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(q.len());
    let (number, unit) = q.split_at(split);
    let number: f64 = number.parse().ok()?;
    let bytes = match unit {
        "" => 1.0,
        "Ki" => 1024.0,
        "Mi" => 1024.0 * 1024.0,
        "Gi" => 1024.0 * 1024.0 * 1024.0,
        "Ti" => 1024.0_f64.powi(4),
        "k" => 1e3,
        "M" => 1e6,
        "G" => 1e9,
        "T" => 1e12,
        _ => return None,
    };
    Some((number * bytes / (1024.0 * 1024.0)) as u64)
}

/// Coraza's directives: the recommended settings (which alone only
/// detect), the mode, the CRS setup, `extra` (exclusions that act at run
/// time, before the rules they touch), then the Core Rule Set.
fn waf_directives(mode: Waf, extra: &[String]) -> Vec<String> {
    let mut directives: Vec<String> = vec![
        "Include @recommended-conf".into(),
        format!("SecRuleEngine {}", mode.engine()),
        // The recommended settings hold back up to 512KiB of every HTML or
        // text response to read it, more than Envoy buffers (32KiB), which
        // breaks big pages; and a rule on the response can't block once
        // the headers are on their way anyway.
        "SecResponseBodyAccess Off".into(),
        "Include @crs-setup-conf".into(),
    ];
    directives.extend(extra.iter().cloned());
    directives.push("Include @owasp_crs/*.conf".into());
    directives
}

/// [`Settings::traffic_policy`]'s name, for `gateway`.
pub fn traffic_policy_name(gateway: &str) -> String {
    format!("{gateway}-requests")
}

/// The local rate limit rules that give each client address `limit`
/// requests a minute: one for every IPv4 address and one for every IPv6
/// one, each address counted apart (`Distinct`).
pub fn rate_limit_rules(limit: u32) -> Value {
    ["0.0.0.0/0", "::/0"]
        .iter()
        .map(|cidr| {
            json!({
                "clientSelectors": [{"sourceCIDR": {"type": "Distinct", "value": cidr}}],
                "limit": {"requests": limit, "unit": "Minute"},
            })
        })
        .collect()
}

/// A rate limit from the variables: a number of requests a minute, or
/// `off` (YAML 1.1's `off`, false, too); 0 is off as well.
fn parse_rate_limit(value: &Value) -> Result<Option<u32>> {
    let number = |n: u64| -> Result<Option<u32>> {
        let n = u32::try_from(n).with_context(|| format!("{n} is too many"))?;
        Ok((n > 0).then_some(n))
    };
    match value {
        Value::Bool(false) => Ok(None),
        Value::Number(n) => match n.as_u64() {
            Some(n) => number(n),
            None => bail!("{n} is not a number of requests a minute or off"),
        },
        Value::String(s) => match s.trim().to_lowercase().as_str() {
            "off" | "false" => Ok(None),
            other => match other.parse::<u64>() {
                Ok(n) => number(n),
                Err(_) => bail!("{other:?} is not a number of requests a minute or off"),
            },
        },
        other => bail!("{other} is not a number of requests a minute or off"),
    }
}

/// The HTTPS Gateways of the class in a `GatewayList`, as
/// (namespace, name): the ones the WAF covers.
fn https_gateways(list: &Value) -> Vec<(String, String)> {
    list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|g| g["spec"]["gatewayClassName"] == CLASS)
        .filter(|g| {
            g["spec"]["listeners"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|l| l["protocol"] == "HTTPS")
        })
        .filter_map(|g| {
            let meta = &g["metadata"];
            Some((
                meta["namespace"].as_str()?.to_string(),
                meta["name"].as_str()?.to_string(),
            ))
        })
        .collect()
}

pub fn tasks(
    plan: &mut Plan,
    cluster: &Arc<Cluster>,
    vars: &Vars,
    runtime_class: Option<String>,
) -> Result<()> {
    let settings = Arc::new(Settings {
        runtime_class,
        ..Settings::load(vars, cluster)?
    });
    let values_file = files_dir(vars, cluster).join("envoy-gateway-values.yaml");
    let values_yaml = format!(
        "# Written by `uz kube sync -t envoy_gateway` for context {}.\n\
         # It is rewritten on every run: change the variables, not this file.\n{}",
        cluster.context,
        serde_yaml::to_string(&settings.values())?
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new("envoy_gateway/report", "Plan the edge: where Envoy runs")
            .tags(&["envoy_gateway", "edge"])
            .run(move |ctx| async move { report(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    let mut ns = super::tokens::namespace_without_token(super::sandbox::label(
        namespace(),
        settings.runtime_class.as_deref(),
    ));
    if let Some(items) = ns["items"].as_array_mut() {
        items.extend(own_policies());
    }
    let ns = ns.to_string();
    plan.add(
        Task::new(
            "envoy_gateway/namespace",
            "Create envoy-gateway-system in the ingress zone",
        )
        .tags(&["envoy_gateway", "edge"])
        .after(["envoy_gateway/report"])
        .run(move |ctx| async move { apply(&ctx, &c, &ns).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "envoy_gateway/crds",
            "Install Envoy Gateway's CRDs, and the Gateway API's where missing",
        )
        .tags(&["envoy_gateway", "edge"])
        .after(["envoy_gateway/report"])
        .run(move |ctx| async move { crds(&ctx, &c, &s).await }),
    );

    let vf = values_file.clone();
    plan.add(
        Task::new("envoy_gateway/files", "Write the chart values")
            .tags(&["envoy_gateway", "edge"])
            .after(["envoy_gateway/report"])
            .run(move |ctx| async move {
                let outcome = copy::content(&ctx, &values_yaml, &vf, Some(0o644), false).await?;
                ctx.log(&vf.display().to_string());
                Ok(outcome)
            }),
    );

    let (c, s, vf) = (cluster.clone(), settings.clone(), values_file);
    plan.add(
        Task::new(
            "envoy_gateway/install",
            "Install Envoy Gateway on the controllers with helm",
        )
        .tags(&["envoy_gateway", "edge"])
        .after([
            "envoy_gateway/namespace",
            "envoy_gateway/crds",
            "envoy_gateway/files",
        ])
        .run(move |ctx| async move { install(&ctx, &c, &s, &vf).await }),
    );

    let (c, manifest) = (cluster.clone(), settings.manifest());
    plan.add(
        Task::new(
            READY,
            "Make the uzcode GatewayClass, its Envoys and the edge on port 80",
        )
        .tags(&["envoy_gateway", "edge"])
        .after(["envoy_gateway/install", "mesh/ca", sandbox::READY])
        .run(move |ctx| async move {
            // Under --check the CRDs may not be there to diff against yet.
            if ctx.check() && ctx.deps_changed() {
                return Ok(Outcome::Changed);
            }
            let mut manifest = manifest;
            // The Envoys present their certificate to the gated backends
            // (#10), once there is one: a reference to a missing Secret
            // would leave them none.
            if mesh::edge_ready(&ctx, &c).await? {
                with_backend_tls(&mut manifest);
            }
            apply(&ctx, &c, &manifest.to_string()).await
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "envoy_gateway/issuer",
            "Keep the letsencrypt ClusterIssuer answering through the edge",
        )
        .tags(&["envoy_gateway", "edge"])
        .after([READY])
        .run(move |ctx| async move { issuer(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "envoy_gateway/verify",
            "Check the Envoys run where they should, with no API token",
        )
        .tags(&["envoy_gateway", "edge"])
        .after([READY])
        .run(move |ctx| async move { verify(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "envoy_gateway/waf_module",
            "Check every Envoy has the Coraza module, and a new one can get it",
        )
        .tags(&["envoy_gateway", "edge", "waf"])
        .after([READY])
        .when(settings.waf_used(), "envoy_gateway_waf is off")
        .run(move |ctx| async move { waf_module(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "envoy_gateway/waf",
            "Put Coraza, the WAF, and a per-address rate limit on every HTTPS Gateway",
        )
        .tags(&["envoy_gateway", "edge", "waf", "rate_limit"])
        .after([READY, "envoy_gateway/waf_module"])
        .after(SITE_ROLES)
        .run(move |ctx| async move { waf(&ctx, &c, &s).await }),
    );
    Ok(())
}

/// Says when the WAF's module can't be had: an Envoy that can't pull it
/// (it waits, and the old Envoy on its node keeps serving), or a source
/// that doesn't serve it now (a new ingress node's Envoy would wait).
/// Reads only, under `--check` too.
async fn waf_module(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let image = s.waf_image();
    let mut from = Repo::new(CORAZA_SOURCE, CORAZA_REPO, None);
    match from.has_manifest(&format!("sha256:{CORAZA_DIGEST}")).await {
        Ok(true) => ctx.log(&format!("{CORAZA_SOURCE} serves {image}")),
        Ok(false) => ctx.note(&format!(
            "warning: {CORAZA_SOURCE} doesn't have {image}: a new Envoy can't start; \
             the running ones keep theirs"
        )),
        Err(e) => ctx.note(&format!(
            "warning: {image} can't be fetched now ({e:#}): a new Envoy waits for it; \
             the running ones keep theirs"
        )),
    }
    let selector = envoys();
    let pods = get_json(
        ctx,
        cluster,
        &["-n", NAMESPACE, "get", "pods", "-l", &selector],
    )
    .await?;
    let events = get_json(
        ctx,
        cluster,
        &[
            "-n",
            NAMESPACE,
            "get",
            "events",
            "--field-selector",
            "type=Warning,involvedObject.kind=Pod",
        ],
    )
    .await?;
    let problems = module_problems(&pods, &events, &image);
    if !problems.is_empty() {
        bail!(
            "the WAF's module can't be pulled:\n{}\nthe Envoys before them keep serving",
            problems.join("\n")
        );
    }
    Ok(Outcome::Ok)
}

/// The Envoy pods in `pods` that don't have the module of `image` yet and
/// why: still waiting on its pull (a waiting container, or a warning
/// event naming the image), or made before the EnvoyProxy mounted it.
fn module_problems(pods: &Value, events: &Value, image: &str) -> Vec<String> {
    let repo = image.split('@').next().unwrap_or(image);
    let mut problems = Vec::new();
    for pod in pods["items"].as_array().into_iter().flatten() {
        let name = pod["metadata"]["name"].as_str().unwrap_or("?");
        let node = pod["spec"]["nodeName"].as_str().unwrap_or("no node yet");
        if !mounts_module(pod, image) {
            // An old Envoy, which a rollout is about to replace.
            continue;
        }
        if condition(pod, "Ready") {
            continue;
        }
        let waiting = pod["status"]["containerStatuses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| {
                let w = &c["state"]["waiting"];
                let reason = w["reason"].as_str()?;
                let msg = w["message"].as_str().unwrap_or_default();
                (reason.contains("Image") || msg.contains(repo)).then(|| format!("{reason}: {msg}"))
            });
        let warned = events["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| e["involvedObject"]["name"] == name)
            .filter_map(|e| e["message"].as_str())
            .filter(|m| m.contains(repo))
            .map(str::to_string);
        if let Some(why) = waiting.chain(warned).last() {
            problems.push(format!("{name} on {node}: {}", why.trim()));
        }
    }
    problems
}

/// Whether an Envoy pod mounts the module of `image` in its envoy
/// container.
fn mounts_module(pod: &Value, image: &str) -> bool {
    let volume = pod["spec"]["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|v| v["name"] == CORAZA_MODULE && v["image"]["reference"] == image);
    let mounted = pod["spec"]["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["name"] == "envoy")
        .flat_map(|c| c["volumeMounts"].as_array().into_iter().flatten())
        .any(|m| m["name"] == CORAZA_MODULE && m["mountPath"] == CORAZA_DIR);
    volume && mounted
}

/// Makes sure the Envoys can hold `policies` WAF policies before they get
/// them: Envoy runs a Coraza per policy per thread, and an Envoy over its
/// memory limit is killed, which takes the edge down. Waits for the
/// Envoys to roll out with the limit `envoy_gateway_memory` sets.
async fn envoys_fit(ctx: &Ctx, cluster: &Cluster, s: &Settings, policies: usize) -> Result<()> {
    let need = waf_memory_mib(policies);
    let Some(limit) = s.memory_mib() else {
        bail!(
            "envoy_gateway_memory {:?} is not a memory quantity",
            s.memory
        );
    };
    if limit < need {
        bail!(
            "{policies} WAF policies need about {need}Mi for each Envoy, and \
             envoy_gateway_memory is {}: raise it (e.g. `envoy_gateway_memory: {}Mi`), \
             or turn sites off with envoy_gateway_waf_sites",
            s.memory,
            need.div_ceil(256) * 256
        );
    }
    if ctx.check() {
        return Ok(());
    }
    let selector = envoys();
    let image = s.waf_image();
    let mut short = Vec::new();
    // A node's new Envoy waits for its old one to drain.
    for _ in 0..120 {
        let pods = get_json(
            ctx,
            cluster,
            &["-n", NAMESPACE, "get", "pods", "-l", &selector],
        )
        .await?;
        short = envoys_short(&pods, need, &image);
        if short.is_empty() {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
    bail!(
        "the Envoys can't hold the WAF's {policies} policies yet ({need}Mi each): {}",
        short.join(", ")
    )
}

/// The Envoy pods in `pods` that aren't ready, whose limit is under
/// `need` MiB, or that don't mount the module of `image` (the policies
/// name it, so an Envoy without it would answer 500), and why; none at all
/// is one problem too.
fn envoys_short(pods: &Value, need: u64, image: &str) -> Vec<String> {
    let items = pods["items"].as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        return vec!["no Envoy runs".into()];
    }
    let mut short = Vec::new();
    for pod in &items {
        let name = pod["metadata"]["name"].as_str().unwrap_or("?");
        let limit = pod["spec"]["containers"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|c| c["name"] == "envoy")
            .and_then(|c| c["resources"]["limits"]["memory"].as_str())
            .and_then(mebibytes);
        match limit {
            Some(l) if l >= need => {}
            Some(l) => short.push(format!("{name} has {l}Mi")),
            None => short.push(format!("{name} has no memory limit uz reads")),
        }
        if !mounts_module(pod, image) {
            short.push(format!("{name} has no Coraza module mounted"));
        }
        if pod["metadata"]["deletionTimestamp"].is_string() || !condition(pod, "Ready") {
            short.push(format!("{name} is not ready"));
        }
    }
    short
}

/// Puts a WAF policy on every HTTPS Gateway of the class whose mode isn't
/// `off`, and its [`Settings::traffic_policy`] (the WAF's buffer and the
/// rate limit) on each, and takes the role's policies off the rest.
async fn waf(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    // Under --check the CRDs may not be there to look at yet.
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Changed);
    }
    let gateways = https_gateways(&get_json(ctx, cluster, &["get", "gateways", "-A"]).await?);
    let groups = s.waf_groups(&gateways);
    let mut policies = Vec::new();
    let mut covered = Vec::new();
    for ((ns, mode), names) in &groups {
        covered.extend(names.iter().map(|n| format!("{ns}/{n} ({})", mode.name())));
        policies.push(s.waf_policy(ns, *mode, names));
    }
    let mut traffic = Vec::new();
    let mut limited = Vec::new();
    for (ns, name) in &gateways {
        if let Some(policy) = s.traffic_policy(ns, name) {
            traffic.push((ns.clone(), traffic_policy_name(name)));
            policies.push(policy);
        }
        limited.push(match s.rate_limit_for(ns, name) {
            Some(n) => format!("{ns}/{name} ({n})"),
            None => format!("{ns}/{name} (off)"),
        });
    }
    if !groups.is_empty() {
        envoys_fit(ctx, cluster, s, groups.len()).await?;
    }
    let mut changed = false;

    if !policies.is_empty() {
        let list = json!({"apiVersion": "v1", "kind": "List", "items": policies});
        let applied = apply(ctx, cluster, &list.to_string()).await?;
        changed |= matches!(applied, Outcome::Changed);
    }

    // What the controller pulled the module from the cluster's registry
    // with, before the Envoys had their own copy.
    for kind in ["referencegrant", "secret"] {
        let have = kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "get", kind, WAF_PULL, "-o", "name"])
            .args(["--ignore-not-found"])
            .read_only()
            .output()
            .await?;
        if have.stdout.trim().is_empty() {
            continue;
        }
        ctx.log(&format!(
            "removing {NAMESPACE}/{kind}/{WAF_PULL}: nothing pulls with it now"
        ));
        changed = true;
        if !ctx.check() {
            kubectl(ctx, cluster)
                .args([
                    "-n",
                    NAMESPACE,
                    "delete",
                    kind,
                    WAF_PULL,
                    "--ignore-not-found",
                ])
                .output()
                .await?;
        }
    }

    // The role's policies on Gateways that are gone or turned off.
    let key = |p: &Value| {
        let meta = &p["metadata"];
        Some((
            p["kind"].as_str()?.to_string(),
            meta["namespace"].as_str()?.to_string(),
            meta["name"].as_str()?.to_string(),
        ))
    };
    // The WAF's buffer was a policy of its own, per namespace and mode,
    // before it moved into each Gateway's traffic policy.
    let wanted: BTreeSet<_> = policies.iter().filter_map(key).collect();
    for (kind, label) in [
        ("envoyextensionpolicies", WAF_LABEL),
        ("backendtrafficpolicies", WAF_LABEL),
        ("backendtrafficpolicies", TRAFFIC_LABEL),
    ] {
        let have = get_json(ctx, cluster, &["get", kind, "-A", "-l", label]).await?;
        for policy in have["items"].as_array().into_iter().flatten() {
            let Some(found) = key(policy) else { continue };
            if wanted.contains(&found) {
                continue;
            }
            let (kind, ns, name) = found;
            ctx.log(&format!(
                "removing {kind}/{name} from {ns}: nothing wants it now"
            ));
            changed = true;
            if ctx.check() {
                continue;
            }
            kubectl(ctx, cluster)
                .args(["-n", &ns, "delete", &kind, &name, "--ignore-not-found"])
                .output()
                .await?;
        }
    }

    if covered.is_empty() {
        ctx.log("no HTTPS Gateway has the WAF on");
    } else {
        ctx.log(&format!(
            "Coraza {CORAZA_VERSION} on {}, from each Envoy's own disk ({}, mounted when \
             the Envoy starts): the controller fetches nothing, so a registry that's down \
             or a leader that moves leaves the WAF as it is",
            covered.join(", "),
            s.waf_image()
        ));
    }
    if !limited.is_empty() {
        ctx.log(&format!(
            "requests a minute per client address, on each route: {}",
            limited.join(", ")
        ));
    }

    // The limits are only there once Envoy Gateway took them; a policy
    // that replaced the old buffer policy waits for that one to go.
    if !ctx.check() {
        let mut refused = Vec::new();
        for _ in 0..30 {
            refused.clear();
            for (ns, name) in &traffic {
                let why = match get_json(
                    ctx,
                    cluster,
                    &["-n", ns, "get", "backendtrafficpolicy", name],
                )
                .await
                {
                    Ok(policy) => policy_refused(&policy),
                    Err(e) => Some(format!("{e:#}")),
                };
                if let Some(why) = why {
                    refused.push(format!("{ns}/backendtrafficpolicy/{name}: {why}"));
                }
            }
            if refused.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        if !refused.is_empty() {
            bail!("not in force:\n{}", refused.join("\n"));
        }
    }
    Ok(Outcome::changed(changed))
}

async fn report(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    if s.zoned() {
        ctx.note(&format!(
            "Envoy runs on the ingress nodes: {}",
            s.ingress_nodes.join(", ")
        ));
        let unlisted: Vec<&str> = cluster
            .ingress_nodes()
            .into_iter()
            .filter(|n| n.label(ENABLE_LB) != Some("true"))
            .map(|n| n.name.as_str())
            .collect();
        if !unlisted.is_empty() {
            ctx.note(&format!(
                "warning: {} lack {ENABLE_LB}=true, so ServiceLB answers on every node; \
                 `uz kube enable HOST --to CONTROLLER --zone ingress` sets it",
                unlisted.join(", ")
            ));
        }
    } else {
        ctx.note("Envoy runs on every worker: the cluster has no ingress zone");
    }
    if s.traefik {
        ctx.note(
            "k3s's Traefik still holds ports 80 and 443, so Envoy waits behind it and \
             the roles keep their Ingresses; disable Traefik to cut over",
        );
    }

    // cert-manager makes a Gateway's certificates only with its Gateway API
    // support on.
    let mut config = String::new();
    let mut installed = false;
    for what in ["deployment/cert-manager", "configmaps"] {
        let out = kubectl(ctx, cluster)
            .args(["-n", "cert-manager", "get", what, "-o", "json"])
            .any_code()
            .read_only()
            .output()
            .await?;
        installed |= out.success() && what.starts_with("deployment");
        config.push_str(&out.stdout);
    }
    if installed
        && !config.contains("enableGatewayAPI: true")
        && !config.contains("--enable-gateway-api")
    {
        ctx.note(
            "warning: cert-manager has its Gateway API support off, so the roles' \
             Gateways get no certificates; run lib/infra/k8s/cert-manager/install.sh",
        );
    }
    Ok(Outcome::Ok)
}

/// One CRD from the chart.
#[derive(Deserialize)]
struct Crd {
    metadata: CrdMeta,
    spec: CrdSpec,
}

#[derive(Deserialize)]
struct CrdMeta {
    name: String,
}

#[derive(Deserialize)]
struct CrdSpec {
    group: String,
}

/// The chart's CRDs `kubectl apply` gets: Envoy Gateway's own always, the
/// Gateway API's only where the cluster has none (`existing`).
fn wanted_crds(all: &str, existing: &BTreeSet<String>) -> Result<Vec<serde_yaml::Value>> {
    let mut wanted = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(all) {
        let value = serde_yaml::Value::deserialize(doc)?;
        if value.is_null() {
            continue;
        }
        let crd: Crd = serde_yaml::from_value(value.clone()).context("reading the chart's CRDs")?;
        let ours = crd.spec.group == "gateway.envoyproxy.io";
        if ours || !existing.contains(&crd.metadata.name) {
            wanted.push(value);
        }
    }
    Ok(wanted)
}

async fn crds(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let shown = ctx
        .cmd("helm")
        .args(["show", "crds", CHART, "--version", &s.version])
        .read_only()
        .output()
        .await?;
    let existing = kubectl(ctx, cluster)
        .args(["get", "crd", "-o", "name"])
        .read_only()
        .output()
        .await?;
    let existing: BTreeSet<String> = existing
        .stdout
        .lines()
        .filter_map(|l| {
            l.trim()
                .strip_prefix("customresourcedefinition.apiextensions.k8s.io/")
        })
        .map(str::to_string)
        .collect();
    let wanted = wanted_crds(&shown.stdout, &existing)?;
    let list = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": serde_json::to_value(&wanted)?,
    })
    .to_string();
    // Server-side: the CRDs are too big for the last-applied annotation,
    // and server-side apply says "serverside-applied" changed or not.
    let diff = kubectl(ctx, cluster)
        .args(["diff", "--server-side", "--force-conflicts", "-f", "-"])
        .stdin(list.clone())
        .ok_codes(&[0, 1])
        .read_only()
        .output()
        .await?;
    if diff.code == 0 {
        return Ok(Outcome::Ok);
    }
    kubectl(ctx, cluster)
        .args(["apply", "--server-side", "--force-conflicts", "-f", "-"])
        .stdin(list)
        .run_step()
        .await
}

async fn install(
    ctx: &Ctx,
    cluster: &Cluster,
    s: &Settings,
    values_file: &Path,
) -> Result<Outcome> {
    let list = helm(ctx, cluster)
        .args([
            "list",
            "-n",
            NAMESPACE,
            "--filter",
            &format!("^{RELEASE}$"),
            "-o",
            "json",
        ])
        .read_only()
        .output()
        .await?;
    let releases: Vec<Value> = serde_json::from_str(&list.stdout)?;
    let deployed = releases.first().is_some_and(|r| {
        r["status"] == "deployed" && r["chart"] == format!("gateway-helm-{}", s.version)
    });
    if deployed {
        let got = helm(ctx, cluster)
            .args(["get", "values", RELEASE, "-n", NAMESPACE, "-o", "json"])
            .read_only()
            .output()
            .await?;
        let got: Value = serde_json::from_str(&got.stdout)?;
        if got == s.values() {
            return Ok(Outcome::Ok);
        }
    }
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    let installed = helm(ctx, cluster)
        .args(["upgrade", "--install", RELEASE, CHART, "-n", NAMESPACE])
        .args(["--version", &s.version])
        // envoy_gateway/crds sees to them.
        .arg("--skip-crds")
        .arg("-f")
        .arg(values_file.display().to_string())
        .args(["--wait", "--timeout", "5m"])
        .output()
        .await;
    if let Err(err) = installed {
        bail!("{err:#}\n\n{}", logs(ctx, cluster).await);
    }
    Ok(Outcome::Changed)
}

async fn issuer(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let crd = kubectl(ctx, cluster)
        .args(["get", "crd", "clusterissuers.cert-manager.io", "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if !crd.success() {
        return Ok(Outcome::Skipped(
            "cert-manager is not installed: lib/infra/k8s/cert-manager/install.sh".into(),
        ));
    }
    let outcome = apply(ctx, cluster, &s.issuer().to_string()).await?;
    if s.traefik {
        ctx.log("HTTP-01 answers go through Traefik until it is off");
    } else {
        ctx.log(&format!("HTTP-01 answers go through {NAMESPACE}/{EDGE}"));
    }
    let Some(dns) = s.dns_issuer() else {
        return Ok(outcome);
    };
    let outcome = outcome.and(apply(ctx, cluster, &dns.to_string()).await?);
    ctx.log(&format!("{DNS_ISSUER} answers DNS-01"));
    Ok(outcome)
}

async fn verify(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Skipped("checked once it is installed".into()));
    }
    let mut problems = Vec::new();

    let class = get_json(ctx, cluster, &["get", "gatewayclass", CLASS]).await?;
    if !condition(&class, "Accepted") {
        problems.push(format!(
            "the GatewayClass {CLASS} is not accepted: {}",
            message(&class, "Accepted")
        ));
    }

    let selector = envoys();
    // The controller makes the Envoys a little after the class is accepted.
    let mut pods = Vec::new();
    for _ in 0..30 {
        let got = get_json(
            ctx,
            cluster,
            &["-n", NAMESPACE, "get", "pods", "-l", &selector],
        )
        .await?;
        pods = got["items"].as_array().cloned().unwrap_or_default();
        if !pods.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    }
    if !pods.is_empty() {
        let ready = kubectl(ctx, cluster)
            .args(["-n", NAMESPACE, "wait", "pod", "-l", &selector])
            .args(["--for=condition=Ready", "--timeout=300s"])
            .any_code()
            .read_only()
            .output()
            .await?;
        if !ready.success() {
            problems.push(format!(
                "the Envoys are not ready: {}",
                ready.combined().trim()
            ));
        }
    }
    if pods.is_empty() {
        problems.push(format!("no Envoy runs yet (pods with {selector})"));
    }
    for pod in &pods {
        let name = pod["metadata"]["name"].as_str().unwrap_or("?");
        let node = pod["spec"]["nodeName"].as_str().unwrap_or_default();
        if s.zoned() && !node.is_empty() && !s.ingress_nodes.iter().any(|n| n == node) {
            problems.push(format!("{name} runs on {node}, outside the ingress zone"));
        }
        problems.extend(token_problems(pod));
    }

    let services = get_json(
        ctx,
        cluster,
        &["-n", NAMESPACE, "get", "services", "-l", &selector],
    )
    .await?;
    let answers: Vec<String> = answers(&services).iter().map(IpAddr::to_string).collect();
    if answers.is_empty() {
        if s.traefik {
            ctx.note("Envoy has no address yet: Traefik holds ports 80 and 443");
        } else {
            problems.push("the Envoys' LoadBalancer has no address yet".into());
        }
    } else {
        ctx.log(&format!("the edge answers on {}", answers.join(", ")));
    }

    if !problems.is_empty() {
        bail!("{}\n\n{}", problems.join("\n"), logs(ctx, cluster).await);
    }
    Ok(Outcome::Ok)
}

/// What is wrong with an Envoy pod's credentials: it must get no service
/// account token, and the token it uses for xDS must not be for the API
/// server.
fn token_problems(pod: &Value) -> Vec<String> {
    let name = pod["metadata"]["name"].as_str().unwrap_or("?");
    let mut problems = Vec::new();
    if pod["spec"]["automountServiceAccountToken"] != json!(false) {
        problems.push(format!("{name} mounts a service account token"));
    }
    let tokens = pod["spec"]["volumes"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|v| {
            v["projected"]["sources"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .filter(|src| src.get("serviceAccountToken").is_some());
    for src in tokens {
        let audience = src["serviceAccountToken"]["audience"]
            .as_str()
            .unwrap_or_default();
        if audience.is_empty() || API_AUDIENCES.contains(&audience) {
            problems.push(format!(
                "{name} has a token the API server takes (audience {:?})",
                if audience.is_empty() {
                    "the API server's"
                } else {
                    audience
                }
            ));
        }
    }
    problems
}

fn condition(obj: &Value, kind: &str) -> bool {
    obj["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["type"] == kind && c["status"] == "True")
}

fn message(obj: &Value, kind: &str) -> String {
    obj["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["type"] == kind)
        .and_then(|c| c["message"].as_str())
        .unwrap_or("no status yet")
        .to_string()
}

/// The tail of the controller's logs, for a failure message.
async fn logs(ctx: &Ctx, cluster: &Cluster) -> String {
    let args = ["logs", "deployment/envoy-gateway", "--tail=30"];
    match kubectl(ctx, cluster)
        .args(["-n", NAMESPACE])
        .args(args)
        .any_code()
        .read_only()
        .output()
        .await
    {
        Ok(out) => format!(
            "kubectl {}:\n{}\n",
            args.join(" "),
            out.combined().trim_end()
        ),
        Err(_) => String::new(),
    }
}

/// The header every site answers with over HTTPS, so a browser that has
/// been there once never tries plain HTTP for it again.
pub const HSTS: (&str, &str) = ("Strict-Transport-Security", "max-age=31536000");

/// What a role puts on the edge for a name it serves over HTTPS: its own
/// Gateway with one HTTPS listener for `host` (cert-manager makes the
/// certificate in `tls_secret`), an HTTPRoute from it to
/// `service:port` that adds [`HSTS`] to every answer, and a route on the
/// edge's port 80 that sends plain HTTP to HTTPS.
///
/// A site moving to a new name keeps its old ones for a while: `also` are
/// names served just like `host`, `moved` are names that send each request
/// to the same path on `host` with a 301. Each has a listener and a
/// certificate of its own.
///
/// That's a public site. Who it's for is its [`Exposure`], which every site
/// has to say.
#[derive(Debug, Clone, Copy)]
pub struct Site<'a> {
    pub namespace: &'a str,
    /// The Gateway's and the routes' name.
    pub name: &'a str,
    pub host: &'a str,
    pub tls_secret: &'a str,
    pub service: &'a str,
    pub port: u16,
    /// More names served the same as `host`.
    pub also: &'a [String],
    /// Old names that redirect to `host`.
    pub moved: &'a [String],
    /// Who it's for.
    pub exposure: Exposure<'a>,
}

/// Who a site is for (ADR-0006, section 4). It has no default, so a role
/// that puts a page on the edge has to choose, and one that doesn't say
/// doesn't compile:
///
/// ```compile_fail
/// use uz::kube::roles::envoy_gateway::Site;
/// let site = Site {
///     namespace: "wiki",
///     name: "wiki",
///     host: "wiki.example",
///     tls_secret: "wiki-tls",
///     service: "wiki",
///     port: 80,
///     also: &[],
///     moved: &[],
/// };
/// ```
///
/// The same one that says it does:
///
/// ```
/// use uz::kube::roles::envoy_gateway::{Exposure, Site};
/// let site = Site {
///     namespace: "wiki",
///     name: "wiki",
///     host: "wiki.example",
///     tls_secret: "wiki-tls",
///     service: "wiki",
///     port: 80,
///     also: &[],
///     moved: &[],
///     exposure: Exposure::Public,
/// };
/// ```
#[derive(Debug, Clone, Copy)]
pub enum Exposure<'a> {
    /// Anyone, on 443.
    Public,
    /// Anyone, but for the paths only staff call ([`Staff`]).
    Staff(Staff<'a>),
    /// The cluster owner's own people and agents only ([`Internal`]). A UI
    /// without a login is one of these.
    Internal(Internal<'a>),
}

/// The port an internal site's HTTPS listeners have inside the cluster. Not
/// 443, so nothing public leads to it, and not [`STAFF_PORT`], so whoever
/// is let in to the internal sites isn't let in to IAM's staff paths.
pub const INTERNAL_PORT: u16 = 8444;

/// Who gets in to an [`Exposure::Internal`] site (ADR-0006). It has
/// listeners on [`INTERNAL_PORT`] and nowhere else: no listener or route on
/// the public 80 and 443, no redirect, nothing for Traefik, and its
/// certificate comes from [`DNS_ISSUER`]. Envoy turns everyone but these
/// away with a 403, on every route of its Gateway. With neither, that's
/// everyone.
#[derive(Debug, Clone, Copy)]
pub struct Internal<'a> {
    /// The bastions' Floating IPs, which what a mesh member sends through a
    /// bastion arrives from ([`groups::context_bastion_ips`]).
    pub bastions: &'a [IpAddr],
    /// The addresses of the workspace zone's pods
    /// ([`Cluster::workspace_pod_cidrs`]).
    pub workspaces: &'a [String],
}

impl Internal<'_> {
    /// The `SecurityPolicy` on the whole Gateway `site`, so a route added
    /// to it later is behind it too.
    fn policy(&self, site: &Site) -> Value {
        let mut rules = Vec::new();
        rules.extend(allow("bastions", &cidrs(self.bastions)));
        rules.extend(allow("workspaces", self.workspaces));
        json!({
            "apiVersion": "gateway.envoyproxy.io/v1alpha1",
            "kind": "SecurityPolicy",
            "metadata": {"name": format!("{}-internal", site.name), "namespace": site.namespace},
            "spec": {
                "targetRefs": targets(&[site.name.to_string()]),
                // The Envoys see the client's own address, as in
                // [`Staff::served`].
                "authorization": {"defaultAction": "Deny", "rules": rules},
            },
        })
    }
}

/// Each address as a CIDR of its own.
fn cidrs(ips: &[IpAddr]) -> Vec<String> {
    ips.iter()
        .map(|ip| match ip {
            IpAddr::V4(_) => format!("{ip}/32"),
            IpAddr::V6(_) => format!("{ip}/128"),
        })
        .collect()
}

/// The `SecurityPolicy` rule `name` that lets `cidrs` in; none for nobody,
/// as a rule without an address isn't valid.
fn allow(name: &str, cidrs: &[String]) -> Option<Value> {
    (!cidrs.is_empty()).then(|| {
        json!({
            "name": name,
            "action": "Allow",
            "principal": {"clientCIDRs": cidrs},
        })
    })
}

/// The port the staff listener answers on (ADR-0001's `staff` zone, #185).
pub const STAFF_PORT: u16 = 8443;
/// Its listener's name on a site's Gateway.
pub const STAFF_LISTENER: &str = "staff";

/// What only staff call on a site, ADR-0001's `staff` zone (#185): IAM's
/// management API (`iam.manage`), the API's `POST /servers/sync`
/// (`catalog.sync`). On the site's own name and port 443 Envoy answers
/// them with the app's own 404, so from the internet they aren't there,
/// whatever token comes with them. They're served on [`STAFF_PORT`] of
/// the same name instead, to [`Staff::from`] only: the bastions' Floating
/// IPs, which everything a mesh member sends through a bastion leaves
/// with. A mesh member's daemon steers the port to the edge through the
/// bastion (its `tcp:8443:kube-edge` gateway), so from the mesh it's
/// `https://<name>:8443/...`. Anyone else doesn't get there: the ingress
/// nodes' firewall drops their connections to the port (#187, the Envoys'
/// Service says the port and the bastions, [`STAFF_PORT_ANNOTATION`]), and
/// Envoy answers what slips through with a 403.
#[derive(Debug, Clone, Copy)]
pub struct Staff<'a> {
    pub paths: &'a [StaffPath],
    /// The addresses staff calls come from. None: nobody.
    pub from: &'a [IpAddr],
}

/// A path only staff call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaffPath {
    /// The path and everything under it.
    Prefix(&'static str),
    /// The path itself.
    Exact(&'static str),
}

impl StaffPath {
    /// The route match for it.
    fn matches(self) -> Value {
        match self {
            StaffPath::Prefix(p) => json!({"path": {"type": "PathPrefix", "value": p}}),
            StaffPath::Exact(p) => json!({"path": {"type": "Exact", "value": p}}),
        }
    }
}

/// The body of the 404 the internet gets for a staff path: what the apps
/// answer for a path they don't have, so nothing says it's there.
const NOT_FOUND: &str = r#"{"detail":"Not Found"}"#;

impl Staff<'_> {
    /// The `HTTPRouteFilter` that answers a staff path on the public
    /// listeners with a 404, and the rule on the public route that uses it.
    fn hidden(&self, namespace: &str, site: &str) -> (Value, Value) {
        let name = format!("{site}-staff-hidden");
        let filter = json!({
            "apiVersion": "gateway.envoyproxy.io/v1alpha1",
            "kind": "HTTPRouteFilter",
            "metadata": {"name": name, "namespace": namespace},
            "spec": {"directResponse": {
                "contentType": "application/json",
                "statusCode": 404,
                "body": {"type": "Inline", "inline": NOT_FOUND},
            }},
        });
        let rule = json!({
            "matches": self.paths.iter().map(|p| p.matches()).collect::<Vec<_>>(),
            "filters": [{
                "type": "ExtensionRef",
                "extensionRef": {
                    "group": "gateway.envoyproxy.io",
                    "kind": "HTTPRouteFilter",
                    "name": name,
                },
            }],
        });
        (filter, rule)
    }

    /// The route on the staff listener to `service:port`, and the
    /// `SecurityPolicy` that lets [`Staff::from`] alone through it.
    fn served(&self, site: &Site) -> [Value; 2] {
        let name = format!("{}-staff", site.name);
        let route = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": name, "namespace": site.namespace},
            "spec": {
                "parentRefs": [{"name": site.name, "sectionName": STAFF_LISTENER}],
                "hostnames": [site.host],
                // Only the staff paths: anything else on the port is a 404.
                "rules": [{
                    "matches": self.paths.iter().map(|p| p.matches()).collect::<Vec<_>>(),
                    "backendRefs": [{"name": site.service, "port": site.port}],
                    "filters": [{
                        "type": "ResponseHeaderModifier",
                        "responseHeaderModifier": {"set": [{"name": HSTS.0, "value": HSTS.1}]},
                    }],
                }],
            },
        });
        let rules = Vec::from_iter(allow("bastions", &cidrs(self.from)));
        let policy = json!({
            "apiVersion": "gateway.envoyproxy.io/v1alpha1",
            "kind": "SecurityPolicy",
            "metadata": {"name": name, "namespace": site.namespace},
            "spec": {
                "targetRefs": [{
                    "group": "gateway.networking.k8s.io",
                    "kind": "HTTPRoute",
                    "name": name,
                }],
                // The Envoys see the client's own address: their Service
                // keeps it, and a client's X-Forwarded-For isn't believed.
                "authorization": {"defaultAction": "Deny", "rules": rules},
            },
        });
        [route, policy]
    }
}

impl Site<'_> {
    /// The listener of an extra name, and the secret of its certificate.
    fn extra(&self, host: &str) -> (String, String) {
        let slug = host.replace('.', "-");
        (
            format!("https-{slug}"),
            format!("{}-{slug}", self.tls_secret),
        )
    }

    /// Each name with the secret cert-manager keeps its certificate in.
    pub fn certificates(&self) -> Vec<(String, String)> {
        let mut certs = vec![(self.host.to_string(), self.tls_secret.to_string())];
        for host in self.also.iter().chain(self.moved) {
            certs.push((host.clone(), self.extra(host).1));
        }
        certs
    }

    /// The Gateway and its routes, and the policy that guards them.
    pub fn objects(&self) -> Vec<Value> {
        let (port, issuer) = match self.exposure {
            Exposure::Public | Exposure::Staff(_) => (443, ISSUER),
            Exposure::Internal(_) => (INTERNAL_PORT, DNS_ISSUER),
        };
        let internal = match self.exposure {
            Exposure::Internal(internal) => Some(internal),
            Exposure::Public | Exposure::Staff(_) => None,
        };
        let meta = |name: &str| json!({"name": name, "namespace": self.namespace});
        let listener = |name: &str, host: &str, secret: &str| {
            json!({
                "name": name,
                "port": port,
                "protocol": "HTTPS",
                "hostname": host,
                "tls": {
                    "mode": "Terminate",
                    "certificateRefs": [{"kind": "Secret", "name": secret}],
                },
                "allowedRoutes": {"namespaces": {"from": "Same"}},
            })
        };
        let mut listeners = vec![listener("https", self.host, self.tls_secret)];
        let mut sections = vec![json!({"name": self.name, "sectionName": "https"})];
        let mut hostnames = vec![self.host];
        for host in self.also {
            let (section, secret) = self.extra(host);
            listeners.push(listener(&section, host, &secret));
            sections.push(json!({"name": self.name, "sectionName": section}));
            hostnames.push(host);
        }
        let mut moved_sections = Vec::new();
        for host in self.moved {
            let (section, secret) = self.extra(host);
            listeners.push(listener(&section, host, &secret));
            moved_sections.push(json!({"name": self.name, "sectionName": section}));
        }
        let staff = match self.exposure {
            Exposure::Staff(staff) if !staff.paths.is_empty() => Some(staff),
            _ => None,
        };
        if staff.is_some() {
            // The same name and certificate, on the port only the mesh
            // reaches through a bastion.
            let mut listener = listener(STAFF_LISTENER, self.host, self.tls_secret);
            listener["port"] = json!(STAFF_PORT);
            listeners.push(listener);
        }
        let gateway = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {
                "name": self.name,
                "namespace": self.namespace,
                "annotations": {"cert-manager.io/cluster-issuer": issuer},
            },
            "spec": {
                "gatewayClassName": CLASS,
                "listeners": listeners,
            },
        });
        let mut route = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": meta(self.name),
            "spec": {
                "parentRefs": sections,
                "hostnames": hostnames,
                "rules": [{
                    "backendRefs": [{"name": self.service, "port": self.port}],
                    // No limit on a request, as with Traefik: a git push or
                    // an upload is one long one. Envoy still drops an idle one.
                    "timeouts": {"request": "0s"},
                    // Browsers keep to HTTPS for the name for a year.
                    "filters": [{
                        "type": "ResponseHeaderModifier",
                        "responseHeaderModifier": {"set": [{"name": HSTS.0, "value": HSTS.1}]},
                    }],
                }],
            },
        });
        let mut staff_objects = Vec::new();
        if let Some(staff) = staff {
            // A path match beats the catch-all, so the staff paths get the
            // 404 on every public name.
            let (filter, rule) = staff.hidden(self.namespace, self.name);
            if let Some(rules) = route["spec"]["rules"].as_array_mut() {
                rules.push(rule);
            }
            staff_objects.push(filter);
            staff_objects.extend(staff.served(self));
        }
        // An internal site's policy goes first, so its routes are never
        // there without it.
        let mut objects: Vec<Value> = internal.iter().map(|i| i.policy(self)).collect();
        objects.extend([gateway, route]);
        if internal.is_none() {
            let mut plain = vec![self.host];
            plain.extend(self.also.iter().map(String::as_str));
            objects.push(redirect(self.namespace, self.name, &plain));
        }
        if !self.moved.is_empty() {
            // Over HTTPS and, on a public site, plain HTTP alike, straight
            // to the same path on the new name.
            if internal.is_none() {
                moved_sections
                    .push(json!({"name": EDGE, "namespace": NAMESPACE, "sectionName": EDGE_HTTP}));
            }
            objects.push(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": meta(&format!("{}-moved", self.name)),
                "spec": {
                    "parentRefs": moved_sections,
                    "hostnames": self.moved,
                    "rules": [{"filters": [{
                        "type": "RequestRedirect",
                        "requestRedirect": {
                            "scheme": "https",
                            "hostname": self.host,
                            "port": 443,
                            "statusCode": 301,
                        },
                    }]}],
                },
            }));
        }
        objects.push(connection_limit(self.namespace, self.name, &[]));
        objects.extend(staff_objects);
        objects
    }

    /// The Ingress Traefik serves the name with until it is off. Its
    /// certificate is the Gateway's too: cert-manager keeps the Ingress's
    /// and leaves the Gateway's alone while both are there. None for an
    /// internal site: Traefik only has the public ports.
    pub fn traefik_ingress(&self) -> Option<Value> {
        if matches!(self.exposure, Exposure::Internal(_)) {
            return None;
        }
        Some(json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": {
                "name": self.name,
                "namespace": self.namespace,
                "annotations": {
                    "cert-manager.io/cluster-issuer": ISSUER,
                    "traefik.ingress.kubernetes.io/router.middlewares":
                        format!("{}-{TRAEFIK_REDIRECT}@kubernetescrd", self.namespace),
                },
            },
            "spec": {
                "ingressClassName": TRAEFIK_CLASS,
                "tls": [{"hosts": [self.host], "secretName": self.tls_secret}],
                "rules": [{"host": self.host, "http": {"paths": [{
                    "path": "/",
                    "pathType": "Prefix",
                    "backend": {"service": {"name": self.service, "port": {"number": self.port}}},
                }]}}],
            },
        }))
    }
}

/// The route on the edge's port 80 that sends `hosts` to HTTPS.
pub fn redirect(namespace: &str, name: &str, hosts: &[&str]) -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {"name": format!("{name}-redirect"), "namespace": namespace},
        "spec": {
            "parentRefs": [{"name": EDGE, "namespace": NAMESPACE, "sectionName": EDGE_HTTP}],
            "hostnames": hosts,
            "rules": [{"filters": [{
                "type": "RequestRedirect",
                "requestRedirect": {"scheme": "https", "statusCode": 301},
            }]}],
        },
    })
}

/// The label selector of the Envoys and their Service.
pub fn envoys() -> String {
    format!("{OWNING_CLASS}={CLASS}")
}

/// The addresses a `LoadBalancer` Service answers on, or every Service of
/// a `List`.
pub fn answers(services: &Value) -> Vec<IpAddr> {
    let one = std::slice::from_ref(services);
    let all = services["items"].as_array().map_or(one, Vec::as_slice);
    let mut ips: Vec<IpAddr> = all
        .iter()
        .flat_map(|svc| {
            svc["status"]["loadBalancer"]["ingress"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|i| i["ip"].as_str()?.parse().ok())
        .collect();
    ips.sort();
    ips.dedup();
    ips
}

/// Where the edge answers: the addresses of the Envoys' `LoadBalancer`.
pub async fn edge_addresses(ctx: &Ctx, cluster: &Cluster) -> Result<Vec<IpAddr>> {
    let services = get_json(
        ctx,
        cluster,
        &["-n", NAMESPACE, "get", "services", "-l", &envoys()],
    )
    .await?;
    Ok(answers(&services))
}

/// One port a [`Passthrough`] takes.
#[derive(Debug, Clone, Copy)]
pub struct Port<'a> {
    /// The listener's name, and its route's after the Gateway's.
    pub name: &'a str,
    /// The port the edge answers on.
    pub port: u16,
    /// The backend Service's port: `port`, or the door of the backend's
    /// gate it comes in through ([`mesh::Door`]).
    pub to: u16,
    pub udp: bool,
}

/// What a role puts on the edge for ports that aren't HTTP: mail, DNS,
/// git over SSH. A Gateway of its own with a TCP or UDP listener for each
/// port, and a `TCPRoute` or `UDPRoute` from it to `service`'s port
/// [`Port::to`]: the same, or a door of the backend's gate, where the
/// Envoys present their certificate ([`mesh`]; the door's
/// `BackendTLSPolicy` comes with the gate). Envoy passes the bytes through as they are, so TLS (mail's
/// implicit and STARTTLS alike) ends at the backend, and no key of it sits
/// in the ingress zone. With `proxy_protocol`, Envoy opens every TCP
/// connection with a PROXY protocol v2 header, so the backend still sees
/// who connected; the backend has to expect it.
#[derive(Debug, Clone, Copy)]
pub struct Passthrough<'a> {
    pub namespace: &'a str,
    /// The Gateway's name.
    pub name: &'a str,
    pub service: &'a str,
    pub ports: &'a [Port<'a>],
    pub proxy_protocol: bool,
}

impl Passthrough<'_> {
    pub fn route_name(&self, port: &Port) -> String {
        format!("{}-{}", self.name, port.name)
    }

    /// The Gateway, its routes, and the policy that turns the PROXY
    /// protocol on.
    pub fn objects(&self) -> Vec<Value> {
        let kind = |p: &Port| if p.udp { "UDPRoute" } else { "TCPRoute" };
        let listeners: Vec<Value> = self
            .ports
            .iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "port": p.port,
                    "protocol": if p.udp { "UDP" } else { "TCP" },
                    "allowedRoutes": {
                        "namespaces": {"from": "Same"},
                        "kinds": [{"kind": kind(p)}],
                    },
                })
            })
            .collect();
        let mut objects = vec![json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": self.name, "namespace": self.namespace},
            "spec": {"gatewayClassName": CLASS, "listeners": listeners},
        })];
        objects.extend(self.ports.iter().map(|p| {
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": kind(p),
                "metadata": {"name": self.route_name(p), "namespace": self.namespace},
                "spec": {
                    "parentRefs": [{"name": self.name, "sectionName": p.name}],
                    "rules": [{"backendRefs": [{"name": self.service, "port": p.to}]}],
                },
            })
        }));
        let tcp: Vec<Value> = self
            .ports
            .iter()
            .filter(|p| !p.udp)
            .map(|p| {
                json!({
                    "group": "gateway.networking.k8s.io",
                    "kind": "TCPRoute",
                    "name": self.route_name(p),
                })
            })
            .collect();
        let sections: Vec<&str> = self
            .ports
            .iter()
            .filter(|p| !p.udp)
            .map(|p| p.name)
            .collect();
        if !sections.is_empty() {
            objects.push(connection_limit(self.namespace, self.name, &sections));
        }
        if self.proxy_protocol && !tcp.is_empty() {
            objects.push(json!({
                "apiVersion": "gateway.envoyproxy.io/v1alpha1",
                "kind": "BackendTrafficPolicy",
                "metadata": {
                    "name": format!("{}-proxy-protocol", self.name),
                    "namespace": self.namespace,
                },
                "spec": {"targetRefs": tcp, "proxyProtocol": {"version": "V2"}},
            }));
        }
        objects.extend(self.udp_gro());
        objects
    }

    /// [`udp_gro_name`]'s EnvoyPatchPolicy, when there are UDP listeners:
    /// they read with GRO, one datagram (or a run of them) a `recvmsg`.
    /// Without it Envoy reads with `recvmmsg(MSG_WAITFORONE)`, which gVisor
    /// refuses (EINVAL), so on the `gvisor` RuntimeClass (#30) no query
    /// ever got an answer. Under runc it's the same proxying either way.
    /// The Envoys are one fleet ([`CLASS`] merges every Gateway), so the
    /// patch is the GatewayClass's, beside it; Envoy Gateway names a
    /// listener `<namespace>/<gateway>/<listener>`.
    fn udp_gro(&self) -> Option<Value> {
        let patches: Vec<Value> = self
            .ports
            .iter()
            .filter(|p| p.udp)
            .map(|p| {
                json!({
                    "type": "type.googleapis.com/envoy.config.listener.v3.Listener",
                    "name": format!("{}/{}/{}", self.namespace, self.name, p.name),
                    "operation": {
                        "op": "add",
                        "path": "/udp_listener_config",
                        "value": {"downstream_socket_config": {"prefer_gro": true}},
                    },
                })
            })
            .collect();
        (!patches.is_empty()).then(|| {
            json!({
                "apiVersion": "gateway.envoyproxy.io/v1alpha1",
                "kind": "EnvoyPatchPolicy",
                "metadata": {"name": udp_gro_name(self.namespace, self.name), "namespace": NAMESPACE},
                "spec": {
                    "targetRef": {"group": "gateway.networking.k8s.io", "kind": "GatewayClass", "name": CLASS},
                    "type": "JSONPatch",
                    "jsonPatches": patches,
                },
            })
        })
    }
}

/// The EnvoyPatchPolicy that has `gateway`'s UDP listeners read with GRO
/// ([`Passthrough::udp_gro`]).
pub fn udp_gro_name(namespace: &str, gateway: &str) -> String {
    format!("{namespace}-{gateway}-udp-gro")
}

/// The most connections each Envoy holds open at once for one Gateway (on
/// HTTPS, for each of its listeners); past it, Envoy closes new ones at
/// once. Far above what a site takes, it keeps a flood on one Gateway from
/// taking the memory the others need: each holds up to a few tens of KiB a
/// connection, and the Envoys have a few GiB between every Gateway.
pub const CONNECTION_LIMIT: u32 = 4096;

/// [`connection_limit`]'s name, for `gateway`.
pub fn connection_limit_name(gateway: &str) -> String {
    format!("{gateway}-connections")
}

/// The `ClientTrafficPolicy` that holds `gateway`'s connections to
/// [`CONNECTION_LIMIT`] (#29): the whole Gateway, or only its listeners
/// `sections` (a [`Passthrough`]'s TCP ones; UDP has no connections). A
/// Gateway takes one `ClientTrafficPolicy`, so one that needs another
/// (`client_address`) carries the limit itself instead.
pub fn connection_limit(namespace: &str, gateway: &str, sections: &[&str]) -> Value {
    let target = |section: Option<&str>| {
        let mut t =
            json!({"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": gateway});
        if let Some(section) = section {
            t["sectionName"] = json!(section);
        }
        t
    };
    let targets: Vec<Value> = match sections {
        [] => vec![target(None)],
        sections => sections.iter().map(|s| target(Some(s))).collect(),
    };
    json!({
        "apiVersion": "gateway.envoyproxy.io/v1alpha1",
        "kind": "ClientTrafficPolicy",
        "metadata": {"name": connection_limit_name(gateway), "namespace": namespace},
        "spec": {
            "targetRefs": targets,
            "connection": {"connectionLimit": {"value": CONNECTION_LIMIT}},
        },
    })
}

/// The headers a client could name another address in, which
/// [`client_address`] takes off before Envoy looks at a request.
pub const CLIENT_ADDRESS_HEADERS: [&str; 2] = ["X-Forwarded-For", "Forwarded"];

/// [`client_address`]'s name, for `gateway`.
pub fn client_address_name(gateway: &str) -> String {
    format!("{gateway}-client-address")
}

/// The `ClientTrafficPolicy` that lets the backend behind `gateway` trust
/// `X-Forwarded-For` for who connected. Envoy adds the address it took the
/// connection from to the end of that header, after whatever the client
/// sent, and a backend that reads the first entry (Stalwart does, and
/// `Forwarded` before it) would go by the client's word: anyone could get
/// any address banned, or dodge a ban. So the client's own
/// [`CLIENT_ADDRESS_HEADERS`] go first, before Envoy does anything else
/// with the request (`earlyRequestHeaders`), and the header the backend
/// gets holds one address, the one Envoy saw. The Envoys see the client's
/// own address: their Service keeps it (`externalTrafficPolicy: Local`).
/// It holds the Gateway to [`CONNECTION_LIMIT`] too, in place of
/// [`connection_limit`], which the Gateway can't take beside it.
pub fn client_address(namespace: &str, gateway: &str) -> Value {
    json!({
        "apiVersion": "gateway.envoyproxy.io/v1alpha1",
        "kind": "ClientTrafficPolicy",
        "metadata": {"name": client_address_name(gateway), "namespace": namespace},
        "spec": {
            "targetRefs": [{
                "group": "gateway.networking.k8s.io",
                "kind": "Gateway",
                "name": gateway,
            }],
            "headers": {"earlyRequestHeaders": {"remove": CLIENT_ADDRESS_HEADERS}},
            "connection": {"connectionLimit": {"value": CONNECTION_LIMIT}},
        },
    })
}

/// Whether Envoy Gateway took a policy (`ClientTrafficPolicy`,
/// `BackendTrafficPolicy`, ...): `Accepted` on each Gateway it targets.
/// Its message when it didn't, else `None`.
pub fn policy_refused(policy: &Value) -> Option<String> {
    let ancestors = policy["status"]["ancestors"].as_array();
    let Some(ancestors) = ancestors.filter(|a| !a.is_empty()) else {
        return Some("no status yet".into());
    };
    // An ancestor carries its conditions itself, not under `status`.
    let accepted = |a: &Value| {
        a["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|c| c["type"] == "Accepted")
            .cloned()
    };
    ancestors.iter().find_map(|a| match accepted(a) {
        Some(c) if c["status"] == "True" => None,
        Some(c) => Some(c["message"].as_str().unwrap_or("not accepted").to_string()),
        None => Some("no status yet".into()),
    })
}

/// The NetworkPolicy that keeps a backend's namespace to connections
/// from the Envoys, its own pods, and the namespaces in `also` (ADR-0001:
/// the backends take nothing straight from the internet, or from the
/// rest of the cluster). The kubelet's probes come from the node, which
/// k3s's policies always let in.
pub fn edge_only(namespace: &str, also: &[&str]) -> Value {
    let mut from = vec![
        json!({
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
            "podSelector": {"matchLabels": {OWNING_CLASS: CLASS}},
        }),
        json!({"podSelector": {}}),
    ];
    from.extend(also.iter().map(
        |ns| json!({"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": ns}}}),
    ));
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": EDGE_ONLY, "namespace": namespace},
        "spec": {
            "podSelector": {},
            "policyTypes": ["Ingress"],
            "ingress": [{"from": from}],
        },
    })
}

/// Gives the EnvoyProxy in `manifest` ([`Settings::manifest`]) the
/// Envoys' client certificate for the gated backends ([`mesh`]).
pub fn with_backend_tls(manifest: &mut Value) {
    for item in manifest["items"].as_array_mut().into_iter().flatten() {
        if item["kind"] == "EnvoyProxy" {
            item["spec"]["backendTLS"] = mesh::edge_backend_tls();
        }
    }
}

/// [`edge_only`] for a namespace whose backends are gated ([`mesh`]): the
/// Envoys come in on the gates' port only, so the apps' own ports take
/// nothing from the edge but through a gate. Its own pods and `also` reach
/// every port.
pub fn edge_only_gated(namespace: &str, also: &[&str]) -> Value {
    edge_only_through(namespace, also, &[mesh::PORT])
}

/// [`edge_only_gated`] with the Envoys on `ports`: the doors of the
/// namespace's gates ([`mesh::Gate::edge_ports`]), and any port the Envoys
/// still reach by address.
pub fn edge_only_through(namespace: &str, also: &[&str], ports: &[u16]) -> Value {
    let mut policy = edge_only(namespace, also);
    let envoys = policy["spec"]["ingress"][0]["from"][0].take();
    if let Some(from) = policy["spec"]["ingress"][0]["from"].as_array_mut() {
        from.remove(0);
    }
    if let Some(rules) = policy["spec"]["ingress"].as_array_mut() {
        rules.insert(
            0,
            json!({
                "from": [envoys],
                "ports": ports.iter().map(|p| json!({"port": p, "protocol": "TCP"})).collect::<Vec<_>>(),
            }),
        );
    }
    policy
}

/// The port cert-manager's HTTP-01 solver answers Let's Encrypt on, and
/// the label its pods have.
const SOLVER_PORT: u16 = 8089;
const SOLVER_LABEL: (&str, &str) = ("acme.cert-manager.io/http01-solver", "true");

/// Lets the Envoys reach cert-manager's solver in a gated site's
/// namespace, where they otherwise reach the gates' doors only: it comes
/// for a minute when the site's certificate is made or renewed, and has no
/// gate.
pub fn solver_policy(namespace: &str) -> Value {
    netpol::allow(
        namespace,
        "from-the-edge-to-the-solver",
        json!({SOLVER_LABEL.0: SOLVER_LABEL.1}),
        netpol::Peers::Only(vec![netpol::pods_in(
            NAMESPACE,
            json!({OWNING_CLASS: CLASS}),
        )]),
        &[SOLVER_PORT],
    )
}

/// [`guarded`] for a namespace whose backends are gated: the Envoys reach
/// the gates' port only ([`edge_only_gated`]), and cert-manager's solver
/// while it's there ([`solver_policy`]).
pub fn guarded_gated(
    mut manifest: Value,
    cluster: &Cluster,
    namespace: &str,
    also: &[&str],
) -> Value {
    if cluster.traefik() {
        return manifest;
    }
    if let Some(items) = manifest["items"].as_array_mut() {
        items.push(netpol::deny(namespace));
        items.push(edge_only_gated(namespace, also));
        items.push(solver_policy(namespace));
    }
    manifest
}

/// [`edge_only`]'s name.
pub const EDGE_ONLY: &str = "from-the-edge";

/// A backend's namespace's policies: nothing comes in by default
/// ([`netpol::deny`], #24), but what [`edge_only`] lets in.
pub fn edge_policies(namespace: &str, also: &[&str]) -> Vec<Value> {
    vec![netpol::deny(namespace), edge_only(namespace, also)]
}

/// Adds [`edge_policies`] to the kubectl `List` `manifest` once the edge
/// is Envoy's alone: while Traefik runs, its pods and ServiceLB's reach
/// the backends from kube-system.
pub fn guarded(mut manifest: Value, cluster: &Cluster, namespace: &str, also: &[&str]) -> Value {
    if cluster.traefik() {
        return manifest;
    }
    if let Some(items) = manifest["items"].as_array_mut() {
        items.extend(edge_policies(namespace, also));
    }
    manifest
}

/// The policies of the Envoys' namespace (#24): the Envoys take anyone,
/// as the edge does; the controller takes the Envoys (xDS), the API
/// server (its webhook) and VictoriaMetrics; nothing else comes in.
pub fn own_policies() -> Vec<Value> {
    let mut items = vec![
        netpol::deny(NAMESPACE),
        netpol::allow(
            NAMESPACE,
            "within",
            json!({}),
            netpol::Peers::Only(vec![netpol::own_namespace()]),
            &[],
        ),
    ];
    items.extend(netpol::open(NAMESPACE));
    items.push(netpol::scraped(NAMESPACE, &[ADMIN_METRICS_PORT]));
    items
}

/// Where the controller and the Envoys serve their metrics.
const ADMIN_METRICS_PORT: u16 = 19001;

/// Takes `namespace/service` off ServiceLB when it is still a
/// `LoadBalancer`, so its ports are free for the Envoys' own: ServiceLB's
/// pods hold them on the nodes, and while they do the Envoys' can't start
/// there, for any port. A role moving its ports onto the edge calls it
/// before it applies its Gateway.
pub async fn release_lb(
    ctx: &Ctx,
    cluster: &Cluster,
    namespace: &str,
    service: &str,
) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args(["-n", namespace, "get", "service", service])
        .args(["-o", "jsonpath={.spec.type}"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if !found.success() || found.stdout.trim() != "LoadBalancer" {
        return Ok(Outcome::Ok);
    }
    ctx.log(&format!(
        "{namespace}/{service} leaves ServiceLB for the edge"
    ));
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    kubectl(ctx, cluster)
        .args(["-n", namespace, "delete", "service", service, "--wait"])
        .output()
        .await?;
    // None left is fine too: kubectl says so with an error.
    kubectl(ctx, cluster)
        .args(["-n", "kube-system", "wait", "--for=delete", "pod"])
        .arg("-l")
        .arg(format!("{LB_SERVICE}={service},{LB_NAMESPACE}={namespace}"))
        .arg("--timeout=180s")
        .any_code()
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// The Traefik Middleware the roles' Ingresses redirect to HTTPS with.
pub const TRAEFIK_REDIRECT: &str = "redirect-https";

/// That Middleware, in `namespace`.
pub fn traefik_redirect(namespace: &str) -> Value {
    json!({
        "apiVersion": "traefik.io/v1alpha1",
        "kind": "Middleware",
        "metadata": {"name": TRAEFIK_REDIRECT, "namespace": namespace},
        "spec": {"redirectScheme": {"scheme": "https", "permanent": true}},
    })
}

/// Adds the Ingresses Traefik serves `sites` with to the kubectl `List`
/// `manifest`, and their redirect, while Traefik runs.
pub fn with_traefik(mut manifest: Value, cluster: &Cluster, sites: &[Site]) -> Value {
    let ingresses: Vec<Value> = sites.iter().filter_map(Site::traefik_ingress).collect();
    if !cluster.traefik() || ingresses.is_empty() {
        return manifest;
    }
    if let Some(items) = manifest["items"].as_array_mut() {
        items.push(traefik_redirect(sites[0].namespace));
        items.extend(ingresses);
    }
    manifest
}

/// What a role made for Traefik, to delete once Traefik is gone.
#[derive(Debug, Clone, Default)]
pub struct Leftovers<'a> {
    pub namespace: &'a str,
    pub ingresses: &'a [&'a str],
    /// Objects of Traefik's own CRDs, as (`kind.traefik.io`, name).
    pub traefik: &'a [(&'a str, &'a str)],
    /// The Gateways that take the Ingresses' certificates over.
    pub gateways: &'a [&'a str],
}

/// Deletes what a role left for Traefik, once Traefik is gone. The Ingresses
/// go in the foreground, so the Certificates cert-manager made for them go
/// with them; then the Gateways are touched, so cert-manager makes their
/// Certificates anew, from the secrets that are still there.
pub async fn forget_traefik(ctx: &Ctx, cluster: &Cluster, left: &Leftovers<'_>) -> Result<Outcome> {
    let ns = left.namespace;
    let mut gone = Vec::new();
    let objects = left
        .ingresses
        .iter()
        .map(|i| ("ingress", *i))
        .chain(left.traefik.iter().copied());
    for (kind, name) in objects {
        // A kind whose CRD is gone has nothing left either.
        let found = kubectl(ctx, cluster)
            .args(["-n", ns, "get", kind, name, "-o", "name"])
            .any_code()
            .read_only()
            .output()
            .await?;
        if !found.success() {
            continue;
        }
        gone.push(format!("{kind}/{name}"));
        if ctx.check() {
            continue;
        }
        kubectl(ctx, cluster)
            .args(["-n", ns, "delete", kind, name])
            .args(["--cascade=foreground", "--wait", "--ignore-not-found"])
            .output()
            .await?;
    }
    if gone.is_empty() {
        return Ok(Outcome::Ok);
    }
    ctx.log(&format!(
        "removed what Traefik served in {ns}: {}",
        gone.join(", ")
    ));
    if !ctx.check() && !left.ingresses.is_empty() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        for gateway in left.gateways {
            kubectl(ctx, cluster)
                .args(["-n", ns, "annotate", "gateway", gateway, "--overwrite"])
                .arg(format!("uzcode.ai/left-traefik={stamp}"))
                .any_code()
                .output()
                .await?;
        }
    }
    Ok(Outcome::Changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(zoned: bool, traefik: bool) -> Settings {
        Settings {
            version: CHART_VERSION.into(),
            memory: MEMORY.into(),
            ingress_nodes: if zoned {
                vec!["ingress-1".into()]
            } else {
                vec![]
            },
            traefik,
            waf: Waf::Detect,
            ..Settings::default()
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

    #[test]
    fn the_controller_runs_on_the_controllers() {
        let v = settings(false, false).values();
        assert_eq!(
            v["deployment"]["pod"]["nodeSelector"][CONTROL_PLANE],
            "true"
        );
        assert_eq!(
            v["deployment"]["pod"]["tolerations"][0]["key"],
            CRITICAL_ADDONS
        );
    }

    #[test]
    fn two_controllers_on_two_nodes_with_a_budget() {
        let v = settings(false, false).values();
        assert_eq!(v["deployment"]["replicas"], 2);
        assert_eq!(v["podDisruptionBudget"]["maxUnavailable"], 1);
        let tsc = &v["deployment"]["pod"]["topologySpreadConstraints"];
        assert_eq!(tsc[0]["topologyKey"], ha::HOST_KEY);
        assert_eq!(tsc[0]["whenUnsatisfiable"], "DoNotSchedule");
        assert_eq!(
            tsc[0]["labelSelector"]["matchLabels"]["control-plane"],
            "envoy-gateway"
        );
    }

    #[test]
    fn the_envoys_run_on_gvisor_when_every_node_has_it() {
        let daemonset = |s: &Settings| {
            item(&s.manifest(), "EnvoyProxy")["spec"]["provider"]["kubernetes"]["envoyDaemonSet"]
                .clone()
        };
        assert_eq!(daemonset(&settings(true, false))["patch"], Value::Null);
        let s = Settings {
            runtime_class: Some("gvisor".into()),
            ..settings(true, false)
        };
        assert_eq!(
            daemonset(&s)["patch"],
            json!({"type": "StrategicMerge",
                   "value": {"spec": {"template": {"spec": {"runtimeClassName": "gvisor"}}}}})
        );
    }

    #[test]
    fn envoy_runs_in_the_ingress_zone_when_there_is_one() {
        let m = settings(true, false).manifest();
        let k8s = &item(&m, "EnvoyProxy")["spec"]["provider"]["kubernetes"];
        let pod = &k8s["envoyDaemonSet"]["pod"];
        assert_eq!(
            pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
                [0]["matchExpressions"][0],
            json!({"key": ZONE_LABEL, "operator": "In", "values": [ZONE_INGRESS]})
        );
        assert_eq!(pod["tolerations"][0]["key"], ZONE_TAINT_KEY);
        assert_eq!(k8s["envoyService"]["externalTrafficPolicy"], "Local");
        let lb: Value = serde_json::from_str(
            k8s["envoyService"]["annotations"][LB_TOLERATIONS]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(lb[0]["value"], ZONE_INGRESS);
        assert!(k8s["envoyService"].get("patch").is_none());
    }

    #[test]
    fn the_envoys_answer_on_the_ingress_floating_ips_themselves() {
        let mut s = settings(true, false);
        s.edge_ips = vec![
            "91.98.103.115".parse().unwrap(),
            "167.233.186.224".parse().unwrap(),
        ];
        let m = s.manifest();
        let service = &item(&m, "EnvoyProxy")["spec"]["provider"]["kubernetes"]["envoyService"];
        assert_eq!(service["patch"]["type"], "StrategicMerge");
        assert_eq!(
            service["patch"]["value"]["spec"]["externalIPs"],
            json!(["91.98.103.115", "167.233.186.224"])
        );
        assert_eq!(service["externalTrafficPolicy"], "Local");
    }

    #[test]
    fn envoy_runs_on_the_workers_without_zones() {
        let m = settings(false, false).manifest();
        let k8s = &item(&m, "EnvoyProxy")["spec"]["provider"]["kubernetes"];
        let pod = &k8s["envoyDaemonSet"]["pod"];
        assert_eq!(
            pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
                [0]["matchExpressions"][0],
            json!({"key": CONTROL_PLANE, "operator": "DoesNotExist"})
        );
        assert_eq!(pod["tolerations"], json!([]));
        assert!(
            k8s["envoyService"]["annotations"]
                .get(LB_TOLERATIONS)
                .is_none()
        );
    }

    #[test]
    fn the_envoys_service_says_the_staff_port_and_the_bastions() {
        let mut s = settings(true, false);
        s.staff_from = vec![
            "145.225.74.129".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        let m = s.manifest();
        let notes = &item(&m, "EnvoyProxy")["spec"]["provider"]["kubernetes"]["envoyService"]["annotations"];
        assert_eq!(notes[STAFF_PORT_ANNOTATION], "8443");
        assert_eq!(
            notes[STAFF_SOURCES_ANNOTATION],
            "145.225.74.129 2001:db8::1"
        );
        assert!(notes[LB_TOLERATIONS].is_string());
        // No bastion: the port still closes, to all but the cluster.
        let m = settings(false, false).manifest();
        let notes = &item(&m, "EnvoyProxy")["spec"]["provider"]["kubernetes"]["envoyService"]["annotations"];
        assert_eq!(notes[STAFF_PORT_ANNOTATION], "8443");
        assert_eq!(notes[STAFF_SOURCES_ANNOTATION], "");
    }

    #[test]
    fn every_gateway_shares_one_fleet() {
        let m = settings(false, false).manifest();
        assert_eq!(item(&m, "EnvoyProxy")["spec"]["mergeGateways"], true);
        let class = item(&m, "GatewayClass");
        assert_eq!(class["spec"]["controllerName"], CONTROLLER);
        assert_eq!(class["spec"]["parametersRef"]["name"], CLASS);
        let edge = item(&m, "Gateway");
        assert_eq!(edge["spec"]["listeners"][0]["port"], 80);
        assert_eq!(
            edge["spec"]["listeners"][0]["allowedRoutes"]["namespaces"]["from"],
            "All"
        );
        assert_eq!(
            namespace()["metadata"]["labels"][ZONE_TAINT_KEY],
            ZONE_INGRESS
        );
    }

    #[test]
    fn the_issuer_answers_where_port_80_is() {
        let with = settings(false, true).issuer();
        let solver = &with["spec"]["acme"]["solvers"][0]["http01"];
        assert_eq!(solver["ingress"]["ingressClassName"], TRAEFIK_CLASS);
        let without = settings(false, false).issuer();
        let solver = &without["spec"]["acme"]["solvers"][0]["http01"];
        assert_eq!(
            solver["gatewayHTTPRoute"]["parentRefs"][0],
            json!({"kind": "Gateway", "name": EDGE, "namespace": NAMESPACE, "sectionName": EDGE_HTTP})
        );
        // Else the namespaces that require gVisor refuse the solver, and
        // no certificate there is ever renewed.
        assert_eq!(
            solver["gatewayHTTPRoute"]["podTemplate"]["metadata"]["labels"],
            super::super::sandbox::exempt()
        );
    }

    #[test]
    fn the_envoys_reach_the_solver_and_nothing_else_beside_the_gates() {
        let p = solver_policy("iam");
        assert_eq!(
            p["spec"]["podSelector"]["matchLabels"],
            json!({"acme.cert-manager.io/http01-solver": "true"})
        );
        let rules = p["spec"]["ingress"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0]["ports"],
            json!([{"port": 8089, "protocol": "TCP"}])
        );
        assert_eq!(rules[0]["from"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn every_gateway_holds_its_connections_to_a_limit() {
        let limits = |objects: &[Value]| -> Vec<Value> {
            objects
                .iter()
                .filter(|o| o["kind"] == "ClientTrafficPolicy")
                .cloned()
                .collect()
        };
        // Port 53: only its TCP listener has connections to count.
        let ports = [
            Port {
                name: "dns",
                port: 53,
                to: 53,
                udp: true,
            },
            Port {
                name: "dns-tcp",
                port: 53,
                to: 53,
                udp: false,
            },
        ];
        let dns = Passthrough {
            namespace: "dns",
            name: "dns",
            service: "dns",
            ports: &ports,
            proxy_protocol: false,
        };
        let found = limits(&dns.objects());
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0]["spec"]["targetRefs"],
            json!([{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "dns", "sectionName": "dns-tcp"}])
        );
        let udp_only = Passthrough {
            ports: &ports[..1],
            ..dns
        };
        assert!(limits(&udp_only.objects()).is_empty());
        // Its UDP listener reads with GRO, which gVisor takes (#30); the
        // TCP one is left alone.
        let gro: Vec<Value> = dns
            .objects()
            .into_iter()
            .filter(|o| o["kind"] == "EnvoyPatchPolicy")
            .collect();
        assert_eq!(gro.len(), 1);
        assert_eq!(gro[0]["metadata"]["name"], "dns-dns-udp-gro");
        assert_eq!(gro[0]["metadata"]["namespace"], NAMESPACE);
        assert_eq!(gro[0]["spec"]["targetRef"]["kind"], "GatewayClass");
        assert_eq!(gro[0]["spec"]["targetRef"]["name"], CLASS);
        let patches = gro[0]["spec"]["jsonPatches"].as_array().unwrap();
        assert_eq!(patches.len(), 1);
        assert_eq!(patches[0]["name"], "dns/dns/dns");
        assert_eq!(
            patches[0]["operation"]["value"]["downstream_socket_config"]["prefer_gro"],
            true
        );
        let tcp_only = Passthrough {
            ports: &ports[1..],
            ..dns
        };
        assert!(
            tcp_only
                .objects()
                .iter()
                .all(|o| o["kind"] != "EnvoyPatchPolicy")
        );
        assert_eq!(
            settings(true, false).values()["config"]["envoyGateway"]["extensionApis"]["enableEnvoyPatchPolicy"],
            true
        );
        // Port 80, the edge's own.
        let manifest = settings(true, false).manifest();
        let edge = item(&manifest, "ClientTrafficPolicy");
        assert_eq!(edge["metadata"]["name"], connection_limit_name(EDGE));
        assert_eq!(edge["spec"]["targetRefs"][0]["name"], EDGE);
    }

    #[test]
    fn a_site_is_a_gateway_a_route_and_a_redirect() {
        let site = Site {
            namespace: "rustfs",
            name: "rustfs",
            host: "s3.example.com",
            tls_secret: "rustfs-tls",
            service: "rustfs",
            port: 9000,
            also: &[],
            moved: &[],
            exposure: Exposure::Public,
        };
        let objects = site.objects();
        assert_eq!(objects.len(), 4);
        let limit = &objects[3];
        assert_eq!(limit["kind"], "ClientTrafficPolicy");
        assert_eq!(limit["metadata"]["name"], "rustfs-connections");
        assert_eq!(limit["spec"]["targetRefs"][0]["name"], "rustfs");
        assert!(limit["spec"]["targetRefs"][0].get("sectionName").is_none());
        assert_eq!(
            limit["spec"]["connection"]["connectionLimit"]["value"],
            CONNECTION_LIMIT
        );
        let gateway = &objects[0];
        assert_eq!(
            gateway["metadata"]["annotations"]["cert-manager.io/cluster-issuer"],
            ISSUER
        );
        let listener = &gateway["spec"]["listeners"][0];
        assert_eq!(listener["hostname"], "s3.example.com");
        assert_eq!(listener["tls"]["certificateRefs"][0]["name"], "rustfs-tls");
        let route = &objects[1];
        assert_eq!(
            route["spec"]["rules"][0]["backendRefs"][0],
            json!({"name": "rustfs", "port": 9000})
        );
        assert_eq!(route["spec"]["rules"][0]["timeouts"]["request"], "0s");
        let filter = &route["spec"]["rules"][0]["filters"][0];
        assert_eq!(filter["type"], "ResponseHeaderModifier");
        assert_eq!(
            filter["responseHeaderModifier"]["set"][0],
            json!({"name": "Strict-Transport-Security", "value": "max-age=31536000"})
        );
        let redirect = &objects[2];
        assert_eq!(redirect["spec"]["parentRefs"][0]["name"], EDGE);
        assert_eq!(redirect["spec"]["parentRefs"][0]["namespace"], NAMESPACE);
        assert_eq!(
            redirect["spec"]["rules"][0]["filters"][0]["requestRedirect"]["scheme"],
            "https"
        );
        let ingress = site.traefik_ingress().unwrap();
        assert_eq!(ingress["spec"]["tls"][0]["secretName"], "rustfs-tls");
        assert_eq!(ingress["spec"]["ingressClassName"], TRAEFIK_CLASS);
    }

    #[test]
    fn a_site_serves_its_other_names_and_sends_the_old_ones_on() {
        let also = ["api.old.example".to_string()];
        let moved = ["old.example".to_string()];
        let site = Site {
            namespace: "console",
            name: "console",
            host: "new.example",
            tls_secret: "console-tls",
            service: "console",
            port: 3000,
            also: &also,
            moved: &moved,
            exposure: Exposure::Public,
        };
        let objects = site.objects();
        let listeners = &objects[0]["spec"]["listeners"];
        assert_eq!(listeners[1]["name"], "https-api-old-example");
        assert_eq!(listeners[1]["hostname"], "api.old.example");
        assert_eq!(
            listeners[1]["tls"]["certificateRefs"][0]["name"],
            "console-tls-api-old-example"
        );
        assert_eq!(listeners[2]["hostname"], "old.example");
        let route = &objects[1];
        assert_eq!(
            route["spec"]["hostnames"],
            json!(["new.example", "api.old.example"])
        );
        assert_eq!(
            route["spec"]["parentRefs"][1]["sectionName"],
            "https-api-old-example"
        );
        assert_eq!(
            objects[2]["spec"]["hostnames"],
            json!(["new.example", "api.old.example"])
        );
        let moved = &objects[3];
        assert_eq!(moved["metadata"]["name"], "console-moved");
        assert_eq!(moved["spec"]["hostnames"], json!(["old.example"]));
        assert_eq!(
            moved["spec"]["parentRefs"][0]["sectionName"],
            "https-old-example"
        );
        assert_eq!(moved["spec"]["parentRefs"][1]["sectionName"], EDGE_HTTP);
        let to = &moved["spec"]["rules"][0]["filters"][0]["requestRedirect"];
        assert_eq!(to["hostname"], "new.example");
        assert_eq!(to["statusCode"], 301);
    }

    /// What every role puts on the edge, one object a line: its site's
    /// objects, and what Traefik serves it with while it runs.
    fn todays_sites() -> String {
        use crate::kube::roles::{
            clusterlean, console, forgejo, iam, mail, registry, rustfs, vaultwarden,
        };
        let bastions: Vec<IpAddr> = vec![
            "198.51.100.7".parse().unwrap(),
            "2001:db8::7".parse().unwrap(),
        ];
        let clusterlean = clusterlean::Settings {
            host: Some("company.example".into()),
            moved: vec!["www.company.example".into()],
            ..Default::default()
        };
        let console = console::Settings {
            host: Some("app.example".into()),
            old_hosts: vec!["app.old.example".into()],
            old_api_hosts: vec!["api.app.old.example".into()],
            staff_from: bastions.clone(),
            ..Default::default()
        };
        let forgejo = forgejo::Settings {
            host: Some("git.example".into()),
            old_hosts: vec!["git.old.example".into()],
            ..Default::default()
        };
        let iam = iam::Settings {
            host: Some("id.example".into()),
            staff_from: bastions,
            ..Default::default()
        };
        let mail = mail::Settings {
            host: Some("mail.example".into()),
            edge: true,
            ..Default::default()
        };
        let registry = registry::Settings {
            host: Some("registry.example".into()),
            ..Default::default()
        };
        let rustfs = rustfs::Settings {
            host: Some("s3.example".into()),
            ..Default::default()
        };
        let vaultwarden = vaultwarden::Settings {
            host: Some("vault.example".into()),
            ..Default::default()
        };
        let traefik = Cluster {
            ingress_classes: vec![TRAEFIK_CLASS.into()],
            ..Cluster::default()
        };
        let [app, api] = console.sites("api.app.example");
        let mut lines = Vec::new();
        for site in [
            clusterlean.site(),
            app,
            api,
            forgejo.site(),
            iam.site(),
            mail.site(),
            registry.site(),
            rustfs.site(),
            vaultwarden.site(),
        ] {
            lines.extend(site.objects());
            let ingress = with_traefik(json!({"items": []}), &traefik, &[site]);
            lines.extend(ingress["items"].as_array().unwrap().iter().cloned());
            lines.push(json!(site.certificates()));
        }
        lines.push(settings(true, false).issuer());
        lines.push(settings(true, true).issuer());
        lines.iter().map(|o| format!("{o}\n")).collect()
    }

    #[test]
    fn todays_sites_are_rendered_byte_for_byte_as_they_were() {
        // Made by the code from before a site had an exposure (WP-38). A
        // change that's meant to change it: UPDATE_SITES=1 cargo test.
        let today = todays_sites();
        if std::env::var_os("UPDATE_SITES").is_some() {
            let file = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/kube/roles/envoy_gateway_sites.jsonl"
            );
            std::fs::write(file, &today).unwrap();
        }
        let before = include_str!("envoy_gateway_sites.jsonl");
        for (was, is) in before.lines().zip(today.lines()) {
            assert_eq!(was, is);
        }
        assert_eq!(before, today);
    }

    #[test]
    fn staff_paths_are_a_404_on_the_internet_and_served_to_the_bastions() {
        let also = ["api.old.example".to_string()];
        let bastion: IpAddr = "198.51.100.7".parse().unwrap();
        let site = Site {
            namespace: "console",
            name: "api",
            host: "api.example",
            tls_secret: "api-tls",
            service: "api",
            port: 8000,
            also: &also,
            moved: &[],
            exposure: Exposure::Staff(Staff {
                paths: &[StaffPath::Exact("/servers/sync")],
                from: std::slice::from_ref(&bastion),
            }),
        };
        let objects = site.objects();
        let named = |kind: &str, name: &str| {
            objects
                .iter()
                .find(|o| o["kind"] == kind && o["metadata"]["name"] == name)
                .unwrap_or_else(|| panic!("no {kind} {name}"))
                .clone()
        };
        // The staff listener: the same name and certificate, its own port.
        let listeners = named("Gateway", "api")["spec"]["listeners"].clone();
        let staff = listeners
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["name"] == STAFF_LISTENER)
            .unwrap()
            .clone();
        assert_eq!(staff["port"], STAFF_PORT);
        assert_eq!(staff["hostname"], "api.example");
        assert_eq!(staff["tls"]["certificateRefs"][0]["name"], "api-tls");
        // On the public names, Envoy answers the path itself, with a 404.
        let public = named("HTTPRoute", "api");
        let hidden = &public["spec"]["rules"][1];
        assert_eq!(
            hidden["matches"][0]["path"],
            json!({"type": "Exact", "value": "/servers/sync"})
        );
        assert!(hidden.get("backendRefs").is_none());
        assert_eq!(
            hidden["filters"][0]["extensionRef"]["name"],
            "api-staff-hidden"
        );
        assert_eq!(
            public["spec"]["hostnames"],
            json!(["api.example", "api.old.example"])
        );
        let filter = named("HTTPRouteFilter", "api-staff-hidden");
        assert_eq!(filter["spec"]["directResponse"]["statusCode"], 404);
        assert_eq!(
            filter["spec"]["directResponse"]["body"]["inline"],
            NOT_FOUND
        );
        // On the staff listener, only the path, to the app.
        let served = named("HTTPRoute", "api-staff");
        assert_eq!(
            served["spec"]["parentRefs"],
            json!([{"name": "api", "sectionName": STAFF_LISTENER}])
        );
        assert_eq!(
            served["spec"]["rules"][0]["backendRefs"][0],
            json!({"name": "api", "port": 8000})
        );
        assert_eq!(served["spec"]["rules"].as_array().unwrap().len(), 1);
        // And only for the bastions.
        let policy = named("SecurityPolicy", "api-staff");
        assert_eq!(policy["spec"]["targetRefs"][0]["kind"], "HTTPRoute");
        assert_eq!(policy["spec"]["targetRefs"][0]["name"], "api-staff");
        let authz = &policy["spec"]["authorization"];
        assert_eq!(authz["defaultAction"], "Deny");
        assert_eq!(
            authz["rules"][0]["principal"]["clientCIDRs"],
            json!(["198.51.100.7/32"])
        );
        // Without a bastion, nobody.
        let none = Site {
            exposure: Exposure::Staff(Staff {
                paths: &[StaffPath::Prefix("/iam")],
                from: &[],
            }),
            ..site
        };
        let objects = none.objects();
        let policy = objects
            .iter()
            .find(|o| o["kind"] == "SecurityPolicy")
            .unwrap();
        assert_eq!(policy["spec"]["authorization"]["rules"], json!([]));
        assert_eq!(policy["spec"]["authorization"]["defaultAction"], "Deny");
    }

    /// An internal site with another name and an old one.
    fn internal_site<'a>(also: &'a [String], moved: &'a [String], who: Internal<'a>) -> Site<'a> {
        Site {
            namespace: "obs",
            name: "obs",
            host: "obs.example",
            tls_secret: "obs-tls",
            service: "obs",
            port: 3000,
            also,
            moved,
            exposure: Exposure::Internal(who),
        }
    }

    const NOBODY: Internal<'static> = Internal {
        bastions: &[],
        workspaces: &[],
    };

    #[test]
    fn an_internal_site_has_nothing_on_the_public_ports() {
        let also = ["metrics.example".to_string()];
        let moved = ["old.example".to_string()];
        let site = internal_site(&also, &moved, NOBODY);
        let objects = site.objects();
        let gateways: Vec<&Value> = objects.iter().filter(|o| o["kind"] == "Gateway").collect();
        assert_eq!(gateways.len(), 1);
        let listeners = gateways[0]["spec"]["listeners"].as_array().unwrap();
        let hosts: Vec<&Value> = listeners.iter().map(|l| &l["hostname"]).collect();
        assert_eq!(hosts, ["obs.example", "metrics.example", "old.example"]);
        for l in listeners {
            assert_eq!(l["port"], INTERNAL_PORT);
            assert_eq!(l["protocol"], "HTTPS");
        }
        assert!(![80, 443, STAFF_PORT].contains(&INTERNAL_PORT));
        // Every route is on its own Gateway: none on the edge's port 80, so
        // no redirect from there either.
        let routes: Vec<&Value> = objects
            .iter()
            .filter(|o| o["kind"] == "HTTPRoute")
            .collect();
        let names: Vec<&Value> = routes.iter().map(|r| &r["metadata"]["name"]).collect();
        assert_eq!(names, ["obs", "obs-moved"]);
        for route in routes {
            for parent in route["spec"]["parentRefs"].as_array().unwrap() {
                assert_eq!(parent["name"], "obs");
                assert!(parent.get("namespace").is_none());
                assert!(listeners.iter().any(|l| l["name"] == parent["sectionName"]));
            }
        }
        // Nor through Traefik, while it runs.
        assert!(site.traefik_ingress().is_none());
        let traefik = Cluster {
            ingress_classes: vec![TRAEFIK_CLASS.into()],
            ..Cluster::default()
        };
        let list = json!({"items": []});
        assert_eq!(with_traefik(list.clone(), &traefik, &[site]), list);
    }

    #[test]
    fn an_internal_site_gets_its_certificate_by_dns_01() {
        let objects = internal_site(&[], &[], NOBODY).objects();
        let gateway = objects.iter().find(|o| o["kind"] == "Gateway").unwrap();
        let mut s = settings(true, false);
        assert!(s.dns_issuer().is_none());
        let solver = json!({"rfc2136": {"nameserver": "192.0.2.53"}});
        s.dns01 = Some(parse_dns01(solver.clone()).unwrap());
        let issuer = s.dns_issuer().unwrap();
        assert_eq!(
            gateway["metadata"]["annotations"]["cert-manager.io/cluster-issuer"],
            issuer["metadata"]["name"]
        );
        // DNS-01 and no other way.
        assert_eq!(
            issuer["spec"]["acme"]["solvers"],
            json!([{"dns01": solver}])
        );
        // The public sites' issuer is another one, with a key of its own.
        assert_ne!(issuer["metadata"]["name"], s.issuer()["metadata"]["name"]);
        assert_ne!(
            issuer["spec"]["acme"]["privateKeySecretRef"],
            s.issuer()["spec"]["acme"]["privateKeySecretRef"]
        );
        for wrong in [json!({}), json!("cloudflare"), json!(true)] {
            assert!(parse_dns01(wrong).is_err());
        }
    }

    #[test]
    fn an_internal_site_takes_the_bastions_and_the_workspaces_and_no_one_else() {
        let bastions: [IpAddr; 2] = [
            "198.51.100.7".parse().unwrap(),
            "2001:db8::7".parse().unwrap(),
        ];
        let workspaces = ["10.42.7.0/24".to_string()];
        let policy = |who| {
            let objects = internal_site(&[], &[], who).objects();
            // Before the routes it guards.
            assert_eq!(objects[0]["kind"], "SecurityPolicy");
            let policies = objects.iter().filter(|o| o["kind"] == "SecurityPolicy");
            assert_eq!(policies.count(), 1);
            objects[0].clone()
        };
        let both = policy(Internal {
            bastions: &bastions,
            workspaces: &workspaces,
        });
        // The whole Gateway, so every route of it.
        assert_eq!(both["metadata"]["namespace"], "obs");
        assert_eq!(both["spec"]["targetRefs"], gateway_target("obs"));
        assert_eq!(
            both["spec"]["authorization"],
            json!({"defaultAction": "Deny", "rules": [
                {"name": "bastions", "action": "Allow",
                 "principal": {"clientCIDRs": ["198.51.100.7/32", "2001:db8::7/128"]}},
                {"name": "workspaces", "action": "Allow",
                 "principal": {"clientCIDRs": ["10.42.7.0/24"]}},
            ]})
        );
        // Without a bastion or a workspace zone, nobody.
        assert_eq!(
            policy(NOBODY)["spec"]["authorization"],
            json!({"defaultAction": "Deny", "rules": []})
        );
    }

    #[test]
    fn the_gateway_api_crds_stay_when_the_cluster_has_them() {
        let all = "\
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: envoyproxies.gateway.envoyproxy.io}
spec: {group: gateway.envoyproxy.io}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: gateways.gateway.networking.k8s.io}
spec: {group: gateway.networking.k8s.io}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: tcproutes.gateway.networking.k8s.io}
spec: {group: gateway.networking.k8s.io}
";
        let existing: BTreeSet<String> = [
            "envoyproxies.gateway.envoyproxy.io",
            "gateways.gateway.networking.k8s.io",
        ]
        .map(String::from)
        .into();
        let names: Vec<String> = wanted_crds(all, &existing)
            .unwrap()
            .iter()
            .map(|c| c["metadata"]["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            names,
            [
                "envoyproxies.gateway.envoyproxy.io",
                "tcproutes.gateway.networking.k8s.io"
            ]
        );
    }

    #[test]
    fn an_envoy_with_an_api_token_is_a_problem() {
        let pod = |automount: bool, audience: &str| {
            json!({"metadata": {"name": "envoy"}, "spec": {
                "automountServiceAccountToken": automount,
                "volumes": [{"name": "sa-token", "projected": {"sources": [
                    {"serviceAccountToken": {"audience": audience, "path": "sa-token"}}
                ]}}],
            }})
        };
        let ok = "envoy-gateway.envoy-gateway-system.svc.cluster.local";
        assert!(token_problems(&pod(false, ok)).is_empty());
        assert_eq!(token_problems(&pod(true, ok)).len(), 1);
        assert_eq!(token_problems(&pod(false, API_AUDIENCES[0])).len(), 1);
        assert_eq!(token_problems(&pod(false, "")).len(), 1);
    }

    #[test]
    fn a_client_cant_name_its_own_address() {
        let p = client_address("mail", "stalwart");
        assert_eq!(p["kind"], "ClientTrafficPolicy");
        assert_eq!(p["metadata"]["name"], "stalwart-client-address");
        assert_eq!(p["metadata"]["namespace"], "mail");
        assert_eq!(
            p["spec"]["targetRefs"],
            json!([{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "stalwart"}])
        );
        assert_eq!(
            p["spec"]["headers"]["earlyRequestHeaders"],
            json!({"remove": ["X-Forwarded-For", "Forwarded"]})
        );
        // Envoy appends, so nothing else may decide where it appends.
        assert!(p["spec"].get("clientIPDetection").is_none());
    }

    #[test]
    fn tells_whether_a_policy_was_accepted() {
        let ancestor = |status: &str, message: &str| {
            json!({"ancestorRef": {"name": "stalwart"}, "conditions": [
                {"type": "Accepted", "status": status, "message": message}
            ]})
        };
        let policy = |a: Vec<Value>| json!({"status": {"ancestors": a}});
        let ok = ancestor("True", "Policy has been accepted.");
        assert_eq!(policy_refused(&policy(vec![ok.clone()])), None);
        assert_eq!(
            policy_refused(&policy(vec![ok, ancestor("False", "conflicts")])).as_deref(),
            Some("conflicts")
        );
        assert_eq!(policy_refused(&json!({})).as_deref(), Some("no status yet"));
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn the_waf_is_coraza_pinned_by_digest_and_never_skipped() {
        let s = settings(false, false);
        let p = s.waf_policy("shop", Waf::Detect, &names(&["api", "console"]));
        assert_eq!(p["metadata"]["name"], "waf");
        assert_eq!(p["metadata"]["namespace"], "shop");
        assert_eq!(p["metadata"]["labels"][WAF_LABEL], "detect");
        assert_eq!(
            p["spec"]["targetRefs"],
            json!([
                {"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "api"},
                {"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "console"},
            ])
        );
        let wasm = &p["spec"]["wasm"][0];
        assert_eq!(wasm["failOpen"], false);
        // The module on the Envoys' own disk, never one the controller
        // fetches.
        assert_eq!(wasm["name"], CORAZA_MODULE);
        assert!(wasm.get("code").is_none());
        assert_eq!(
            wasm["config"]["directives_map"]["default"],
            json!([
                "Include @recommended-conf",
                "SecRuleEngine DetectionOnly",
                "SecResponseBodyAccess Off",
                "Include @crs-setup-conf",
                "Include @owasp_crs/*.conf",
            ])
        );
        assert_eq!(wasm["config"]["default_directives"], "default");

        let block = s.waf_policy("console", Waf::Block, &names(&["api"]));
        assert_eq!(block["metadata"]["name"], "waf-block");
        assert_eq!(
            block["spec"]["wasm"][0]["config"]["directives_map"]["default"][1],
            "SecRuleEngine On"
        );
    }

    #[test]
    fn one_policy_per_namespace_and_mode() {
        let mut s = settings(false, false);
        s.waf = Waf::Block;
        s.waf_sites = [
            ("forgejo".to_string(), Waf::Detect),
            ("rustfs".to_string(), Waf::Off),
            ("console/api".to_string(), Waf::Off),
            ("api".to_string(), Waf::Detect),
        ]
        .into();
        let gateways: Vec<(String, String)> = [
            ("console", "console"),
            ("console", "admin"),
            ("console", "api"),
            ("forgejo", "forgejo"),
            ("rustfs", "rustfs"),
            ("other", "api"),
            ("other", "web"),
        ]
        .iter()
        .map(|(ns, n)| (ns.to_string(), n.to_string()))
        .collect();
        let groups = s.waf_groups(&gateways);
        let want: BTreeMap<(String, Waf), Vec<String>> = [
            (
                ("console".to_string(), Waf::Block),
                names(&["console", "admin"]),
            ),
            (("forgejo".to_string(), Waf::Detect), names(&["forgejo"])),
            (("other".to_string(), Waf::Detect), names(&["api"])),
            (("other".to_string(), Waf::Block), names(&["web"])),
        ]
        .into();
        // rustfs is off, and namespace/name wins over the name alone.
        assert_eq!(groups, want);
        assert!(s.waf_used());
        s.waf = Waf::Off;
        s.waf_sites.clear();
        assert!(!s.waf_used());
        assert!(s.waf_groups(&gateways).is_empty());
    }

    fn gateway_target(name: &str) -> Value {
        json!([{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": name}])
    }

    #[test]
    fn every_https_gateway_holds_each_address_to_a_rate_limit() {
        let mut s = settings(false, false);
        s.waf = Waf::Block;
        s.waf_sites = [("rustfs".to_string(), Waf::Off)].into();
        s.rate_limit = Some(RATE_LIMIT);
        let list = json!({"items": [
            {"metadata": {"namespace": "console", "name": "console"},
             "spec": {"gatewayClassName": CLASS, "listeners": [{"protocol": "HTTPS"}]}},
            {"metadata": {"namespace": "rustfs", "name": "rustfs"},
             "spec": {"gatewayClassName": CLASS, "listeners": [{"protocol": "HTTPS"}]}},
            {"metadata": {"namespace": NAMESPACE, "name": EDGE},
             "spec": {"gatewayClassName": CLASS, "listeners": [{"protocol": "HTTP"}]}},
        ]});
        let gateways = https_gateways(&list);
        assert_eq!(gateways.len(), 2);
        for (ns, name) in &gateways {
            let p = s.traffic_policy(ns, name).unwrap();
            assert_eq!(p["kind"], "BackendTrafficPolicy");
            assert_eq!(p["metadata"]["namespace"], ns.as_str());
            assert_eq!(p["metadata"]["name"], format!("{name}-requests"));
            assert_eq!(p["metadata"]["labels"][TRAFFIC_LABEL], "gateway");
            // The Gateway alone: a route with a policy of its own keeps it.
            assert_eq!(p["spec"]["targetRefs"], gateway_target(name));
            assert_eq!(
                p["spec"]["rateLimit"]["local"]["rules"],
                json!([
                    {"clientSelectors": [{"sourceCIDR": {"type": "Distinct", "value": "0.0.0.0/0"}}],
                     "limit": {"requests": RATE_LIMIT, "unit": "Minute"}},
                    {"clientSelectors": [{"sourceCIDR": {"type": "Distinct", "value": "::/0"}}],
                     "limit": {"requests": RATE_LIMIT, "unit": "Minute"}},
                ])
            );
        }
        // One policy holds the WAF's buffer and the limit, and a Gateway
        // without the WAF keeps the limit.
        let console = s.traffic_policy("console", "console").unwrap();
        assert_eq!(
            console["spec"]["requestBuffer"],
            json!({"limit": WAF_BUFFER, "mode": "LimitOnly"})
        );
        let rustfs = s.traffic_policy("rustfs", "rustfs").unwrap();
        assert!(rustfs["spec"].get("requestBuffer").is_none());
        assert!(rustfs["spec"]["rateLimit"].is_object());
    }

    #[test]
    fn a_gateway_may_have_a_rate_limit_of_its_own_or_none() {
        let mut s = settings(false, false);
        s.waf = Waf::Block;
        s.waf_sites = [("rustfs".to_string(), Waf::Off)].into();
        s.rate_limit = Some(RATE_LIMIT);
        s.rate_limits = [
            ("registry/registry".to_string(), Some(6000)),
            ("registry".to_string(), Some(5)),
            ("console".to_string(), None),
            ("rustfs".to_string(), None),
        ]
        .into();
        let requests =
            |p: &Value| p["spec"]["rateLimit"]["local"]["rules"][0]["limit"]["requests"].clone();
        // namespace/name wins over the name alone.
        assert_eq!(s.rate_limit_for("registry", "registry"), Some(6000));
        assert_eq!(
            requests(&s.traffic_policy("registry", "registry").unwrap()),
            6000
        );
        assert_eq!(s.rate_limit_for("other", "registry"), Some(5));
        assert_eq!(s.rate_limit_for("iam", "iam"), Some(RATE_LIMIT));
        // Off: the WAF's buffer alone, or no policy with the WAF off too.
        let console = s.traffic_policy("console", "console").unwrap();
        assert!(console["spec"].get("rateLimit").is_none());
        assert!(console["spec"]["requestBuffer"].is_object());
        assert_eq!(s.traffic_policy("rustfs", "rustfs"), None);
        s.rate_limit = None;
        assert!(
            s.traffic_policy("iam", "iam").unwrap()["spec"]
                .get("rateLimit")
                .is_none()
        );
    }

    #[test]
    fn the_rate_limit_reads_a_number_or_off() {
        assert_eq!(parse_rate_limit(&json!(600)).unwrap(), Some(600));
        assert_eq!(parse_rate_limit(&json!("1200")).unwrap(), Some(1200));
        assert_eq!(parse_rate_limit(&json!("off")).unwrap(), None);
        assert_eq!(parse_rate_limit(&json!(false)).unwrap(), None);
        assert_eq!(parse_rate_limit(&json!(0)).unwrap(), None);
        assert!(parse_rate_limit(&json!("lots")).is_err());
        assert!(parse_rate_limit(&json!(-1)).is_err());
        assert!(parse_rate_limit(&json!(true)).is_err());
    }

    #[test]
    fn the_waf_waits_for_envoys_with_the_memory_for_it() {
        assert_eq!(mebibytes("512Mi"), Some(512));
        assert_eq!(mebibytes("3Gi"), Some(3072));
        assert_eq!(mebibytes("1.5Gi"), Some(1536));
        assert_eq!(mebibytes("1G"), Some(953));
        assert_eq!(mebibytes("1048576"), Some(1));
        assert_eq!(mebibytes("lots"), None);
        // core: 7 namespaces with sites behind the WAF, and Forgejo's,
        // fit in 3Gi.
        assert!(waf_memory_mib(8) <= 3072);
        assert!(waf_memory_mib(2) > 512);

        let image = settings(false, false).waf_image();
        let pod = |name: &str, limit: &str, ready: &str| envoy_pod(name, limit, ready, &image);
        let pods = |items: Vec<Value>| json!({"items": items});
        let short = |items: Vec<Value>, need: u64| envoys_short(&pods(items), need, &image);
        assert!(short(vec![pod("a", "3Gi", "True"), pod("b", "3Gi", "True")], 2944).is_empty());
        assert_eq!(
            short(
                vec![pod("a", "3Gi", "True"), pod("b", "512Mi", "True")],
                2944
            ),
            ["b has 512Mi"]
        );
        assert_eq!(
            short(vec![pod("a", "3Gi", "False")], 2944),
            ["a is not ready"]
        );
        assert_eq!(short(vec![], 640), ["no Envoy runs"]);
        // An Envoy from before the EnvoyProxy mounted the module would
        // answer 500 once the policies name it.
        let old = envoy_pod("old", "3Gi", "True", "ghcr.io/other@sha256:00");
        assert_eq!(
            short(vec![pod("a", "3Gi", "True"), old], 2944),
            ["old has no Coraza module mounted"]
        );
    }

    /// An Envoy pod with `limit`, Ready `ready`, mounting the module of
    /// `image`.
    fn envoy_pod(name: &str, limit: &str, ready: &str, image: &str) -> Value {
        json!({
            "metadata": {"name": name},
            "spec": {
                "nodeName": "ingress-1",
                "containers": [
                    {"name": "envoy", "resources": {"limits": {"memory": limit}},
                     "volumeMounts": [{"name": CORAZA_MODULE, "mountPath": CORAZA_DIR, "readOnly": true}]},
                    {"name": "shutdown-manager"},
                ],
                "volumes": [{"name": CORAZA_MODULE, "image": {"reference": image}}],
            },
            "status": {"conditions": [{"type": "Ready", "status": ready}]},
        })
    }

    #[test]
    fn the_envoys_carry_the_module_themselves() {
        let s = settings(true, false);
        let m = s.manifest();
        let spec = &item(&m, "EnvoyProxy")["spec"];
        assert_eq!(
            spec["wasmModules"],
            json!([{"name": CORAZA_MODULE, "source": {"type": "Local", "local": {
                "path": "/var/lib/uzcode/coraza/plugin.wasm"}}}])
        );
        let ds = &spec["provider"]["kubernetes"]["envoyDaemonSet"];
        assert_eq!(
            ds["pod"]["volumes"][0]["image"],
            json!({
                "reference": format!("ghcr.io/corazawaf/coraza-proxy-wasm@sha256:{CORAZA_DIGEST}"),
                "pullPolicy": "IfNotPresent",
            })
        );
        assert_eq!(ds["container"]["volumeMounts"][0]["mountPath"], CORAZA_DIR);
        assert_eq!(ds["container"]["volumeMounts"][0]["readOnly"], true);
        // The resources are still there next to the mount.
        assert_eq!(ds["container"]["resources"]["limits"]["memory"], s.memory);
        // A node's old Envoy serves until its new one is ready.
        assert_eq!(
            ds["strategy"]["rollingUpdate"],
            json!({"maxSurge": 1, "maxUnavailable": 0})
        );
        let pod = envoy_pod("a", "3Gi", "True", &s.waf_image());
        assert!(mounts_module(&pod, &s.waf_image()));

        let off = Settings {
            waf: Waf::Off,
            ..settings(true, false)
        };
        let m = off.manifest();
        let spec = &item(&m, "EnvoyProxy")["spec"];
        assert!(spec.get("wasmModules").is_none());
        let ds = &spec["provider"]["kubernetes"]["envoyDaemonSet"];
        assert!(ds["pod"].get("volumes").is_none());
        assert!(ds["strategy"].is_object());
    }

    #[test]
    fn says_when_an_envoy_cant_pull_the_module() {
        let image = settings(false, false).waf_image();
        let mut stuck = envoy_pod("new", "3Gi", "False", &image);
        stuck["status"]["containerStatuses"] = json!([{"name": "envoy", "state": {"waiting": {
            "reason": "ImagePullBackOff",
            "message": "Back-off pulling image \"ghcr.io/corazawaf/coraza-proxy-wasm@sha256:65d6\"",
        }}}]);
        let starting = envoy_pod("starting", "3Gi", "False", &image);
        let warned = envoy_pod("warned", "3Gi", "False", &image);
        let fine = envoy_pod("fine", "3Gi", "True", &image);
        let old = envoy_pod("old", "3Gi", "False", "ghcr.io/other@sha256:00");
        let pods = json!({"items": [stuck, starting, warned, fine, old]});
        let events = json!({"items": [
            {"involvedObject": {"name": "warned"},
             "message": "Failed to pull image \"ghcr.io/corazawaf/coraza-proxy-wasm@sha256:65d6\": i/o timeout"},
            {"involvedObject": {"name": "fine"},
             "message": "Failed to pull image \"ghcr.io/corazawaf/coraza-proxy-wasm@sha256:65d6\": old news"},
            {"involvedObject": {"name": "starting"}, "message": "Readiness probe failed"},
        ]});
        let problems = module_problems(&pods, &events, &image);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].starts_with("new on ingress-1: ImagePullBackOff"));
        assert!(problems[1].starts_with("warned on ingress-1: Failed to pull"));
    }

    #[test]
    fn a_namespace_brings_its_own_directives_before_the_rules() {
        let mut s = settings(false, false);
        s.waf_directives = [(
            "clusterlean".to_string(),
            vec!["SecRuleRemoveById 920420".to_string()],
        )]
        .into();
        let directives = |ns: &str| {
            s.waf_policy(ns, Waf::Block, &names(&["web"]))["spec"]["wasm"][0]["config"]
                ["directives_map"]["default"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d.as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };
        let console = directives("console");
        let heartbeat = console
            .iter()
            .position(|d| d.contains("/hosts/heartbeat"))
            .unwrap();
        let crs = console
            .iter()
            .position(|d| d == "Include @owasp_crs/*.conf")
            .unwrap();
        let setup = console
            .iter()
            .position(|d| d == "Include @crs-setup-conf")
            .unwrap();
        assert!(setup < heartbeat && heartbeat < crs);
        assert!(console[heartbeat].contains("ctl:requestBodyAccess=Off"));
        let work = console
            .iter()
            .position(|d| d.contains("^/work(/|$)"))
            .unwrap();
        assert!(setup < work && work < crs);
        assert!(console[work].contains("ctl:requestBodyAccess=Off"));
        // Only on the API's names: the rule before it, which it's chained to.
        assert!(console[work - 1].contains(r#"REQUEST_HEADERS:Host "@rx (?i)^api\.""#));
        assert!(console[work - 1].ends_with(r#",chain""#));
        let mail = directives("mail");
        let jmap = mail.iter().position(|d| d.contains("/jmap")).unwrap();
        assert!(
            jmap < mail
                .iter()
                .position(|d| d == "Include @owasp_crs/*.conf")
                .unwrap()
        );
        assert!(
            mail.iter()
                .any(|d| d.contains("/dav/") && d.contains("911100"))
        );
        let forgejo = directives("forgejo");
        assert!(forgejo.iter().any(|d| d.contains("git-receive-pack")));
        let clusterlean = directives("clusterlean");
        assert_eq!(
            clusterlean[clusterlean.len() - 2],
            "SecRuleRemoveById 920420"
        );
        assert_eq!(directives("rustfs").len(), 5);
    }

    #[test]
    fn the_envoys_get_the_memory_for_the_waf_unless_told() {
        let on = Settings::default().with_memory(None);
        assert_eq!(on.waf, Waf::Block);
        assert_eq!(on.memory, WAF_MEMORY);
        let off = Settings {
            waf: Waf::Off,
            ..Settings::default()
        }
        .with_memory(None);
        assert_eq!(off.memory, MEMORY);
        let given = Settings::default().with_memory(Some("2Gi".into()));
        assert_eq!(given.memory, "2Gi");
    }

    #[test]
    fn the_waf_covers_the_https_gateways_of_the_class() {
        let list = json!({"items": [
            {"metadata": {"namespace": "forgejo", "name": "forgejo"},
             "spec": {"gatewayClassName": CLASS, "listeners": [{"protocol": "HTTPS"}]}},
            {"metadata": {"namespace": NAMESPACE, "name": EDGE},
             "spec": {"gatewayClassName": CLASS, "listeners": [{"protocol": "HTTP"}]}},
            {"metadata": {"namespace": "dns", "name": "pdns"},
             "spec": {"gatewayClassName": CLASS, "listeners": [{"protocol": "UDP"}, {"protocol": "TCP"}]}},
            {"metadata": {"namespace": "other", "name": "web"},
             "spec": {"gatewayClassName": "traefik", "listeners": [{"protocol": "HTTPS"}]}},
            {"metadata": {"namespace": "default", "name": "nginx"},
             "spec": {"gatewayClassName": CLASS, "listeners": [{"protocol": "HTTP"}, {"protocol": "HTTPS"}]}},
        ]});
        assert_eq!(
            https_gateways(&list),
            [
                ("forgejo".to_string(), "forgejo".to_string()),
                ("default".to_string(), "nginx".to_string()),
            ]
        );
    }

    #[test]
    fn the_waf_mode_reads_off_detect_and_block() {
        assert_eq!(Waf::parse(&json!("off")).unwrap(), Waf::Off);
        assert_eq!(Waf::parse(&json!(false)).unwrap(), Waf::Off);
        assert_eq!(Waf::parse(&json!("Detect")).unwrap(), Waf::Detect);
        assert_eq!(Waf::parse(&json!("block")).unwrap(), Waf::Block);
        assert!(Waf::parse(&json!("on")).is_err());
        assert!(Waf::parse(&json!(true)).is_err());
        assert_eq!(Waf::default(), Waf::Block);
    }

    #[test]
    fn only_the_controller_keeps_its_token() {
        use crate::kube::roles::tokens::may_mount;
        assert!(may_mount(NAMESPACE, "Deployment/envoy-gateway"));
        assert!(!may_mount(NAMESPACE, "DaemonSet/envoy-uzcode-926937ce"));
    }

    #[test]
    fn the_envoys_take_anyone_and_the_controller_only_its_peers() {
        let list = json!({"items": own_policies()});
        assert_eq!(netpol::problems(&list, &[NAMESPACE]), Vec::<String>::new());
        let envoys = netpol::find(&list, NAMESPACE, "to-the-envoys").unwrap();
        assert_eq!(
            envoys["spec"]["podSelector"]["matchLabels"][OWNING_CLASS],
            CLASS
        );
        assert_eq!(envoys["spec"]["ingress"], json!([{}]));
        let hook = netpol::find(&list, NAMESPACE, "to-the-webhook").unwrap();
        assert_eq!(hook["spec"]["ingress"][0]["ports"][0]["port"], 9443);
        let scrape = netpol::find(&list, NAMESPACE, "from-the-scraper").unwrap();
        assert_eq!(scrape["spec"]["ingress"][0]["ports"][0]["port"], 19001);
    }

    #[test]
    fn a_backend_denies_by_default_once_the_edge_is_envoys() {
        let manifest = json!({"apiVersion": "v1", "kind": "List", "items": []});
        let envoy = Cluster::default();
        let m = guarded(manifest.clone(), &envoy, "registry", &[]);
        assert_eq!(netpol::problems(&m, &["registry"]), Vec::<String>::new());
        assert!(netpol::find(&m, "registry", EDGE_ONLY).is_some());
        let traefik = Cluster {
            ingress_classes: vec![TRAEFIK_CLASS.into()],
            ..Cluster::default()
        };
        assert_eq!(
            guarded(manifest, &traefik, "registry", &[])["items"],
            json!([])
        );
    }
}
