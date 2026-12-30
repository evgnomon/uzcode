// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `mesh`: a service takes calls only from the callers it expects, and
//! knows them by a certificate, not by an address (#10, ADR-0001's
//! Amendment 4). The NetworkPolicies (#24, [`netpol`](super::netpol)) say
//! which addresses may connect; this says who is on the other end.
//!
//! No service mesh: Linkerd, Istio's ambient mode and Cilium each need a
//! privileged or host-path pod, or `NET_ADMIN` in every pod, on every node,
//! the ingress nodes too, which ADR-0001 and `edge_pods/check` keep off
//! the edge. Instead:
//!
//! * One CA, cert-manager's ClusterIssuer [`ISSUER`] (its key in
//!   `cert-manager`, on the controllers, where every Secret is readable
//!   anyway). Each service's identity is a SPIFFE URI in its certificate,
//!   `spiffe://cluster.local/ns/<namespace>/svc/<name>` ([`identity`]),
//!   good for a week and renewed by cert-manager with a new key.
//! * The edge hop: the Envoys present [`EDGE_SECRET`] (the identity
//!   `ns/envoy-gateway-system/svc/envoy`) to every backend that asks, set
//!   on the EnvoyProxy (`backendTLS.clientCertificateRef`). The controller
//!   hands it to them over xDS, so nothing new is mounted on the edge. A
//!   `BackendTLSPolicy` on each gated Service has them check the backend's
//!   certificate: the CA, the Service's name and its identity.
//! * The backend side: a [`Gate`], an Envoy beside the app in its pod (a
//!   native sidecar, no capability, no token, no iptables: the Service
//!   points at its port, [`PORT`]). It takes TLS 1.3 only, with a client
//!   certificate from the CA whose identity is one of the gate's callers,
//!   and passes the bytes on to the app on 127.0.0.1, opening that
//!   connection only once the handshake is done. Anything else fails the
//!   handshake and never reaches the app. It takes a renewed certificate
//!   on its own ([`tick`]). A gate can have several [`Door`]s, each a port
//!   of its own with its callers and its app port: Stalwart's takes the
//!   contact form onto 465 and the Envoys onto each mail port and the web
//!   admin, Forgejo's the Envoys onto the web and git over SSH. Callers
//!   going to the same app port share a door: RustFS's takes obs and the
//!   Envoys onto its S3 API. A door can take the Envoys'
//!   PROXY protocol header and pass it on ([`Proxy`]), for the edge's
//!   `TCPRoute`s to mail (#193). The namespace's `from-the-edge`
//!   NetworkPolicy then lets the Envoys in on the doors only.
//! * Between `worker` services (#191): the callee's gate lists the
//!   caller's identity, and the caller gets a [`Caller`], an Envoy in its
//!   own pods that takes plain bytes on 127.0.0.1 and opens mTLS to the
//!   callee's gate with the caller's certificate, checking the callee's
//!   identity. The app only changes where it connects: its own loopback.
//!   The callee's NetworkPolicy lets the caller in on the gate's port
//!   only. clusterlean's contact form reaches Stalwart's submission (465)
//!   this way, and VictoriaMetrics' dashboards sidecar RustFS (S3).
//!
//! * A renewal (#276): Envoy reads its certificate again on an inotify
//!   event, and on gVisor the kubelet's change to the volume, made outside
//!   the sandbox, raises none inside it: the gates served the certificate
//!   they started with until it ended. So each Envoy raises one itself
//!   every [`TICK_SECS`] seconds ([`tick`]), and says in its log which
//!   certificate it serves ([`SERVES`]). `vmalert-logs` fires
//!   `MeshCertificateEnding` from it when one has less than a day left
//!   (`obs`).
//!
//! Tasks:
//!
//! * `mesh/ca`: the CA and its ClusterIssuer, and the Envoys' client
//!   certificate, once cert-manager is there. `envoy_gateway/edge` gives
//!   the Envoys the certificate once its Secret is there.
//! * `mesh/check`: the CA is ready, the Envoys have their certificate, and
//!   every gated Service's `BackendTLSPolicy` is accepted, and every
//!   running gate and caller serves the certificate its Secret has now
//!   (it waits for one just renewed to get there); the backends'
//!   HTTP, TCP and TLS routes that still go to a port no policy names are
//!   named in a note, but the ones by address by design ([`BY_ADDRESS`]:
//!   DNS).
//! * `mesh/probe` (#194): proof the gates refuse the wrong caller, as
//!   `netpol/probe` is for the NetworkPolicies. In each namespace with a
//!   gate, a throwaway pod (the namespace's own, so its NetworkPolicy
//!   lets it in, and what turns it away is the gate) with a certificate
//!   from the CA for `ns/<namespace>/svc/uz-probe-mesh`, an identity no
//!   gate lets in, tries every door of every gated pod with no
//!   certificate and with its own ([`PROBE_IMAGE`], curl). Each must show
//!   the gate's certificate and end the handshake with an alert. The
//!   Certificate, its Secret and the pod are gone when it's done, under
//!   `--check` too.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::kube::cluster::Cluster;
use crate::kube::roles::{envoy_gateway, netpol};
use crate::kube::{apply, get_json, kubectl, restricted_container};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The ClusterIssuer every service's certificate comes from.
pub const ISSUER: &str = "uzcode-mesh";
/// The self-signed issuer that signs [`CA`] and nothing else.
const ROOT_ISSUER: &str = "uzcode-mesh-root";
/// The CA's Certificate and Secret, in cert-manager's namespace.
const CA: &str = "uzcode-mesh-ca";
const CA_NAMESPACE: &str = "cert-manager";
/// The Envoys' client certificate's Secret, in their namespace.
pub const EDGE_SECRET: &str = "mesh";
/// The Envoys' name in their identity.
const EDGE_NAME: &str = "envoy";
const TRUST_DOMAIN: &str = "cluster.local";
/// Where a gate listens, and its port's name on the pod and the Service.
pub const PORT: u16 = 15443;
pub const PORT_NAME: &str = "mesh";
/// A service's certificate lives a week; cert-manager renews it after
/// two thirds, with a new key.
const DURATION: &str = "168h";
/// The gate's Envoy: the one Envoy Gateway's chart runs at the edge
/// (`envoy_gateway::CHART_VERSION`), so a new chart brings a new one here.
pub const ENVOY_IMAGE: &str = "docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded";
/// On a gated pod's template: a hash of the gate's config, so a change
/// to it rolls the pods (Envoy reads its bootstrap once).
const CONFIG_ANNOTATION: &str = "uzcode.ai/mesh-config";
/// The same for a [`Caller`].
const CALLER_CONFIG_ANNOTATION: &str = "uzcode.ai/mesh-caller-config";
/// What a gate holds of a caller's bytes while it opens the app's
/// connection, after the handshake.
const EARLY_DATA: u32 = 65536;
/// Where the gate finds its config and its certificate.
const CONFIG_DIR: &str = "/etc/mesh/config";
/// The gate's container in a gated pod, and a [`Caller`]'s.
pub const GATE_CONTAINER: &str = "mesh-gate";
pub const CALLER_CONTAINER: &str = "mesh-caller";
const TLS_DIR: &str = "/etc/mesh/tls";
/// An Envoy's own directory, in memory, which no other container mounts:
/// the one it watches ([`tick`]), with its two sockets.
const RUN_DIR: &str = "/run/mesh";
/// How often an Envoy reads its certificate again. The kubelet brings a
/// renewed one to the pod in a minute or two.
const TICK_SECS: u32 = 30;
/// After how many ticks an Envoy says again which certificate it serves
/// (ten minutes); it says a new one at once.
const TICKS_PER_LINE: u32 = 20;
/// What an Envoy's line on the certificate it serves starts with, before
/// `ends=TIME days=DAYS serial=SERIAL`.
pub const SERVES: &str = "mesh certificate";
/// How far back such a line is looked for: wider than the time between two.
pub const SERVES_WINDOW: &str = "15m";
/// How long [`check`] waits for the Envoys to serve what their Secrets
/// have: the kubelet's sync, a tick, and some.
const SERVES_WAIT_SECS: u64 = 240;

/// The identity of `name` in `namespace`, as its certificate says it.
pub fn identity(namespace: &str, name: &str) -> String {
    format!("spiffe://{TRUST_DOMAIN}/ns/{namespace}/svc/{name}")
}

/// The Envoys' identity, which every gate behind the edge lets in.
pub fn edge_identity() -> String {
    identity(envoy_gateway::NAMESPACE, EDGE_NAME)
}

/// A certificate from [`ISSUER`] for `name` in `namespace`, kept in the
/// Secret `secret`, good as a server's and a client's.
fn certificate(namespace: &str, name: &str, secret: &str, dns: &[String]) -> Value {
    let mut spec = json!({
        "secretName": secret,
        "duration": DURATION,
        "privateKey": {"algorithm": "ECDSA", "size": 256, "rotationPolicy": "Always"},
        "uris": [identity(namespace, name)],
        "usages": ["digital signature", "server auth", "client auth"],
        "issuerRef": {"name": ISSUER, "kind": "ClusterIssuer", "group": "cert-manager.io"},
    });
    if !dns.is_empty() {
        spec["dnsNames"] = json!(dns);
    }
    json!({
        "apiVersion": "cert-manager.io/v1",
        "kind": "Certificate",
        "metadata": {"name": secret, "namespace": namespace},
        "spec": spec,
    })
}

/// The CA, its issuers and the Envoys' certificate.
pub fn ca_manifest() -> Value {
    let root = json!({
        "apiVersion": "cert-manager.io/v1",
        "kind": "ClusterIssuer",
        "metadata": {"name": ROOT_ISSUER},
        "spec": {"selfSigned": {}},
    });
    let ca = json!({
        "apiVersion": "cert-manager.io/v1",
        "kind": "Certificate",
        "metadata": {"name": CA, "namespace": CA_NAMESPACE},
        "spec": {
            "isCA": true,
            "commonName": "uzcode mesh CA",
            "secretName": CA,
            "duration": "87600h",
            "renewBefore": "8760h",
            // A new CA key would cut every service off from the others
            // until each has a certificate from it.
            "privateKey": {"algorithm": "ECDSA", "size": 256, "rotationPolicy": "Never"},
            "issuerRef": {"name": ROOT_ISSUER, "kind": "ClusterIssuer", "group": "cert-manager.io"},
        },
    });
    let issuer = json!({
        "apiVersion": "cert-manager.io/v1",
        "kind": "ClusterIssuer",
        "metadata": {"name": ISSUER},
        "spec": {"ca": {"secretName": CA}},
    });
    let edge = certificate(envoy_gateway::NAMESPACE, EDGE_NAME, EDGE_SECRET, &[]);
    json!({"apiVersion": "v1", "kind": "List", "items": [root, ca, issuer, edge]})
}

/// What the EnvoyProxy says once the Envoys' certificate is there: they
/// present it to every backend whose `BackendTLSPolicy` makes them talk
/// TLS to it.
pub fn edge_backend_tls() -> Value {
    // As the API server keeps it, so a diff finds nothing.
    json!({"clientCertificateRef": {
        "group": "",
        "kind": "Secret",
        "name": EDGE_SECRET,
        "namespace": envoy_gateway::NAMESPACE,
    }})
}

/// What a [`Door`] does with the PROXY protocol, for an app that wants to
/// know who connected (Stalwart's mail listeners).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proxy {
    /// Bytes in, bytes out.
    None,
    /// The gate opens each connection to the app with a PROXY protocol v2
    /// header naming the caller's address.
    Send,
    /// The caller (the Envoys, for a `TCPRoute` with the PROXY protocol on)
    /// opens with a header, before its TLS; the gate takes it and opens the
    /// app's connection with one naming the same addresses. The header is
    /// only believed once the TLS handshake has let the caller in: before
    /// that nothing reaches the app.
    Pass,
}

/// One of a [`Gate`]'s ports: who it lets in and which app port it goes to.
/// A door is a port of its own rather than a name in the SNI: the Envoys
/// send every port of a Service the same SNI (the `BackendTLSPolicy`'s
/// hostname), and a PROXY protocol header comes before any SNI.
#[derive(Debug, Clone)]
pub struct Door<'a> {
    /// Its port's name on the pod and the Service, at most 15 characters.
    pub name: &'a str,
    pub port: u16,
    pub app_port: u16,
    /// The identities let in ([`identity`], [`edge_identity`]).
    pub callers: Vec<String>,
    pub proxy: Proxy,
}

impl Door<'_> {
    /// A door for the Envoys alone.
    pub fn for_the_edge<'a>(name: &'a str, port: u16, app_port: u16, proxy: Proxy) -> Door<'a> {
        Door {
            name,
            port,
            app_port,
            callers: vec![edge_identity()],
            proxy,
        }
    }

    pub fn takes_the_edge(&self) -> bool {
        self.callers.contains(&edge_identity())
    }
}

/// A service's gate: an Envoy in its pods with one or more [`Door`]s, each
/// taking mTLS from its callers only and passing it on to its app port. The
/// first door is on [`PORT`].
#[derive(Debug, Clone)]
pub struct Gate<'a> {
    pub namespace: &'a str,
    /// The Service's name, and the service's in its identity.
    pub name: &'a str,
    pub doors: Vec<Door<'a>>,
}

impl<'a> Gate<'a> {
    /// A gate with one door, on [`PORT`], for `callers` onto `app_port`.
    pub fn new(namespace: &'a str, name: &'a str, app_port: u16, callers: Vec<String>) -> Gate<'a> {
        Gate {
            namespace,
            name,
            doors: vec![Door {
                name: PORT_NAME,
                port: PORT,
                app_port,
                callers,
                proxy: Proxy::None,
            }],
        }
    }

    /// The gate behind the edge: the Envoys are its only caller.
    pub fn behind_the_edge(namespace: &'a str, name: &'a str, app_port: u16) -> Gate<'a> {
        Gate::new(namespace, name, app_port, vec![edge_identity()])
    }

    /// The gate with another door.
    pub fn with(mut self, door: Door<'a>) -> Gate<'a> {
        self.doors.push(door);
        self
    }

    /// The first door's, on [`PORT`].
    pub fn app_port(&self) -> u16 {
        self.doors[0].app_port
    }

    /// The first door's callers.
    pub fn callers(&self) -> &[String] {
        &self.doors[0].callers
    }

    /// The gate's ports the Envoys come in on, for the namespace's
    /// NetworkPolicy ([`envoy_gateway::edge_only_through`]).
    pub fn edge_ports(&self) -> Vec<u16> {
        self.doors
            .iter()
            .filter(|d| d.takes_the_edge())
            .map(|d| d.port)
            .collect()
    }
}

impl Gate<'_> {
    /// The Secret with its certificate, and its ConfigMap.
    fn object_name(&self) -> String {
        format!("mesh-{}", self.name)
    }

    /// The names the Service answers on in the cluster.
    fn dns_names(&self) -> Vec<String> {
        vec![
            format!("{}.{}.svc.{TRUST_DOMAIN}", self.name, self.namespace),
            format!("{}.{}.svc", self.name, self.namespace),
        ]
    }

    /// The Envoy bootstrap: a listener for each door, TLS 1.3 with a client
    /// certificate from the CA naming one of the door's callers, passed on
    /// as bytes to its app port (with the PROXY protocol, as the door says)
    /// once the handshake is done. The certificate and the CA come over
    /// SDS from files in the Secret's directory ([`bootstrap`]).
    /// The first door keeps the names it had when it was the only one
    /// (`gate`, `app`).
    fn envoy_config(&self) -> Value {
        let names = |i: usize, d: &Door| {
            if i == 0 {
                ("gate".to_string(), "app".to_string())
            } else {
                (format!("gate-{}", d.name), format!("app-{}", d.name))
            }
        };
        let listeners: Vec<Value> = self
            .doors
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let (listener, cluster) = names(i, d);
                let callers: Vec<Value> = d.callers.iter().map(|c| uri(c)).collect();
                let mut l = json!({
                    "name": listener,
                    "address": {"socket_address": {"address": "0.0.0.0", "port_value": d.port}},
                    "filter_chains": [{
                        "transport_socket": {
                            "name": "envoy.transport_sockets.tls",
                            "typed_config": {
                                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                                "require_client_certificate": true,
                                "common_tls_context": {
                                    "tls_params": {"tls_minimum_protocol_version": "TLSv1_3"},
                                    "tls_certificate_sds_secret_configs": [
                                        {"name": "cert", "sds_config": sds("cert.yaml")},
                                    ],
                                    "combined_validation_context": {
                                        "default_validation_context": {
                                            "match_typed_subject_alt_names": callers,
                                        },
                                        "validation_context_sds_secret_config": {
                                            "name": "ca", "sds_config": sds("ca.yaml"),
                                        },
                                    },
                                },
                            },
                        },
                        "filters": [{
                            "name": "envoy.filters.network.tcp_proxy",
                            "typed_config": {
                                "@type": "type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy",
                                "stat_prefix": listener,
                                "cluster": cluster,
                                // The app's connection opens once the
                                // handshake let the caller in, not when the
                                // caller connects: a caller turned away
                                // never reaches the app, not even with a
                                // PROXY header. A server that speaks first
                                // (SMTP, IMAP) still does, right after it.
                                "upstream_connect_mode": "ON_DOWNSTREAM_TLS_HANDSHAKE",
                                "max_early_data_bytes": EARLY_DATA,
                            },
                        }],
                    }],
                });
                if d.proxy == Proxy::Pass {
                    // The header comes before the TLS, and without one the
                    // connection is refused.
                    l["listener_filters"] = json!([{
                        "name": "envoy.filters.listener.proxy_protocol",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.filters.listener.proxy_protocol.v3.ProxyProtocol",
                        },
                    }]);
                }
                l
            })
            .collect();
        let clusters: Vec<Value> = self
            .doors
            .iter()
            .enumerate()
            .map(|(i, d)| {
                let (_, cluster) = names(i, d);
                let mut c = json!({
                    "name": cluster,
                    "type": "STATIC",
                    "connect_timeout": "5s",
                    "load_assignment": {"cluster_name": cluster, "endpoints": [{"lb_endpoints": [{
                        "endpoint": {"address": {"socket_address": {
                            "address": "127.0.0.1", "port_value": d.app_port,
                        }}},
                    }]}]},
                });
                if d.proxy != Proxy::None {
                    // The header names the downstream connection's
                    // addresses: the caller's, or the ones the caller's
                    // own header named (Proxy::Pass).
                    c["transport_socket"] = json!({
                        "name": "envoy.transport_sockets.upstream_proxy_protocol",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.transport_sockets.proxy_protocol.v3.ProxyProtocolUpstreamTransport",
                            "config": {"version": "V2"},
                            "transport_socket": {
                                "name": "envoy.transport_sockets.raw_buffer",
                                "typed_config": {
                                    "@type": "type.googleapis.com/envoy.extensions.transport_sockets.raw_buffer.v3.RawBuffer",
                                },
                            },
                        },
                    });
                }
                c
            })
            .collect();
        bootstrap(self.namespace, self.name, listeners, clusters)
    }

    /// The gate's files.
    fn config_data(&self) -> Value {
        files(&self.envoy_config())
    }

    /// A short hash of the gate's files.
    fn config_hash(&self) -> String {
        hash(&self.config_data())
    }

    /// The certificate, the gate's files and, when the Envoys are among
    /// its callers, the `BackendTLSPolicy` that has them check the gate's
    /// certificate. A caller of the cluster's own checks it itself
    /// ([`Caller`]).
    pub fn objects(&self) -> Vec<Value> {
        let name = self.object_name();
        let mut objects = vec![
            certificate(self.namespace, self.name, &name, &self.dns_names()),
            config_map(self.namespace, &name, self.config_data()),
        ];
        // The Envoys' doors only: on another port of the Service they would
        // talk TLS to a caller of the cluster's own, or to the app's plain
        // port.
        let targets: Vec<Value> = self
            .doors
            .iter()
            .filter(|d| d.takes_the_edge())
            .map(|d| json!({"group": "", "kind": "Service", "name": self.name, "sectionName": d.name}))
            .collect();
        if targets.is_empty() {
            return objects;
        }
        objects.push(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "BackendTLSPolicy",
            "metadata": {"name": self.name, "namespace": self.namespace},
            "spec": {
                "targetRefs": targets,
                "validation": {
                    // cert-manager puts the CA in every Secret it issues.
                    "caCertificateRefs": [{"group": "", "kind": "Secret", "name": name}],
                    "hostname": self.dns_names()[0],
                    "subjectAltNames": [{"type": "URI", "uri": identity(self.namespace, self.name)}],
                },
            },
        }));
        objects
    }

    /// The Service's port to the gate's first door.
    pub fn service_port(&self) -> Value {
        json!({"name": PORT_NAME, "port": PORT, "targetPort": PORT_NAME})
    }

    /// The Service's ports to every door, each on its own port number.
    pub fn service_ports(&self) -> Vec<Value> {
        self.doors
            .iter()
            .map(|d| json!({"name": d.name, "port": d.port, "targetPort": d.name}))
            .collect()
    }

    /// The annotation that rolls the pods on a new config, and its value.
    pub fn annotation(&self) -> (&'static str, String) {
        (CONFIG_ANNOTATION, self.config_hash())
    }

    /// The gate as a native sidecar: it starts before the app and stops
    /// after it, and the pod is ready once it listens.
    pub fn sidecar(&self) -> Value {
        let mut sidecar = sidecar(GATE_CONTAINER, "mesh");
        let ports: Vec<Value> = self
            .doors
            .iter()
            .map(|d| json!({"name": d.name, "containerPort": d.port}))
            .collect();
        sidecar["ports"] = json!(ports);
        sidecar["readinessProbe"] = json!({"tcpSocket": {"port": PORT_NAME}, "periodSeconds": 5});
        sidecar
    }

    /// The gate as a container beside the app, for a chart that takes no
    /// init containers of ours (Forgejo's): it starts with the app rather
    /// than before it, and the pod is ready once both are.
    pub fn container(&self) -> Value {
        let mut container = self.sidecar();
        if let Some(c) = container.as_object_mut() {
            c.remove("restartPolicy");
        }
        container
    }

    /// The gate's volumes.
    pub fn volumes(&self) -> [Value; 3] {
        volumes("mesh", &self.object_name())
    }

    /// Puts the gate into `deployment`'s pods: a native sidecar
    /// ([`Gate::sidecar`]), its volumes, and the hash of its files on the
    /// template.
    pub fn add_to(&self, deployment: &mut Value) {
        let template = &mut deployment["spec"]["template"];
        let (key, value) = self.annotation();
        template["metadata"]["annotations"][key] = json!(value);
        let spec = &mut template["spec"];
        push(&mut spec["initContainers"], self.sidecar());
        for volume in self.volumes() {
            push(&mut spec["volumes"], volume);
        }
    }
}

/// A service a [`Caller`] reaches through its gate: the caller's app
/// connects to 127.0.0.1:`local_port`.
#[derive(Debug, Clone)]
pub struct Callee<'a> {
    pub namespace: &'a str,
    /// The callee's Service, and its name in its identity.
    pub name: &'a str,
    pub local_port: u16,
}

impl Callee<'_> {
    /// The callee's Service's name in the cluster.
    fn host(&self) -> String {
        format!("{}.{}.svc.{TRUST_DOMAIN}", self.name, self.namespace)
    }

    /// Its cluster's name in the caller's Envoy.
    fn cluster(&self) -> String {
        format!("{}.{}", self.name, self.namespace)
    }
}

/// A caller's gate: an Envoy in the caller's pods that takes the app's
/// plain bytes on 127.0.0.1, one port per callee, and opens TLS 1.3 to the
/// callee's gate with the caller's own certificate, going on only when the
/// callee's certificate names the callee. The app keeps its own TLS inside,
/// if it has one (the form's to Stalwart does).
#[derive(Debug, Clone)]
pub struct Caller<'a> {
    pub namespace: &'a str,
    /// The caller's name in its identity: its Service's, when it has one.
    pub name: &'a str,
    pub callees: Vec<Callee<'a>>,
}

impl Caller<'_> {
    /// The caller's identity, which its callees' gates let in.
    pub fn identity(&self) -> String {
        identity(self.namespace, self.name)
    }

    /// The Secret with its certificate, and its ConfigMap.
    fn object_name(&self) -> String {
        format!("mesh-caller-{}", self.name)
    }

    /// The Envoy bootstrap: a listener on 127.0.0.1 for each callee, passed
    /// on to the callee's gate over mTLS. The certificate and the CA come
    /// over SDS, as the gate's do.
    fn envoy_config(&self) -> Value {
        let listeners: Vec<Value> = self
            .callees
            .iter()
            .map(|c| {
                json!({
                    "name": c.cluster(),
                    "address": {"socket_address": {"address": "127.0.0.1", "port_value": c.local_port}},
                    "filter_chains": [{"filters": [{
                        "name": "envoy.filters.network.tcp_proxy",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy",
                            "stat_prefix": c.cluster(),
                            "cluster": c.cluster(),
                        },
                    }]}],
                })
            })
            .collect();
        let clusters: Vec<Value> = self
            .callees
            .iter()
            .map(|c| {
                json!({
                    "name": c.cluster(),
                    "type": "STRICT_DNS",
                    "dns_lookup_family": "V4_PREFERRED",
                    "connect_timeout": "5s",
                    "load_assignment": {"cluster_name": c.cluster(), "endpoints": [{"lb_endpoints": [{
                        "endpoint": {"address": {"socket_address": {
                            "address": c.host(), "port_value": PORT,
                        }}},
                    }]}]},
                    "transport_socket": {
                        "name": "envoy.transport_sockets.tls",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                            "sni": c.host(),
                            "common_tls_context": {
                                "tls_params": {
                                    "tls_minimum_protocol_version": "TLSv1_3",
                                    "tls_maximum_protocol_version": "TLSv1_3",
                                },
                                "tls_certificate_sds_secret_configs": [
                                    {"name": "cert", "sds_config": sds("cert.yaml")},
                                ],
                                "combined_validation_context": {
                                    "default_validation_context": {
                                        "match_typed_subject_alt_names": [uri(&identity(c.namespace, c.name))],
                                    },
                                    "validation_context_sds_secret_config": {
                                        "name": "ca", "sds_config": sds("ca.yaml"),
                                    },
                                },
                            },
                        },
                    },
                })
            })
            .collect();
        bootstrap(self.namespace, self.name, listeners, clusters)
    }

    /// The caller's gate's files.
    fn config_data(&self) -> Value {
        files(&self.envoy_config())
    }

    /// The certificate and the caller's gate's files.
    pub fn objects(&self) -> Vec<Value> {
        let name = self.object_name();
        vec![
            certificate(self.namespace, self.name, &name, &[]),
            config_map(self.namespace, &name, self.config_data()),
        ]
    }

    /// The annotation that rolls the pods on a new config, and its value.
    pub fn annotation(&self) -> (&'static str, String) {
        (CALLER_CONFIG_ANNOTATION, hash(&self.config_data()))
    }

    /// The caller's gate as a native sidecar: it starts before the app and
    /// stops after it. It listens on the pod's loopback only, which the
    /// kubelet's probes don't reach, so it has none.
    pub fn sidecar(&self) -> Value {
        sidecar(CALLER_CONTAINER, "mesh-caller")
    }

    /// The sidecar's volumes.
    pub fn volumes(&self) -> [Value; 3] {
        volumes("mesh-caller", &self.object_name())
    }

    /// Puts the caller's gate into `deployment`'s pods, with its volumes
    /// and the hash of its files on the template.
    pub fn add_to(&self, deployment: &mut Value) {
        let template = &mut deployment["spec"]["template"];
        let (key, value) = self.annotation();
        template["metadata"]["annotations"][key] = json!(value);
        let spec = &mut template["spec"];
        push(&mut spec["initContainers"], self.sidecar());
        for volume in self.volumes() {
            push(&mut spec["volumes"], volume);
        }
    }
}

/// A SAN matcher for the identity `id`.
fn uri(id: &str) -> Value {
    json!({"san_type": "URI", "matcher": {"exact": id}})
}

/// Where an Envoy finds a secret: the SDS file `file`. The file stays as
/// it is; what it names is read again on each [`tick`] ([`files`]).
fn sds(file: &str) -> Value {
    json!({"path_config_source": {"path": format!("{CONFIG_DIR}/{file}")}})
}

/// An Envoy's bootstrap: its listeners and clusters, and what has it take
/// a renewed certificate ([`tick`]).
fn bootstrap(
    namespace: &str,
    name: &str,
    mut listeners: Vec<Value>,
    mut clusters: Vec<Value>,
) -> Value {
    let (listener, tick_clusters) = tick();
    listeners.push(listener);
    clusters.extend(tick_clusters);
    json!({
        "node": {"id": name, "cluster": namespace},
        "overload_manager": overload_manager(),
        // Its admin API, for the tick alone: a socket no other container
        // sees, answering for the certificates and nothing else.
        "admin": {
            "address": {"pipe": {"path": format!("{RUN_DIR}/admin.sock"), "mode": 0o600}},
            "allow_paths": [{"exact": "/certs"}],
        },
        "static_resources": {"listeners": listeners, "clusters": clusters},
    })
}

/// What has an Envoy take a renewed certificate (#276): a listener on a
/// socket in [`RUN_DIR`], and the clusters around it.
///
/// Envoy reads its certificate again when a file is moved into the
/// directory it watches, which it hears of by inotify. The kubelet moves
/// the renewed one in from outside the pod's sandbox, and gVisor raises no
/// event for that. It does for a move made in the same container (not for
/// another container's in the pod, each having a view of its own of a
/// shared volume), and the image has no shell to make one with. So Envoy
/// makes it: a health check of its own calls the listener every
/// [`TICK_SECS`], whose Lua ([`tick_script`]) moves an empty file in
/// [`RUN_DIR`], the directory watched. Envoy then reads the certificate's
/// files, and changes nothing unless they changed.
fn tick() -> (Value, [Value; 2]) {
    let socket = format!("{RUN_DIR}/tick.sock");
    let cluster = |name: &str, path: &str| {
        json!({
            "name": name,
            "type": "STATIC",
            "connect_timeout": "5s",
            "load_assignment": {"cluster_name": name, "endpoints": [{"lb_endpoints": [{
                "endpoint": {"address": {"pipe": {"path": path}}},
            }]}]},
        })
    };
    let every = format!("{TICK_SECS}s");
    let mut ticker = cluster("tick", &socket);
    ticker["health_checks"] = json!([{
        "timeout": "5s",
        "interval": every,
        // The cluster carries nothing but the check, and Envoy slows the
        // checks of such a one to a minute by default.
        "no_traffic_interval": every,
        "healthy_threshold": 1,
        "unhealthy_threshold": 1,
        "http_health_check": {"host": "mesh", "path": "/certs"},
    }]);
    let listener = json!({
        "name": "tick",
        "address": {"pipe": {"path": socket, "mode": 0o600}},
        // A flood at the doors doesn't stop the ticks.
        "ignore_global_conn_limit": true,
        "filter_chains": [{"filters": [{
            "name": "envoy.filters.network.http_connection_manager",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                "stat_prefix": "tick",
                "route_config": {"virtual_hosts": [{
                    "name": "admin",
                    "domains": ["*"],
                    "routes": [{"match": {"path": "/certs"}, "route": {"cluster": "admin"}}],
                }]},
                "http_filters": [
                    {
                        "name": "envoy.filters.http.lua",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua",
                            "default_source_code": {"inline_string": tick_script()},
                        },
                    },
                    {
                        "name": "envoy.filters.http.router",
                        "typed_config": {
                            "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
                        },
                    },
                ],
            },
        }]}],
    });
    let admin = cluster("admin", &format!("{RUN_DIR}/admin.sock"));
    (listener, [ticker, admin])
}

/// The Lua of [`tick`]: on the request it moves a file in [`RUN_DIR`]; on
/// the answer, the admin API's list of the certificates Envoy serves, it
/// logs the one that ends first ([`SERVES`]) when that changed, and every
/// [`TICKS_PER_LINE`] ticks. The CA is in the list as `ca_cert`, and left
/// out.
fn tick_script() -> String {
    format!(
        r#"local said, ticks = nil, 0
function envoy_on_request(h)
  local f, err = io.open("{RUN_DIR}/.tick", "w")
  if f then
    f:close()
    f, err = os.rename("{RUN_DIR}/.tick", "{RUN_DIR}/tick")
  end
  if not f then h:logErr("mesh: can't take a renewed certificate: " .. tostring(err)) end
end
function envoy_on_response(h)
  local body = h:body()
  if not body then return end
  local first, line = nil, "{SERVES} missing"
  for chain in body:getBytes(0, body:length()):gmatch('"cert_chain":%s*(%b[])') do
    local ends = chain:match('"expiration_time":%s*"([^"]+)"')
    if ends and (not first or ends < first) then
      first = ends
      line = "{SERVES} ends=" .. ends
        .. " days=" .. tostring(chain:match('"days_until_expiration":%s*"(%d+)"'))
        .. " serial=" .. tostring(chain:match('"serial_number":%s*"(%x+)"'))
    end
  end
  ticks = ticks + 1
  if line ~= said or ticks >= {TICKS_PER_LINE} then
    said, ticks = line, 0
    h:logInfo(line)
  end
end
"#
    )
}

/// A cap on an Envoy's connections, so a flood can't take its memory.
fn overload_manager() -> Value {
    json!({"resource_monitors": [{
        "name": "envoy.resource_monitors.global_downstream_max_connections",
        "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig",
            "max_active_downstream_connections": 4096,
        },
    }]})
}

/// An Envoy's files: the bootstrap `envoy` and one SDS file per secret
/// (Envoy takes one resource per file). Each secret's files are read again
/// when something moves in [`RUN_DIR`] ([`tick`]).
fn files(envoy: &Value) -> Value {
    let secret = |name: &str, body: Value| {
        let mut resource = json!({
            "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
            "name": name,
        });
        if let (Some(r), Some(b)) = (resource.as_object_mut(), body.as_object()) {
            r.extend(b.clone());
        }
        json!({"resources": [resource]}).to_string()
    };
    json!({
        "envoy.yaml": envoy.to_string(),
        "cert.yaml": secret("cert", json!({"tls_certificate": {
            "certificate_chain": {"filename": format!("{TLS_DIR}/tls.crt")},
            "private_key": {"filename": format!("{TLS_DIR}/tls.key")},
            "watched_directory": {"path": RUN_DIR},
        }})),
        "ca.yaml": secret("ca", json!({"validation_context": {
            "trusted_ca": {"filename": format!("{TLS_DIR}/ca.crt")},
            "watched_directory": {"path": RUN_DIR},
        }})),
    })
}

/// A short hash of an Envoy's files.
fn hash(files: &Value) -> String {
    let digest = Sha256::digest(files.to_string().as_bytes());
    digest[..6].iter().map(|b| format!("{b:02x}")).collect()
}

fn config_map(namespace: &str, name: &str, data: Value) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": namespace},
        "data": data,
    })
}

/// An Envoy as a native sidecar, its files in the volumes `<volume>-config`,
/// `<volume>-tls` and `<volume>-run` ([`volumes`]).
fn sidecar(name: &str, volume: &str) -> Value {
    let mut sc = restricted_container();
    sc["readOnlyRootFilesystem"] = json!(true);
    json!({
        "name": name,
        "image": ENVOY_IMAGE,
        "restartPolicy": "Always",
        "command": ["/usr/local/bin/envoy"],
        "args": [
            "-c", format!("{CONFIG_DIR}/envoy.yaml"),
            "--disable-hot-restart", "--concurrency", "1", "-l", "warning",
            // The lines on the certificate it serves (SERVES).
            "--component-log-level", "lua:info",
        ],
        "resources": {
            "requests": {"cpu": "5m", "memory": "24Mi"},
            "limits": {"memory": "96Mi"},
        },
        "securityContext": sc,
        "volumeMounts": [
            {"name": format!("{volume}-config"), "mountPath": CONFIG_DIR, "readOnly": true},
            {"name": format!("{volume}-tls"), "mountPath": TLS_DIR, "readOnly": true},
            {"name": format!("{volume}-run"), "mountPath": RUN_DIR},
        ],
    })
}

/// A sidecar's volumes: the ConfigMap and the certificate's Secret, both
/// `object`, and its [`RUN_DIR`].
fn volumes(volume: &str, object: &str) -> [Value; 3] {
    [
        json!({"name": format!("{volume}-config"), "configMap": {"name": object}}),
        json!({"name": format!("{volume}-tls"), "secret": {"secretName": object}}),
        json!({"name": format!("{volume}-run"), "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}}),
    ]
}

/// Appends `item` to the array at `list`, making it if it isn't one.
fn push(list: &mut Value, item: Value) {
    if !list.is_array() {
        *list = json!([]);
    }
    if let Some(items) = list.as_array_mut() {
        items.push(item);
    }
}

pub fn tasks(plan: &mut Plan, cluster: &Arc<Cluster>) {
    let c = cluster.clone();
    plan.add(
        Task::new(
            "mesh/ca",
            "Keep the CA services know each other by, and the Envoys' certificate",
        )
        .tags(&["mesh", "edge", "security"])
        .after(["envoy_gateway/namespace"])
        .run(move |ctx| async move { ca(&ctx, &c).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "mesh/check",
            "Check the backends take the Envoys by their certificate, and every gate serves the one it has now",
        )
        .tags(&["mesh", "security"])
        // obs has callers of its own.
        .after(["mesh/ca", envoy_gateway::READY, "obs/*"])
        .after(envoy_gateway::SITE_ROLES)
        .run(move |ctx| async move { check(&ctx, &c).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "mesh/probe",
            "Probe every gate with no certificate and the wrong one, and find it refuses both",
        )
        .tags(&["mesh", "security", "probe"])
        .after(["mesh/ca", "mesh/check", envoy_gateway::READY])
        .after(envoy_gateway::SITE_ROLES)
        .run(move |ctx| async move { probe_gates(&ctx, &c).await }),
    );
}

async fn cert_manager(ctx: &Ctx, cluster: &Cluster) -> Result<bool> {
    let crd = kubectl(ctx, cluster)
        .args(["get", "crd", "clusterissuers.cert-manager.io", "-o", "name"])
        .any_code()
        .read_only()
        .output()
        .await?;
    Ok(crd.success())
}

async fn ca(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    if !cert_manager(ctx, cluster).await? {
        return Ok(Outcome::Skipped(
            "cert-manager is not installed: lib/infra/k8s/cert-manager/install.sh".into(),
        ));
    }
    let outcome = apply(ctx, cluster, &ca_manifest().to_string()).await?;
    if ctx.check() {
        return Ok(outcome);
    }
    // envoy_gateway/edge hands the Envoys the Secret once it's there.
    let wait = kubectl(ctx, cluster)
        .args([
            "-n",
            envoy_gateway::NAMESPACE,
            "wait",
            "certificate",
            EDGE_SECRET,
        ])
        .args(["--for=condition=Ready", "--timeout=120s"])
        .any_code()
        .output()
        .await?;
    if !wait.success() {
        bail!(
            "the Envoys' certificate isn't ready: {}\n(kubectl -n {} describe certificate {EDGE_SECRET})",
            wait.combined().trim(),
            envoy_gateway::NAMESPACE
        );
    }
    Ok(outcome)
}

/// Whether the Envoys' certificate is there to hand them.
pub async fn edge_ready(ctx: &Ctx, cluster: &Cluster) -> Result<bool> {
    let found = kubectl(ctx, cluster)
        .args(["-n", envoy_gateway::NAMESPACE, "get", "secret", EDGE_SECRET])
        .args(["-o", "name", "--ignore-not-found"])
        .read_only()
        .output()
        .await?;
    Ok(!found.stdout.trim().is_empty())
}

/// Whether `obj`'s status says `kind` is true.
fn ready(obj: &Value, kind: &str) -> bool {
    holds(&obj["status"], kind)
}

/// Whether `status`'s conditions say `kind` is true.
fn holds(status: &Value, kind: &str) -> bool {
    status["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["type"] == kind && c["status"] == "True")
}

/// The kinds of route the Envoys could carry a client certificate on:
/// HTTP, TCP (mail, git over SSH, #193) and TLS passthrough, which can't,
/// so it is named (none of uz's own: the registry's TLS ends at the Envoys
/// since #196). UDP can't carry TLS at all.
const ROUTE_KINDS: [&str; 3] = ["httproute", "tcproute", "tlsroute"];

/// The backends that stay by address by design, and why: [`check`] leaves
/// them out of its notes. DNS answers what anyone on the internet may ask,
/// over UDP, which can't carry TLS; its TCP port answers the same, so a
/// certificate there would keep nothing out that UDP lets in. The
/// NetworkPolicy keeps it to the Envoys.
pub const BY_ADDRESS: [(&str, &str); 1] = [(
    "dns",
    "DNS: its answers are public, and UDP can't carry TLS (NetworkPolicy only)",
)];

/// What [`check`] finds in the routes, the policies and the Services:
/// the gated Services whose policy isn't accepted (problems), and the
/// backends' ports the Envoys reach without TLS (notes), but
/// [`BY_ADDRESS`]. A policy names a Service's ports by their name
/// (`sectionName`, a door), a route by their number, so the Services say
/// which is which; a policy without a `sectionName` covers every port.
pub fn findings(routes: &Value, policies: &Value, services: &Value) -> (Vec<String>, Vec<String>) {
    let port_of = |ns: &str, service: &str, name: &str| {
        services["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|s| s["metadata"]["namespace"] == ns && s["metadata"]["name"] == service)
            .flat_map(|s| s["spec"]["ports"].as_array().into_iter().flatten())
            .find(|p| p["name"] == name)
            .and_then(|p| p["port"].as_u64())
    };
    let mut problems = Vec::new();
    // (namespace/service, its port, or None for all of them)
    let mut gated = BTreeSet::new();
    for p in policies["items"].as_array().into_iter().flatten() {
        let ns = p["metadata"]["namespace"].as_str().unwrap_or_default();
        let accepted = p["status"]["ancestors"].as_array().is_some_and(|a| {
            !a.is_empty()
                && a.iter()
                    .all(|a| holds(a, "Accepted") && holds(a, "ResolvedRefs"))
        });
        let mut refused = BTreeSet::new();
        for t in p["spec"]["targetRefs"].as_array().into_iter().flatten() {
            let service = t["name"].as_str().unwrap_or_default();
            if !accepted && refused.insert(service) {
                problems.push(format!(
                    "{ns}/{service}: its BackendTLSPolicy isn't accepted (kubectl -n {ns} describe backendtlspolicy {})",
                    p["metadata"]["name"].as_str().unwrap_or_default()
                ));
            }
            let port = match t["sectionName"].as_str() {
                None => None,
                Some(name) => match port_of(ns, service, name) {
                    Some(port) => Some(port),
                    // A door the Service doesn't have covers nothing.
                    None => continue,
                },
            };
            gated.insert((format!("{ns}/{service}"), port));
        }
    }
    let mut plain = BTreeSet::new();
    for r in routes["items"].as_array().into_iter().flatten() {
        let ns = r["metadata"]["namespace"].as_str().unwrap_or_default();
        if !netpol::BEHIND_THE_EDGE.contains(&ns) || BY_ADDRESS.iter().any(|(n, _)| *n == ns) {
            continue;
        }
        let refs = r["spec"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|rule| rule["backendRefs"].as_array().into_iter().flatten());
        for b in refs {
            if b["kind"].as_str().is_some_and(|k| k != "Service") {
                continue;
            }
            let id = format!(
                "{}/{}",
                b["namespace"].as_str().unwrap_or(ns),
                b["name"].as_str().unwrap_or_default()
            );
            let port = b["port"].as_u64();
            if gated.contains(&(id.clone(), None)) || gated.contains(&(id.clone(), port)) {
                continue;
            }
            plain.insert(match port {
                Some(port) => format!("{id}:{port}"),
                None => id,
            });
        }
    }
    let notes = plain
        .into_iter()
        .map(|s| format!("{s}: the Envoys reach it without TLS, by its address alone"))
        .collect();
    (problems, notes)
}

/// A gate or a caller as it runs: its pod and container, and the
/// Certificate it serves (its Secret has the same name).
#[derive(Debug, Clone, PartialEq)]
struct Serving {
    namespace: String,
    pod: String,
    container: &'static str,
    certificate: String,
}

impl Serving {
    fn what(&self) -> String {
        format!("{}/{}'s {}", self.namespace, self.pod, self.container)
    }
}

/// Every running gate and caller in `pods`.
fn serving(pods: &Value) -> Vec<Serving> {
    let mut found = Vec::new();
    for pod in pods["items"].as_array().into_iter().flatten() {
        if pod["status"]["phase"] != "Running" || !pod["metadata"]["deletionTimestamp"].is_null() {
            continue;
        }
        for (container, volume) in [
            (GATE_CONTAINER, "mesh-tls"),
            (CALLER_CONTAINER, "mesh-caller-tls"),
        ] {
            let secret = pod["spec"]["volumes"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|v| v["name"] == volume)
                .and_then(|v| v["secret"]["secretName"].as_str());
            let (true, Some(secret)) = (has_container(pod, container), secret) else {
                continue;
            };
            let of = |key: &str| {
                pod["metadata"][key]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            };
            found.push(Serving {
                namespace: of("namespace"),
                pod: of("name"),
                container,
                certificate: secret.to_string(),
            });
        }
    }
    found
}

/// When the certificate an Envoy serves ends, by its last line on it
/// ([`SERVES`]) in `log`.
fn served_until(log: &str) -> Option<&str> {
    let line = log.lines().rev().find(|l| l.contains(SERVES))?;
    let (_, ends) = line.split_once(" ends=")?;
    ends.split_whitespace().next()
}

/// What is wrong with the certificate `envoy` serves, by its `log`: it has
/// to be the one its Secret has now. cert-manager keeps when that one ends
/// in the Certificate's status, to the second as Envoy says it, and two of
/// a service's never end at the same one, so no Secret is read.
fn behind(envoy: &Serving, certificates: &Value, log: &str) -> Option<String> {
    let what = envoy.what();
    let cert = certificates["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| {
            c["metadata"]["namespace"] == envoy.namespace.as_str()
                && c["spec"]["secretName"] == envoy.certificate.as_str()
        });
    let Some(has) = cert.and_then(|c| c["status"]["notAfter"].as_str()) else {
        return Some(format!(
            "{what}: its Certificate {} isn't there, or was never issued",
            envoy.certificate
        ));
    };
    match served_until(log) {
        Some(serves) if serves == has => None,
        Some(serves) => Some(format!(
            "{what} serves a certificate that ends {serves}, and its Secret {} has one that ends {has}",
            envoy.certificate
        )),
        None => Some(format!(
            "{what} doesn't say which certificate it serves (kubectl -n {} logs {} -c {})",
            envoy.namespace, envoy.pod, envoy.container
        )),
    }
}

/// Holds the certificate every running gate and caller serves against the
/// one its Secret has, and waits up to [`SERVES_WAIT_SECS`] for a pod just
/// started or a certificate just renewed. Returns how many it found, and
/// the problems left. Reads only.
async fn stale(ctx: &Ctx, cluster: &Cluster) -> Result<(usize, Vec<String>)> {
    let since = format!("--since={SERVES_WINDOW}");
    let end = tokio::time::Instant::now() + std::time::Duration::from_secs(SERVES_WAIT_SECS);
    let mut waited = false;
    loop {
        let pods = get_json(ctx, cluster, &["get", "pods", "-A"]).await?;
        let certificates =
            get_json(ctx, cluster, &["get", "certificates.cert-manager.io", "-A"]).await?;
        let envoys = serving(&pods);
        let logs = envoys.iter().map(|e| {
            kubectl(ctx, cluster)
                .args(["-n", &e.namespace, "logs", &e.pod, "-c", e.container])
                .arg(&since)
                .any_code()
                .read_only()
                .output()
        });
        let mut problems = Vec::new();
        for (envoy, log) in envoys
            .iter()
            .zip(futures_util::future::join_all(logs).await)
        {
            problems.extend(behind(envoy, &certificates, &log?.stdout));
        }
        if problems.is_empty() || tokio::time::Instant::now() >= end {
            return Ok((envoys.len(), problems));
        }
        if !waited {
            waited = true;
            ctx.log(&format!(
                "waiting up to {SERVES_WAIT_SECS}s for the certificates to get there:\n{}",
                problems.join("\n")
            ));
        }
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }
}

async fn check(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    if ctx.check() && ctx.deps_changed() {
        return Ok(Outcome::Skipped("checked once it is installed".into()));
    }
    if !cert_manager(ctx, cluster).await? {
        return Ok(Outcome::Skipped("cert-manager is not installed".into()));
    }
    let mut problems = Vec::new();
    let issuer = get_json(ctx, cluster, &["get", "clusterissuer", ISSUER]).await?;
    if !ready(&issuer, "Ready") {
        problems.push(format!("the ClusterIssuer {ISSUER} isn't ready"));
    }
    let proxy = get_json(
        ctx,
        cluster,
        &[
            "-n",
            envoy_gateway::NAMESPACE,
            "get",
            "envoyproxy",
            envoy_gateway::CLASS,
        ],
    )
    .await?;
    if proxy["spec"]["backendTLS"] != edge_backend_tls() {
        problems.push(format!(
            "the Envoys present no certificate to the backends: the EnvoyProxy {} has no \
             backendTLS (uz kube sync -t envoy_gateway)",
            envoy_gateway::CLASS
        ));
    }
    let mut routes = Vec::new();
    for kind in ROUTE_KINDS {
        let list = get_json(ctx, cluster, &["get", kind, "-A"]).await?;
        routes.extend(list["items"].as_array().cloned().unwrap_or_default());
    }
    let routes = json!({"items": routes});
    let policies = get_json(ctx, cluster, &["get", "backendtlspolicy", "-A"]).await?;
    let services = get_json(ctx, cluster, &["get", "service", "-A"]).await?;
    let (found, notes) = findings(&routes, &policies, &services);
    problems.extend(found);
    for note in &notes {
        ctx.note(note);
    }
    for (_, why) in BY_ADDRESS {
        ctx.log(&format!("by address by design: {why}"));
    }
    let (envoys, behind) = stale(ctx, cluster).await?;
    problems.extend(behind);
    if !problems.is_empty() {
        bail!("{}", problems.join("\n"));
    }
    let gated = policies["items"].as_array().map_or(0, Vec::len);
    ctx.log(&format!(
        "{gated} services take the Envoys by their certificate, {} still by address; \
         {envoys} gates and callers serve the certificate their Secret has",
        notes.len()
    ));
    Ok(Outcome::Ok)
}

/// The probe's pod, Certificate and Secret in each namespace with a gate,
/// and the service in its identity there, which no gate lets in.
const PROBE: &str = "uz-probe-mesh";
/// The probe's image: curl with OpenSSL, which opens TLS with a client
/// certificate or none, checks the gate's, and says which alert ended it.
pub const PROBE_IMAGE: &str = "docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c";
/// The probe's certificate lives the least cert-manager issues for; the
/// probe and the certificate are gone in a minute or two.
const PROBE_DURATION: &str = "1h";
/// Where the probe pod finds its certificate.
const PROBE_TLS_DIR: &str = "/tls";
/// How long the probe keeps trying a door it can't connect to: kube-router
/// takes a few seconds to count a new pod among the peers a NetworkPolicy
/// lets in, and turns it away until then.
const PROBE_SETTLE_SECS: u32 = 60;
/// How long one try may take.
const PROBE_TRY_SECS: u32 = 5;
/// The probe's user, `nobody`.
const PROBE_UID: u32 = 65534;
/// The two callers the probe is, as its output names them.
const NO_CERT: &str = "none";
const OWN_CERT: &str = "own";

/// One of a gate's doors as it runs: a pod's address and the door's port.
#[derive(Debug, Clone, PartialEq)]
pub struct Doorway {
    pub namespace: String,
    pub pod: String,
    pub ip: String,
    pub port: u16,
    /// The gate's Service's name in the cluster, which its certificate
    /// names ([`Gate::dns_names`]).
    pub host: String,
    /// Whether the door takes a PROXY protocol header before its TLS
    /// ([`Proxy::Pass`]): without one it turns anyone away before TLS.
    pub pass: bool,
    pub callers: Vec<String>,
}

impl Doorway {
    fn what(&self) -> String {
        format!("{}/{}'s gate on {}", self.namespace, self.pod, self.port)
    }

    /// The address curl connects to for the gate's name.
    fn connect_to(&self) -> String {
        if self.ip.contains(':') {
            format!("[{}]", self.ip)
        } else {
            self.ip.clone()
        }
    }
}

/// Whether `pod` has a gate: a native sidecar ([`Gate::sidecar`]) or a
/// container beside the app ([`Gate::container`]).
fn gated(pod: &Value) -> bool {
    has_container(pod, GATE_CONTAINER)
}

/// Whether `pod` runs a container `name`, a native sidecar or a plain one.
fn has_container(pod: &Value, name: &str) -> bool {
    ["initContainers", "containers"]
        .iter()
        .flat_map(|k| pod["spec"][*k].as_array().into_iter().flatten())
        .any(|c| c["name"] == name)
}

/// The ConfigMap of `pod`'s gate, when it has one.
pub fn gate_config(pod: &Value) -> Option<&str> {
    pod["spec"]["volumes"]
        .as_array()?
        .iter()
        .find(|v| gated(pod) && v["name"] == "mesh-config")?["configMap"]["name"]
        .as_str()
}

/// The app's port behind each door of a gate, by the door's, from the
/// gate's ConfigMap (the bootstrap [`Gate::envoy_config`] wrote).
pub fn app_ports(config: &Value) -> BTreeMap<u16, u16> {
    let envoy: Value = config["data"]["envoy.yaml"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    let port = |address: &Value| {
        let port = address["socket_address"]["port_value"].as_u64()?;
        u16::try_from(port).ok()
    };
    let resources = &envoy["static_resources"];
    let list = |k: &str| resources[k].as_array().into_iter().flatten();
    list("listeners")
        .filter_map(|l| {
            let to = &l["filter_chains"][0]["filters"][0]["typed_config"]["cluster"];
            let cluster = list("clusters").find(|c| c["name"] == *to)?;
            let endpoint = &cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0];
            Some((
                port(&l["address"])?,
                port(&endpoint["endpoint"]["address"])?,
            ))
        })
        .collect()
}

/// The doors of every running gate in `pods`, each read from its gate's
/// ConfigMap in `configs` (the bootstrap [`Gate::envoy_config`] wrote):
/// its port, its callers and whether it takes a PROXY header. A gate
/// whose ConfigMap isn't there is a problem.
pub fn doorways(pods: &Value, configs: &Value) -> (Vec<Doorway>, Vec<String>) {
    let mut doors = Vec::new();
    let mut problems = Vec::new();
    for pod in pods["items"].as_array().into_iter().flatten() {
        let ns = pod["metadata"]["namespace"].as_str().unwrap_or_default();
        let name = pod["metadata"]["name"].as_str().unwrap_or_default();
        let ip = pod["status"]["podIP"].as_str().unwrap_or_default();
        if !gated(pod)
            || pod["status"]["phase"] != "Running"
            || !pod["metadata"]["deletionTimestamp"].is_null()
            || ip.parse::<std::net::IpAddr>().is_err()
        {
            continue;
        }
        let config = gate_config(pod).unwrap_or_default();
        let envoy = configs["items"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|c| c["metadata"]["namespace"] == ns && c["metadata"]["name"] == config)
            .and_then(|c| c["data"]["envoy.yaml"].as_str())
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        let Some(envoy) = envoy else {
            problems.push(format!(
                "{ns}/{name}'s gate: its ConfigMap {config:?} isn't there to say its doors"
            ));
            continue;
        };
        let service = envoy["node"]["id"].as_str().unwrap_or_default();
        let host = format!("{service}.{ns}.svc.{TRUST_DOMAIN}");
        let listeners = envoy["static_resources"]["listeners"].as_array();
        for l in listeners.into_iter().flatten() {
            let Some(port) = l["address"]["socket_address"]["port_value"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
            else {
                continue;
            };
            let pass = l["listener_filters"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|f| f["name"] == "envoy.filters.listener.proxy_protocol");
            let callers = l["filter_chains"][0]["transport_socket"]["typed_config"]
                ["common_tls_context"]["combined_validation_context"]
                ["default_validation_context"]["match_typed_subject_alt_names"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|m| m["matcher"]["exact"].as_str().map(String::from))
                .collect();
            doors.push(Doorway {
                namespace: ns.into(),
                pod: name.into(),
                ip: ip.into(),
                port,
                host: host.clone(),
                pass,
                callers,
            });
        }
    }
    (doors, problems)
}

/// The script the probe pod runs: each door with no certificate and with
/// the probe's own, checking the gate's certificate against the CA and
/// its name, a line `mesh CALLER IP PORT CODE MESSAGE` for each with
/// curl's exit code and what it said. A door it can't connect to it tries
/// again until [`PROBE_SETTLE_SECS`] are up.
///
/// It speaks implicit FTPS, not HTTPS: an FTP client waits for the server
/// to speak first, so curl reads the gate's alert after the handshake.
/// Over HTTPS it writes its request straight away, and when the gate's
/// alert and close come first, all it says is a broken pipe.
pub fn probe_script(doors: &[Doorway]) -> String {
    let mut s = format!(
        r#"end=$(( $(date +%s) + {PROBE_SETTLE_SECS} ))
try() {{
  who=$1 ip=$2 port=$3 host=$4 to=$5 pass=$6
  set -- -sS -o /dev/null --max-time {PROBE_TRY_SECS} --tlsv1.3 --cacert {PROBE_TLS_DIR}/ca.crt --connect-to "$host:$port:$to:$port"
  [ "$pass" = 1 ] && set -- "$@" --haproxy-protocol
  [ "$who" = {OWN_CERT} ] && set -- "$@" --cert {PROBE_TLS_DIR}/tls.crt --key {PROBE_TLS_DIR}/tls.key
  while :; do
    msg=$(curl "$@" "ftps://$host:$port/" 2>&1)
    code=$?
    case $code in 7|28) if [ "$(date +%s)" -lt "$end" ]; then sleep 2; continue; fi ;; esac
    break
  done
  echo "mesh $who $ip $port $code $(echo "$msg" | tr '\n' ' ')"
}}
while read -r ip port host to pass; do
  try {NO_CERT} "$ip" "$port" "$host" "$to" "$pass"
  try {OWN_CERT} "$ip" "$port" "$host" "$to" "$pass"
done <<'EOF'
"#
    );
    for d in doors {
        s += &format!(
            "{} {} {} {} {}\n",
            d.ip,
            d.port,
            d.host,
            d.connect_to(),
            u8::from(d.pass)
        );
    }
    s += "EOF\n";
    s
}

/// Holds the probe's output against what every door should do: refuse
/// both callers with a TLS alert, after showing the gate's certificate.
/// `identity` is the probe's own. Returns how many tries it found, and
/// the problems.
pub fn probe_verdict(identity: &str, doors: &[Doorway], output: &str) -> (usize, Vec<String>) {
    let mut found = std::collections::BTreeMap::new();
    for line in output.lines() {
        let mut words = line.splitn(6, ' ');
        let (Some("mesh"), Some(who), Some(ip), Some(port), Some(code)) = (
            words.next(),
            words.next(),
            words.next(),
            words.next(),
            words.next(),
        ) else {
            continue;
        };
        let (Ok(port), Ok(code)) = (port.parse::<u16>(), code.parse::<u32>()) else {
            continue;
        };
        let msg = words.next().unwrap_or_default().trim().to_string();
        found.insert((who.to_string(), ip.to_string(), port), (code, msg));
    }
    let mut problems = Vec::new();
    for d in doors {
        for (who, with) in [
            (NO_CERT, "no certificate".to_string()),
            (OWN_CERT, format!("a certificate for {identity}")),
        ] {
            let what = d.what();
            match found.get(&(who.to_string(), d.ip.clone(), d.port)) {
                None => problems.push(format!("{what} wasn't tried with {with}")),
                // The gate's alert: certificate required, or unknown.
                Some((35 | 55 | 56, msg)) if msg.contains("alert") => {}
                Some((7, msg)) => problems.push(format!(
                    "{what} can't be reached from its own namespace, with {with}: {msg}"
                )),
                Some((28, msg)) => problems.push(format!(
                    "{what} neither refused {with} nor answered in {PROBE_TRY_SECS}s, as an app \
                     it let it in to would (or a NetworkPolicy drops the probe): {msg}"
                )),
                Some((60, msg)) => problems.push(format!(
                    "{what} doesn't show {}'s certificate from the CA: {msg}",
                    d.host
                )),
                Some((code, msg)) => problems.push(format!(
                    "{what} didn't refuse {with} with a TLS alert (curl {code}: {msg})"
                )),
            }
        }
    }
    (found.len(), problems)
}

/// The probe's certificate in `namespace`: from the CA, for an identity no
/// gate lets in, a client's only.
fn probe_certificate(namespace: &str) -> Value {
    let mut cert = certificate(namespace, PROBE, PROBE, &[]);
    cert["spec"]["duration"] = json!(PROBE_DURATION);
    cert["spec"]["usages"] = json!(["digital signature", "client auth"]);
    cert
}

/// The probe pod in `namespace`, trying `doors` with its certificate in
/// [`PROBE_TLS_DIR`]: no token, a user namespace of its own, and
/// Pod Security `restricted`, which a hardened cluster enforces.
fn probe_pod(namespace: &str, doors: &[Doorway]) -> Value {
    let mut pod =
        crate::kube::probe::pod(PROBE, namespace, None, None, PROBE_IMAGE, &json!([]), "");
    // Our own script, taking nothing from the internet: runc, where the
    // namespace requires gVisor of its pods (#238).
    pod["metadata"]["labels"][super::sandbox::NAMESPACE_LABEL] = json!(super::sandbox::EXEMPT);
    let spec = &mut pod["spec"];
    spec["securityContext"] = crate::kube::restricted_pod(PROBE_UID);
    spec["volumes"] = json!([{"name": "tls", "secret": {"secretName": PROBE}}]);
    let container = &mut spec["containers"][0];
    container["command"] = json!(["sh", "-c", probe_script(doors)]);
    let mut sc = restricted_container();
    sc["readOnlyRootFilesystem"] = json!(true);
    container["securityContext"] = sc;
    container["volumeMounts"] =
        json!([{"name": "tls", "mountPath": PROBE_TLS_DIR, "readOnly": true}]);
    pod
}

/// Probes `doors`, all in `namespace`, from a pod there: the namespace's
/// NetworkPolicy lets its own pods in, so what turns the probe away is the
/// gate. The Certificate, its Secret and the pod go either way.
async fn probe_namespace(
    context: &str,
    namespace: &str,
    doors: &[Doorway],
) -> Result<(usize, Vec<String>)> {
    use crate::kube::remote::{kubectl, kubectl_stdin};
    let id = identity(namespace, PROBE);
    if let Some(d) = doors.iter().find(|d| d.callers.contains(&id)) {
        bail!("{} lets the probe's identity {id} in", d.what());
    }
    let delete = |wait: &'static str| async move {
        kubectl(
            context,
            &[
                "-n",
                namespace,
                "delete",
                "certificate,secret",
                PROBE,
                "--ignore-not-found",
                wait,
            ],
        )
        .await
    };
    // One left by a run that was stopped.
    delete("--wait=true").await?;
    let run = async {
        kubectl_stdin(
            context,
            &["apply", "-f", "-"],
            &probe_certificate(namespace).to_string(),
        )
        .await?;
        let ready = kubectl(
            context,
            &[
                "-n",
                namespace,
                "wait",
                "certificate",
                PROBE,
                "--for=condition=Ready",
                "--timeout=60s",
            ],
        )
        .await;
        if let Err(e) = ready {
            bail!("the probe's certificate isn't ready: {e:#}");
        }
        let output =
            crate::kube::probe::run_pod(context, namespace, PROBE, &probe_pod(namespace, doors))
                .await?;
        Ok(probe_verdict(&id, doors, &output))
    };
    let found = run.await;
    let gone = delete("--wait=false").await;
    let found = found?;
    gone?;
    Ok(found)
}

async fn probe_gates(ctx: &Ctx, cluster: &Cluster) -> Result<Outcome> {
    if !cert_manager(ctx, cluster).await? {
        return Ok(Outcome::Skipped("cert-manager is not installed".into()));
    }
    let issuer = kubectl(ctx, cluster)
        .args([
            "get",
            "clusterissuer",
            ISSUER,
            "--ignore-not-found",
            "-o",
            "json",
        ])
        .read_only()
        .output()
        .await?;
    let ready = serde_json::from_str::<Value>(&issuer.stdout).is_ok_and(|i| ready(&i, "Ready"));
    if !ready {
        return Ok(Outcome::Skipped(format!(
            "the ClusterIssuer {ISSUER} isn't ready (mesh/check)"
        )));
    }
    let pods = get_json(ctx, cluster, &["get", "pods", "-A"]).await?;
    let namespaces: BTreeSet<&str> = pods["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| gated(p))
        .filter_map(|p| p["metadata"]["namespace"].as_str())
        .collect();
    let mut configs = Vec::new();
    for ns in &namespaces {
        let list = get_json(ctx, cluster, &["-n", ns, "get", "configmap"]).await?;
        configs.extend(list["items"].as_array().cloned().unwrap_or_default());
    }
    let (doors, mut problems) = doorways(&pods, &json!({"items": configs}));
    if doors.is_empty() && problems.is_empty() {
        return Ok(Outcome::Skipped("no gates to probe".into()));
    }
    let mut by_namespace: std::collections::BTreeMap<&str, Vec<Doorway>> = Default::default();
    for d in &doors {
        by_namespace
            .entry(d.namespace.as_str())
            .or_default()
            .push(d.clone());
    }
    let runs = by_namespace.iter().map(|(ns, doors)| async move {
        (*ns, probe_namespace(&cluster.context, ns, doors).await)
    });
    let mut tried = 0;
    for (ns, found) in futures_util::future::join_all(runs).await {
        match found {
            Ok((n, found)) => {
                tried += n;
                problems.extend(found);
            }
            Err(e) => problems.push(format!("{ns}: the probe didn't run: {e:#}")),
        }
    }
    let pods: BTreeSet<(&str, &str)> = doors
        .iter()
        .map(|d| (d.namespace.as_str(), d.pod.as_str()))
        .collect();
    ctx.note(&format!(
        "{tried} tries at {} door(s) of {} gated pod(s) in {} namespace(s), with no certificate \
         and with one for an identity no gate lets in",
        doors.len(),
        pods.len(),
        by_namespace.len()
    ));
    if !problems.is_empty() {
        bail!(
            "the gates don't all refuse the wrong caller:\n- {}",
            problems.join("\n- ")
        );
    }
    Ok(Outcome::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kube::restricted_violations;

    fn gate() -> Gate<'static> {
        Gate::behind_the_edge("clusterlean", "web", 8080)
    }

    #[test]
    fn a_gate_lets_in_its_callers_only_and_passes_on_to_the_app() {
        let config = gate().envoy_config();
        let tls = &config["static_resources"]["listeners"][0]["filter_chains"][0]["transport_socket"]
            ["typed_config"];
        assert_eq!(tls["require_client_certificate"], true);
        let ctx = &tls["common_tls_context"];
        assert_eq!(ctx["tls_params"]["tls_minimum_protocol_version"], "TLSv1_3");
        assert_eq!(
            ctx["combined_validation_context"]["default_validation_context"]["match_typed_subject_alt_names"],
            json!([{"san_type": "URI", "matcher": {
                "exact": "spiffe://cluster.local/ns/envoy-gateway-system/svc/envoy",
            }}])
        );
        let app = &config["static_resources"]["clusters"][0]["load_assignment"]["endpoints"][0]["lb_endpoints"]
            [0]["endpoint"]["address"]["socket_address"];
        assert_eq!(app["address"], "127.0.0.1");
        assert_eq!(app["port_value"], 8080);
    }

    #[test]
    fn each_sds_file_holds_one_secret() {
        let data = gate().config_data();
        for file in ["cert.yaml", "ca.yaml"] {
            let parsed: Value = serde_json::from_str(data[file].as_str().unwrap()).unwrap();
            assert_eq!(parsed["resources"].as_array().unwrap().len(), 1, "{file}");
        }
    }

    #[test]
    fn an_envoy_makes_the_move_that_has_it_read_its_certificate_again() {
        for (data, config, sidecar) in [
            (
                gate().config_data(),
                gate().envoy_config(),
                gate().sidecar(),
            ),
            (
                caller().config_data(),
                caller().envoy_config(),
                caller().sidecar(),
            ),
        ] {
            // What the secrets watch is its own directory, not the volume
            // the kubelet writes to: gVisor raises no event for that.
            for (file, kind) in [
                ("cert.yaml", "tls_certificate"),
                ("ca.yaml", "validation_context"),
            ] {
                let parsed: Value = serde_json::from_str(data[file].as_str().unwrap()).unwrap();
                assert_eq!(
                    parsed["resources"][0][kind]["watched_directory"]["path"], RUN_DIR,
                    "{file}"
                );
            }
            let mounts = sidecar["volumeMounts"].as_array().unwrap();
            let run = mounts.iter().find(|m| m["mountPath"] == RUN_DIR).unwrap();
            assert!(run.get("readOnly").is_none());
            let resources = &config["static_resources"];
            let find = |kind: &str, name: &str| {
                resources[kind]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|o| o["name"] == name)
                    .unwrap()
                    .clone()
            };
            let listener = find("listeners", "tick");
            let ticker = find("clusters", "tick");
            assert_eq!(
                ticker["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
                    ["pipe"]["path"],
                listener["address"]["pipe"]["path"]
            );
            assert_eq!(ticker["health_checks"][0]["no_traffic_interval"], "30s");
            // Neither it nor the admin API is on a port.
            assert!(listener["address"].get("socket_address").is_none());
            assert!(config["admin"]["address"].get("socket_address").is_none());
            assert_eq!(config["admin"]["allow_paths"], json!([{"exact": "/certs"}]));
        }
        assert!(tick_script().contains(r#"os.rename("/run/mesh/.tick", "/run/mesh/tick")"#));
    }

    #[test]
    fn the_check_names_an_envoy_that_serves_another_certificate_than_its_secrets() {
        let (web, _) = running(&gate(), "web-1", "10.42.2.6");
        let mut both = web.clone();
        let mut d = json!({"spec": {"template": {"spec": both["spec"]}}});
        caller().add_to(&mut d);
        both["spec"] = d["spec"]["template"]["spec"].clone();
        let mut gone = web.clone();
        gone["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        let envoys = serving(&json!({"items": [both, gone]}));
        assert_eq!(envoys.len(), 2, "{envoys:?}");
        assert_eq!(envoys[0].certificate, "mesh-web");
        assert_eq!(envoys[1].certificate, "mesh-caller-web");
        assert_eq!(envoys[1].container, "mesh-caller");

        let certs = json!({"items": [{
            "metadata": {"namespace": "clusterlean", "name": "mesh-web"},
            "spec": {"secretName": "mesh-web"},
            "status": {"notAfter": "2027-01-08T03:46:20Z"},
        }]});
        let line = |ends: &str| {
            format!(
                "[2027-01-01 03:47:11.394][6][info][lua] [source/extensions/filters/common/lua/lua.cc:28] \
                 script log: {SERVES} ends={ends} days=6 serial=477c57cb\n"
            )
        };
        let old = line("2027-01-03T11:46:20Z");
        let new = line("2027-01-08T03:46:20Z");
        let wrong = behind(&envoys[0], &certs, &old).unwrap();
        assert!(
            wrong.contains("clusterlean/web-1's mesh-gate serves"),
            "{wrong}"
        );
        assert!(wrong.contains("2027-01-03T11:46:20Z"), "{wrong}");
        // Its last line counts.
        assert_eq!(behind(&envoys[0], &certs, &format!("{old}{new}")), None);
        assert!(behind(&envoys[0], &certs, &format!("{new}{old}")).is_some());
        let silent = behind(&envoys[0], &certs, "[warning] something else\n").unwrap();
        assert!(silent.contains("doesn't say"), "{silent}");
        let lost = behind(&envoys[1], &certs, &new).unwrap();
        assert!(lost.contains("mesh-caller-web isn't there"), "{lost}");
    }

    #[test]
    fn the_policy_checks_the_gates_name_and_identity() {
        let objects = gate().objects();
        let policy = objects
            .iter()
            .find(|o| o["kind"] == "BackendTLSPolicy")
            .unwrap();
        let v = &policy["spec"]["validation"];
        assert_eq!(v["hostname"], "web.clusterlean.svc.cluster.local");
        assert_eq!(
            v["subjectAltNames"][0]["uri"],
            "spiffe://cluster.local/ns/clusterlean/svc/web"
        );
        assert_eq!(policy["spec"]["targetRefs"][0]["sectionName"], PORT_NAME);
        let cert = objects.iter().find(|o| o["kind"] == "Certificate").unwrap();
        assert_eq!(cert["spec"]["issuerRef"]["name"], ISSUER);
        assert_eq!(
            cert["spec"]["uris"][0],
            "spiffe://cluster.local/ns/clusterlean/svc/web"
        );
    }

    #[test]
    fn a_gated_pod_stays_restricted_and_rolls_on_a_new_config() {
        let mut d = json!({"spec": {"template": {"metadata": {"labels": {"a": "b"}}, "spec": {
            "securityContext": crate::kube::restricted_pod(1000),
            "containers": [{"name": "app", "image": "x",
                "securityContext": restricted_container()}],
        }}}});
        gate().add_to(&mut d);
        let spec = &d["spec"]["template"]["spec"];
        assert!(
            restricted_violations(spec).is_empty(),
            "{:?}",
            restricted_violations(spec)
        );
        assert_eq!(spec["initContainers"][0]["restartPolicy"], "Always");
        assert_eq!(spec["volumes"].as_array().unwrap().len(), 3);
        let before = d["spec"]["template"]["metadata"]["annotations"][CONFIG_ANNOTATION].clone();
        let mut other = gate();
        other.doors[0].callers.push(identity("mail", "stalwart"));
        let mut d2 = json!({"spec": {"template": {"spec": {}}}});
        other.add_to(&mut d2);
        assert_ne!(
            before,
            d2["spec"]["template"]["metadata"]["annotations"][CONFIG_ANNOTATION]
        );
    }

    fn caller() -> Caller<'static> {
        Caller {
            namespace: "clusterlean",
            name: "web",
            callees: vec![Callee {
                namespace: "mail",
                name: "stalwart",
                local_port: 465,
            }],
        }
    }

    #[test]
    fn a_caller_opens_mtls_to_the_callees_gate_and_checks_who_answers() {
        let config = caller().envoy_config();
        let listener = &config["static_resources"]["listeners"][0];
        assert_eq!(
            listener["address"]["socket_address"],
            json!({"address": "127.0.0.1", "port_value": 465})
        );
        let cluster = &config["static_resources"]["clusters"][0];
        let gate = &cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
            ["socket_address"];
        assert_eq!(gate["address"], "stalwart.mail.svc.cluster.local");
        assert_eq!(gate["port_value"], PORT);
        let tls = &cluster["transport_socket"]["typed_config"];
        assert_eq!(tls["sni"], "stalwart.mail.svc.cluster.local");
        let ctx = &tls["common_tls_context"];
        assert_eq!(ctx["tls_params"]["tls_minimum_protocol_version"], "TLSv1_3");
        assert_eq!(
            ctx["combined_validation_context"]["default_validation_context"]["match_typed_subject_alt_names"],
            json!([{"san_type": "URI", "matcher": {
                "exact": "spiffe://cluster.local/ns/mail/svc/stalwart",
            }}])
        );
        assert_eq!(ctx["tls_certificate_sds_secret_configs"][0]["name"], "cert");
        let objects = caller().objects();
        let cert = objects.iter().find(|o| o["kind"] == "Certificate").unwrap();
        assert_eq!(cert["spec"]["uris"][0], caller().identity());
        assert!(
            cert["spec"]["usages"]
                .as_array()
                .unwrap()
                .contains(&json!("client auth"))
        );
    }

    #[test]
    fn a_gate_of_the_clusters_own_callers_has_no_policy_for_the_edge() {
        let gate = Gate::new("mail", "stalwart", 465, vec![caller().identity()]);
        assert!(
            gate.objects()
                .iter()
                .all(|o| o["kind"] != "BackendTLSPolicy")
        );
    }

    #[test]
    fn a_gate_and_a_caller_share_a_pod_and_it_stays_restricted() {
        let mut d = json!({"spec": {"template": {"metadata": {}, "spec": {
            "securityContext": crate::kube::restricted_pod(1000),
            "containers": [{"name": "app", "image": "x",
                "securityContext": restricted_container()}],
        }}}});
        gate().add_to(&mut d);
        caller().add_to(&mut d);
        let spec = &d["spec"]["template"]["spec"];
        assert!(
            restricted_violations(spec).is_empty(),
            "{:?}",
            restricted_violations(spec)
        );
        let names: BTreeSet<&str> = spec["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["name"].as_str().unwrap())
            .collect();
        // Each Envoy has its own, its socket directory too.
        assert_eq!(names.len(), 6);
        let sidecar = &spec["initContainers"][1];
        assert_eq!(sidecar["name"], "mesh-caller");
        assert!(sidecar.get("ports").is_none());
        let annotations = &d["spec"]["template"]["metadata"]["annotations"];
        assert!(annotations[CALLER_CONFIG_ANNOTATION].is_string());
        assert!(annotations[CONFIG_ANNOTATION].is_string());
    }

    fn mail_gate() -> Gate<'static> {
        Gate::new("mail", "stalwart", 465, vec![caller().identity()]).with(Door::for_the_edge(
            "mesh-25",
            15025,
            25,
            Proxy::Pass,
        ))
    }

    #[test]
    fn a_gate_with_one_door_has_no_proxy_protocol() {
        let config = gate().envoy_config();
        let proxy = &config["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"];
        assert_eq!(
            proxy["upstream_connect_mode"],
            "ON_DOWNSTREAM_TLS_HANDSHAKE"
        );
        assert_eq!(config["static_resources"]["listeners"][0]["name"], "gate");
        assert!(
            config["static_resources"]["listeners"][0]
                .get("listener_filters")
                .is_none()
        );
        assert_eq!(config["static_resources"]["clusters"][0]["name"], "app");
        assert!(
            config["static_resources"]["clusters"][0]
                .get("transport_socket")
                .is_none()
        );
        assert_eq!(gate().service_ports(), vec![gate().service_port()]);
    }

    #[test]
    fn each_door_has_its_port_its_callers_and_its_app_port() {
        let mut g = mail_gate();
        g.doors[0].proxy = Proxy::Send;
        let config = g.envoy_config();
        let listeners = config["static_resources"]["listeners"].as_array().unwrap();
        let clusters = config["static_resources"]["clusters"].as_array().unwrap();
        // The two doors, and the tick after them.
        assert_eq!(listeners.len(), 3);
        assert_eq!(listeners[2]["name"], "tick");
        assert_eq!(
            listeners[1]["address"]["socket_address"]["port_value"],
            15025
        );
        let san = |l: &Value| {
            l["filter_chains"][0]["transport_socket"]["typed_config"]["common_tls_context"]
                ["combined_validation_context"]["default_validation_context"]
                ["match_typed_subject_alt_names"][0]["matcher"]["exact"]
                .clone()
        };
        assert_eq!(san(&listeners[0]), json!(caller().identity()));
        assert_eq!(san(&listeners[1]), json!(edge_identity()));
        assert_eq!(
            listeners[1]["filter_chains"][0]["filters"][0]["typed_config"]["cluster"],
            clusters[1]["name"]
        );
        assert_eq!(
            clusters[1]["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
                ["socket_address"]["port_value"],
            25
        );
        // Pass: the Envoys' header in, a header out; Send: a header out.
        assert_eq!(
            listeners[1]["listener_filters"][0]["name"],
            "envoy.filters.listener.proxy_protocol"
        );
        assert!(listeners[0].get("listener_filters").is_none());
        for c in &clusters[..2] {
            assert_eq!(
                c["transport_socket"]["name"],
                "envoy.transport_sockets.upstream_proxy_protocol"
            );
            assert_eq!(
                c["transport_socket"]["typed_config"]["config"]["version"],
                "V2"
            );
        }
    }

    #[test]
    fn the_policy_names_the_edges_doors_only() {
        let g = mail_gate();
        let objects = g.objects();
        let policy = objects
            .iter()
            .find(|o| o["kind"] == "BackendTLSPolicy")
            .unwrap();
        assert_eq!(
            policy["spec"]["targetRefs"],
            json!([{"group": "", "kind": "Service", "name": "stalwart", "sectionName": "mesh-25"}])
        );
        assert_eq!(g.edge_ports(), [15025]);
        let ports = g.service_ports();
        let names: Vec<&str> = ports.iter().map(|p| p["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["mesh", "mesh-25"]);
        let ports = g.sidecar()["ports"].clone();
        assert_eq!(ports[1], json!({"name": "mesh-25", "containerPort": 15025}));
        for d in &g.doors {
            assert!(d.name.len() <= 15, "{}", d.name);
        }
    }

    #[test]
    fn the_check_reads_tcp_and_tls_routes_but_not_dns() {
        let routes = json!({"items": [
            {"kind": "TCPRoute", "metadata": {"namespace": "mail"}, "spec": {"rules": [
                {"backendRefs": [{"name": "stalwart", "port": 15025}]}]}},
            {"kind": "HTTPRoute", "metadata": {"namespace": "mail"}, "spec": {"rules": [
                {"backendRefs": [{"name": "stalwart", "port": 8080}]}]}},
            {"kind": "TCPRoute", "metadata": {"namespace": "dns"}, "spec": {"rules": [
                {"backendRefs": [{"name": "pdns", "port": 53}]}]}},
            {"kind": "TLSRoute", "metadata": {"namespace": "registry"}, "spec": {"rules": [
                {"backendRefs": [{"name": "registry", "port": 5000}]}]}},
        ]});
        let ok = json!({"type": "Accepted", "status": "True"});
        let refs = json!({"type": "ResolvedRefs", "status": "True"});
        let policies = json!({"items": [{
            "metadata": {"namespace": "mail", "name": "stalwart"},
            "spec": {"targetRefs": [{"name": "stalwart", "sectionName": "mesh-25"}]},
            "status": {"ancestors": [{"conditions": [ok, refs]}]},
        }]});
        let services = json!({"items": [{
            "metadata": {"namespace": "mail", "name": "stalwart"},
            "spec": {"ports": [
                {"name": "http", "port": 8080},
                {"name": "mesh-25", "port": 15025},
            ]},
        }]});
        let (problems, notes) = findings(&routes, &policies, &services);
        assert!(problems.is_empty(), "{problems:?}");
        // The policy names the Service's door, not its plain port: a route
        // there is by address, though the Service has a policy.
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].starts_with("mail/stalwart:8080"), "{notes:?}");
        assert!(notes[1].starts_with("registry/registry:5000"), "{notes:?}");
    }

    #[test]
    fn the_check_names_plain_backends_and_unaccepted_policies() {
        let routes = json!({"items": [
            {"metadata": {"namespace": "clusterlean"}, "spec": {"rules": [
                {"backendRefs": [{"name": "web", "port": PORT}]}]}},
            {"metadata": {"namespace": "registry"}, "spec": {"rules": [
                {"backendRefs": [{"name": "registry", "port": 5000}]}]}},
            {"metadata": {"namespace": "evgnomon"}, "spec": {"rules": [
                {"backendRefs": [{"name": "web", "port": 80}]}]}},
        ]});
        let ok = json!({"type": "Accepted", "status": "True"});
        let refs = json!({"type": "ResolvedRefs", "status": "True"});
        let policies = json!({"items": [{
            "metadata": {"namespace": "clusterlean", "name": "web"},
            "spec": {"targetRefs": [{"name": "web"}]},
            "status": {"ancestors": [{"conditions": [ok, refs]}]},
        }]});
        let none = json!({"items": []});
        let (problems, notes) = findings(&routes, &policies, &none);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(notes.len(), 1);
        assert!(notes[0].starts_with("registry/registry"));

        let broken = json!({"items": [{
            "metadata": {"namespace": "clusterlean", "name": "web"},
            "spec": {"targetRefs": [{"name": "web"}]},
            "status": {"ancestors": [{"conditions": [ok]}]},
        }]});
        let (problems, _) = findings(&routes, &broken, &none);
        assert_eq!(problems.len(), 1);
    }

    /// A running pod of `gate` at `ip`, and the gate's ConfigMap.
    fn running(gate: &Gate, pod: &str, ip: &str) -> (Value, Value) {
        let mut d = json!({"spec": {"template": {"metadata": {}, "spec": {
            "containers": [{"name": "app", "image": "x"}],
        }}}});
        gate.add_to(&mut d);
        let pod = json!({
            "metadata": {"namespace": gate.namespace, "name": pod},
            "spec": d["spec"]["template"]["spec"],
            "status": {"phase": "Running", "podIP": ip},
        });
        let config = config_map(gate.namespace, &gate.object_name(), gate.config_data());
        (pod, config)
    }

    #[test]
    fn the_probe_finds_every_door_of_every_running_gate() {
        let (mail, mail_config) = running(&mail_gate(), "stalwart-1", "10.42.1.5");
        let (web, web_config) = running(&gate(), "web-1", "10.42.2.6");
        let mut gone = web.clone();
        gone["metadata"]["deletionTimestamp"] = json!("2026-01-01T00:00:00Z");
        let (lost, _) = running(&gate(), "web-2", "10.42.2.7");
        let plain = json!({"metadata": {"namespace": "dns", "name": "pdns"},
            "spec": {"containers": [{"name": "pdns"}]},
            "status": {"phase": "Running", "podIP": "10.42.3.1"}});
        let pods = json!({"items": [mail, web, gone, plain]});
        let configs = json!({"items": [mail_config, web_config.clone()]});
        let (doors, problems) = doorways(&pods, &configs);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(doors.len(), 3, "{doors:?}");
        assert_eq!(doors[0].port, PORT);
        assert!(!doors[0].pass);
        assert_eq!(doors[0].callers, [caller().identity()]);
        assert_eq!(doors[0].host, "stalwart.mail.svc.cluster.local");
        assert_eq!((doors[1].port, doors[1].pass), (15025, true));
        assert_eq!(doors[1].callers, [edge_identity()]);
        assert_eq!(doors[2].host, "web.clusterlean.svc.cluster.local");
        assert_eq!(doors[2].ip, "10.42.2.6");

        let (_, problems) = doorways(&json!({"items": [lost]}), &json!({"items": []}));
        assert_eq!(problems.len(), 1, "{problems:?}");
    }

    #[test]
    fn the_probe_tries_each_door_twice_and_sends_a_header_where_one_is_taken() {
        let (mail, config) = running(&mail_gate(), "stalwart-1", "10.42.1.5");
        let (doors, _) = doorways(&json!({"items": [mail]}), &json!({"items": [config]}));
        let s = probe_script(&doors);
        assert!(s.contains("--haproxy-protocol"));
        assert!(s.contains("--cert /tls/tls.crt --key /tls/tls.key"));
        assert!(s.contains("--cacert /tls/ca.crt"));
        assert!(s.ends_with(
            "<<'EOF'\n10.42.1.5 15443 stalwart.mail.svc.cluster.local 10.42.1.5 0\n\
             10.42.1.5 15025 stalwart.mail.svc.cluster.local 10.42.1.5 1\nEOF\n"
        ));
        let v6 = Doorway {
            ip: "fd00::5".into(),
            ..doors[0].clone()
        };
        assert_eq!(v6.connect_to(), "[fd00::5]");
    }

    #[test]
    fn a_door_must_refuse_both_callers_with_an_alert() {
        let (mail, config) = running(&mail_gate(), "stalwart-1", "10.42.1.5");
        let (doors, _) = doorways(&json!({"items": [mail]}), &json!({"items": [config]}));
        let id = identity("mail", PROBE);
        // What the gates say, as the probe found them on a cluster.
        let refused = "\
mesh none 10.42.1.5 15443 56 curl: (56) OpenSSL SSL_read: OpenSSL/3.5.10: error:0A00045C:SSL routines::tlsv13 alert certificate required, errno 0 
mesh own 10.42.1.5 15443 56 curl: (56) OpenSSL SSL_read: OpenSSL/3.5.10: error:0A000416:SSL routines::ssl/tls alert certificate unknown, errno 0 
mesh none 10.42.1.5 15025 55 curl: (55) OpenSSL SSL_write: error:0A00045C:SSL routines::tlsv13 alert certificate required 
mesh own 10.42.1.5 15025 56 curl: (56) OpenSSL SSL_read: error:0A000416:SSL routines::ssl/tls alert certificate unknown 
";
        let (tried, problems) = probe_verdict(&id, &doors, refused);
        assert_eq!(tried, 4);
        assert!(problems.is_empty(), "{problems:?}");

        let wrong = "\
mesh none 10.42.1.5 15443 0 
mesh own 10.42.1.5 15443 35 curl: (35) Recv failure: Connection reset by peer 
mesh none 10.42.1.5 15025 7 curl: (7) Failed to connect 
mesh own 10.42.1.5 15025 60 curl: (60) SSL certificate problem: unable to get local issuer certificate 
";
        let (_, problems) = probe_verdict(&id, &doors, wrong);
        assert_eq!(problems.len(), 4, "{problems:?}");
        let silent = "mesh none 10.42.1.5 15443 28 curl: (28) Operation timed out\n";
        let (_, quiet) = probe_verdict(&id, &doors, silent);
        assert!(
            quiet[0].contains("neither refused no certificate"),
            "{quiet:?}"
        );
        assert!(
            problems[0].contains("didn't refuse no certificate"),
            "{problems:?}"
        );
        assert!(
            problems[1]
                .contains("a certificate for spiffe://cluster.local/ns/mail/svc/uz-probe-mesh")
        );
        assert!(problems[2].contains("can't be reached"));
        assert!(problems[3].contains("doesn't show stalwart.mail.svc.cluster.local's certificate"));

        let (_, problems) = probe_verdict(&id, &doors, "");
        assert_eq!(problems.len(), 4);
        assert!(problems[0].contains("wasn't tried"));
    }

    #[test]
    fn the_probe_is_a_restricted_pod_with_a_clients_certificate_no_gate_takes() {
        let (mail, config) = running(&mail_gate(), "stalwart-1", "10.42.1.5");
        let (doors, _) = doorways(&json!({"items": [mail]}), &json!({"items": [config]}));
        let pod = probe_pod("mail", &doors);
        let spec = &pod["spec"];
        assert!(
            restricted_violations(spec).is_empty(),
            "{:?}",
            restricted_violations(spec)
        );
        assert_eq!(spec["automountServiceAccountToken"], false);
        assert_eq!(spec["volumes"][0]["secret"]["secretName"], PROBE);
        assert_eq!(spec["containers"][0]["command"][0], "sh");
        let cert = probe_certificate("mail");
        assert_eq!(cert["spec"]["secretName"], PROBE);
        assert_eq!(
            cert["spec"]["usages"],
            json!(["digital signature", "client auth"])
        );
        let id = cert["spec"]["uris"][0].as_str().unwrap();
        assert!(doors.iter().all(|d| !d.callers.iter().any(|c| c == id)));
    }
}
