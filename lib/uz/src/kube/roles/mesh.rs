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
//!   and passes the bytes on to the app on 127.0.0.1. Anything else fails
//!   the handshake. It reloads its certificate when cert-manager renews it.
//!   The namespace's `from-the-edge` NetworkPolicy then lets the Envoys in
//!   on the gate's port only.
//! * Between `worker` services (#191): the callee's gate lists the
//!   caller's identity, and the caller gets a [`Caller`], an Envoy in its
//!   own pods that takes plain bytes on 127.0.0.1 and opens mTLS to the
//!   callee's gate with the caller's certificate, checking the callee's
//!   identity. The app only changes where it connects: its own loopback.
//!   The callee's NetworkPolicy lets the caller in on the gate's port
//!   only. clusterlean's contact form reaches Stalwart's submission (465)
//!   this way, and VictoriaMetrics' dashboards sidecar RustFS (S3).
//!
//! Tasks:
//!
//! * `mesh/ca`: the CA and its ClusterIssuer, and the Envoys' client
//!   certificate, once cert-manager is there. `envoy_gateway/edge` gives
//!   the Envoys the certificate once its Secret is there.
//! * `mesh/check`: the CA is ready, the Envoys have their certificate, and
//!   every gated Service's `BackendTLSPolicy` is accepted; the backends'
//!   routes that still go to a plain port are named in a note.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::kube::cluster::Cluster;
use crate::kube::roles::{envoy_gateway, netpol};
use crate::kube::{apply, get_json, kubectl, restricted_container};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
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
/// Where the gate finds its config and its certificate.
const CONFIG_DIR: &str = "/etc/mesh/config";
const TLS_DIR: &str = "/etc/mesh/tls";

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

/// A service's gate: an Envoy in its pods that takes mTLS from `callers`
/// only and passes it on to the app's `app_port`.
#[derive(Debug, Clone)]
pub struct Gate<'a> {
    pub namespace: &'a str,
    /// The Service's name, and the service's in its identity.
    pub name: &'a str,
    pub app_port: u16,
    /// The identities let in ([`identity`], [`edge_identity`]).
    pub callers: Vec<String>,
}

impl Gate<'_> {
    /// The gate behind the edge: the Envoys are its only caller.
    pub fn behind_the_edge<'a>(namespace: &'a str, name: &'a str, app_port: u16) -> Gate<'a> {
        Gate {
            namespace,
            name,
            app_port,
            callers: vec![edge_identity()],
        }
    }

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

    /// The Envoy bootstrap: one listener on [`PORT`], TLS 1.3 with a
    /// client certificate from the CA naming one of the callers, passed on
    /// as bytes to the app. The certificate and the CA come over SDS from
    /// files in the Secret's directory, so a renewal is picked up.
    fn envoy_config(&self) -> Value {
        let callers: Vec<Value> = self.callers.iter().map(|c| uri(c)).collect();
        json!({
            "node": {"id": self.name, "cluster": self.namespace},
            "overload_manager": overload_manager(),
            "static_resources": {
                "listeners": [{
                    "name": "gate",
                    "address": {"socket_address": {"address": "0.0.0.0", "port_value": PORT}},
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
                                "stat_prefix": "gate",
                                "cluster": "app",
                            },
                        }],
                    }],
                }],
                "clusters": [{
                    "name": "app",
                    "type": "STATIC",
                    "connect_timeout": "5s",
                    "load_assignment": {"cluster_name": "app", "endpoints": [{"lb_endpoints": [{
                        "endpoint": {"address": {"socket_address": {
                            "address": "127.0.0.1", "port_value": self.app_port,
                        }}},
                    }]}]},
                }],
            },
        })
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
        if !self.callers.contains(&edge_identity()) {
            return objects;
        }
        objects.push(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "BackendTLSPolicy",
            "metadata": {"name": self.name, "namespace": self.namespace},
            "spec": {
                "targetRefs": [{
                    "group": "", "kind": "Service", "name": self.name, "sectionName": PORT_NAME,
                }],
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

    /// The Service's port to the gate.
    pub fn service_port(&self) -> Value {
        json!({"name": PORT_NAME, "port": PORT, "targetPort": PORT_NAME})
    }

    /// The annotation that rolls the pods on a new config, and its value.
    pub fn annotation(&self) -> (&'static str, String) {
        (CONFIG_ANNOTATION, self.config_hash())
    }

    /// The gate as a native sidecar: it starts before the app and stops
    /// after it, and the pod is ready once it listens.
    pub fn sidecar(&self) -> Value {
        let mut sidecar = sidecar("mesh-gate", "mesh");
        sidecar["ports"] = json!([{"name": PORT_NAME, "containerPort": PORT}]);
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
    pub fn volumes(&self) -> [Value; 2] {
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
        json!({
            "node": {"id": self.name, "cluster": self.namespace},
            "overload_manager": overload_manager(),
            "static_resources": {"listeners": listeners, "clusters": clusters},
        })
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
        sidecar("mesh-caller", "mesh-caller")
    }

    /// The sidecar's volumes.
    pub fn volumes(&self) -> [Value; 2] {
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

/// Where an Envoy finds a secret: the SDS file `file`, read again when the
/// Secret's directory changes (a renewal).
fn sds(file: &str) -> Value {
    json!({"path_config_source": {
        "path": format!("{CONFIG_DIR}/{file}"),
        "watched_directory": {"path": TLS_DIR},
    }})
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
/// (Envoy takes one resource per file).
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
        }})),
        "ca.yaml": secret("ca", json!({"validation_context": {
            "trusted_ca": {"filename": format!("{TLS_DIR}/ca.crt")},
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

/// An Envoy as a native sidecar, its files in the volumes `<volume>-config`
/// and `<volume>-tls` ([`volumes`]).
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
        ],
        "resources": {
            "requests": {"cpu": "5m", "memory": "24Mi"},
            "limits": {"memory": "96Mi"},
        },
        "securityContext": sc,
        "volumeMounts": [
            {"name": format!("{volume}-config"), "mountPath": CONFIG_DIR, "readOnly": true},
            {"name": format!("{volume}-tls"), "mountPath": TLS_DIR, "readOnly": true},
        ],
    })
}

/// A sidecar's volumes: the ConfigMap and the certificate's Secret, both
/// `object`.
fn volumes(volume: &str, object: &str) -> [Value; 2] {
    [
        json!({"name": format!("{volume}-config"), "configMap": {"name": object}}),
        json!({"name": format!("{volume}-tls"), "secret": {"secretName": object}}),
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
            "Check the backends take the Envoys by their certificate",
        )
        .tags(&["mesh", "security"])
        .after(["mesh/ca", envoy_gateway::READY])
        .after(envoy_gateway::SITE_ROLES)
        .run(move |ctx| async move { check(&ctx, &c).await }),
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

/// What [`check`] finds in the routes and the policies: the gated
/// Services whose policy isn't accepted (problems), and the backends'
/// Services the Envoys reach without TLS (notes).
pub fn findings(routes: &Value, policies: &Value) -> (Vec<String>, Vec<String>) {
    let mut problems = Vec::new();
    let mut gated = BTreeSet::new();
    for p in policies["items"].as_array().into_iter().flatten() {
        let ns = p["metadata"]["namespace"].as_str().unwrap_or_default();
        let accepted = p["status"]["ancestors"].as_array().is_some_and(|a| {
            !a.is_empty()
                && a.iter()
                    .all(|a| holds(a, "Accepted") && holds(a, "ResolvedRefs"))
        });
        for t in p["spec"]["targetRefs"].as_array().into_iter().flatten() {
            let service = t["name"].as_str().unwrap_or_default();
            if !accepted {
                problems.push(format!(
                    "{ns}/{service}: its BackendTLSPolicy isn't accepted (kubectl -n {ns} describe backendtlspolicy {})",
                    p["metadata"]["name"].as_str().unwrap_or_default()
                ));
            }
            gated.insert(format!("{ns}/{service}"));
        }
    }
    let mut plain = BTreeSet::new();
    for r in routes["items"].as_array().into_iter().flatten() {
        let ns = r["metadata"]["namespace"].as_str().unwrap_or_default();
        if !netpol::BEHIND_THE_EDGE.contains(&ns) {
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
            if !gated.contains(&id) {
                plain.insert(id);
            }
        }
    }
    let notes = plain
        .into_iter()
        .map(|s| format!("{s}: the Envoys reach it without TLS, by its address alone"))
        .collect();
    (problems, notes)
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
    let routes = get_json(ctx, cluster, &["get", "httproute", "-A"]).await?;
    let policies = get_json(ctx, cluster, &["get", "backendtlspolicy", "-A"]).await?;
    let (found, notes) = findings(&routes, &policies);
    problems.extend(found);
    for note in &notes {
        ctx.note(note);
    }
    if !problems.is_empty() {
        bail!("{}", problems.join("\n"));
    }
    let gated = policies["items"].as_array().map_or(0, Vec::len);
    ctx.log(&format!(
        "{gated} services take the Envoys by their certificate, {} still by address",
        notes.len()
    ));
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
        assert_eq!(spec["volumes"].as_array().unwrap().len(), 2);
        let before = d["spec"]["template"]["metadata"]["annotations"][CONFIG_ANNOTATION].clone();
        let mut other = gate();
        other.callers.push(identity("mail", "stalwart"));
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
        let gate = Gate {
            namespace: "mail",
            name: "stalwart",
            app_port: 465,
            callers: vec![caller().identity()],
        };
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
        assert_eq!(names.len(), 4);
        let sidecar = &spec["initContainers"][1];
        assert_eq!(sidecar["name"], "mesh-caller");
        assert!(sidecar.get("ports").is_none());
        let annotations = &d["spec"]["template"]["metadata"]["annotations"];
        assert!(annotations[CALLER_CONFIG_ANNOTATION].is_string());
        assert!(annotations[CONFIG_ANNOTATION].is_string());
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
        let (problems, notes) = findings(&routes, &policies);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(notes.len(), 1);
        assert!(notes[0].starts_with("registry/registry"));

        let broken = json!({"items": [{
            "metadata": {"namespace": "clusterlean", "name": "web"},
            "spec": {"targetRefs": [{"name": "web"}]},
            "status": {"ancestors": [{"conditions": [ok]}]},
        }]});
        let (problems, _) = findings(&routes, &broken);
        assert_eq!(problems.len(), 1);
    }
}
