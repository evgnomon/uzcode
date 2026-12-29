// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `mail`: your own mail server on the cluster, [Stalwart]
//! (`stalwartlabs/stalwart`): SMTP, submission, IMAP and JMAP in one.
//!
//! Its configuration and mail live on one Hetzner Cloud Volume from
//! [`hcloud_csi`](super::hcloud_csi), in the `hcloud-volumes` class, so
//! Stalwart can move to any Hetzner worker in the primary location and keep
//! them. It runs on worker nodes only, never on a control plane. Removing
//! the deployment leaves the volume; only deleting the claim deletes it.
//!
//! The web admin is on `https://<mail_host>/admin` through the edge
//! ([`envoy_gateway`](super::envoy_gateway)), with a Let's Encrypt
//! certificate from its `letsencrypt` ClusterIssuer. The mail ports (25, 465, 587, 993,
//! 995) are on the edge too (ADR-0001, Amendment 1): TCP listeners and
//! `TCPRoute`s that pass the bytes through to Stalwart, so TLS ends there
//! and no mail key sits in the ingress zone. Each route goes to a door of
//! Stalwart's gate ([`mesh`], [`MAIL_DOORS`], #193), where the Envoys
//! present their certificate, as they do to the HTTP backends. Envoy opens
//! each connection with the PROXY protocol (v2), before that TLS; the gate
//! takes the header once the handshake has let the Envoys in, and opens
//! Stalwart's connection with one naming the same client, so Stalwart
//! still sees the senders' real addresses for SPF, DMARC and its spam
//! checks. Stalwart's mail listeners take the header from the pod's
//! loopback alone ([`proxy_networks`]), where only the gate connects from:
//! no other pod can name a client's address. `mail/install` sets that as
//! the gate gets its doors, [`uz mail configure`](crate::mail::configure)
//! too, and `mail/verify` tells when they don't. The mail name points at the
//! edge (its ingress Floating IPs when it has them, which outlive the
//! nodes), while
//! Stalwart sends from the worker it runs on, which keeps the reverse DNS
//! and SPF. NetworkPolicies keep the namespace to the Envoys, on the gate's
//! doors (the web admin's too, [`WEB_DOOR`], #195), and to clusterlean's
//! contact form (#24), which comes through the gate too (#191): by its
//! certificate, onto submissions (465) and nothing else, from its own pods'
//! loopback. The gate opens that connection with a PROXY header naming the
//! form's pod, and the form's own TLS to Stalwart rides inside the gate's. Web
//! requests reach Stalwart from the Envoys themselves, so it takes the
//! client's address from `X-Forwarded-For` (`useXForwarded`), which the
//! edge writes itself and never takes from the client
//! ([`envoy_gateway::client_address`]). Its auto-ban and rate limits then
//! land on the client, not on the Envoy that passed the request on, which
//! would shut the mail name's web pages for everyone ([`proxy_bans`]).
//!
//! While k3s's Traefik still runs, the Envoys have no address, so the mail
//! ports stay a ServiceLB `LoadBalancer` with `externalTrafficPolicy:
//! Local` on the node Stalwart runs on, as before; the first run after
//! Traefik is off moves them. The same certificate is mounted at `/tls`
//! for those ports, and a renewed one restarts Stalwart on the next run.
//!
//! Stalwart resolves through its own unbound, a sidecar in its pod on
//! 127.0.0.1:5335: DNS blocklists like Spamhaus refuse queries that come
//! through public resolvers, which is where the cluster's DNS forwards to,
//! so the spam filter would get nothing from them.
//!
//! Stalwart keeps its settings in its own store, so the role puts the server
//! there, its setup wizard makes the domains and accounts, and
//! [`uz mail configure`](crate::mail::configure) does the rest: DNS, reverse
//! DNS, giving the mail ports the certificate and pointing Stalwart's
//! resolver at the sidecar.
//!
//! [Stalwart]: https://stalw.art
//!
//! Variables (`-e` or the user config):
//!
//! * `mail_host`: the name the server answers on, e.g. `mail.example.com`.
//!   Without it the role does nothing.
//! * `mail_size`: the volume size (default: 10Gi, Hetzner's smallest). It
//!   can grow later, never shrink: a bigger volume keeps its size.
//! * `mail_storage_class`: (default: `hcloud-volumes`).
//! * `mail_admin`: the recovery admin's login (default: `admin`).
//! * `mail_recovery_admin`: keep the recovery admin (default: true). Set it
//!   to false once you have an admin of your own.
//! * `mail_version`: the image tag (default: `v0.16`).
//! * `mail_node`: the worker Stalwart always runs on, e.g. `worker-1`. Its
//!   address is the mail name's, its reverse DNS and what SPF names, so
//!   pinning it means a new worker in the volume's location can never take
//!   Stalwart, and with it the mail, somewhere DNS doesn't point. Without
//!   it Stalwart may run on any worker there; `mail/verify` then tells when
//!   DNS no longer follows (`uz mail configure` fixes it). Once outgoing
//!   mail leaves from an egress Floating IP (`uz mail configure` adds one,
//!   #113), no worker's address is advertised: leave `mail_node` unset, as
//!   a pinned worker can't be rotated (`uz kube group verify` blocks it).
//!
//! The recovery admin's password is made once, at random, and kept in
//! mail/mail-admin: the secret is the source of truth, so changing it is
//! editing the secret and restarting the deployment.

use crate::configure::ctx::Ctx;
use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::vars::Vars;
use crate::kube::cloudflare;
use crate::kube::cluster::{CONTROL_PLANE, Cluster};
use crate::kube::groups::{self, EGRESS_ANNOTATION, EgressEntry};
use crate::kube::roles::envoy_gateway::{
    self, ISSUER, Leftovers, Passthrough, Port, Site, forget_traefik, release_lb,
};
use crate::kube::roles::forgejo::{bytes, volume_workers};
use crate::kube::roles::hcloud_csi::{DRIVER, GENERIC_CLASS, PROVIDER, PROVIDER_KEY};
use crate::kube::roles::{clusterlean, mesh, netpol, sandbox};
use crate::kube::{apply, get_json, kubectl, restricted_pod, unset, var};
use crate::mail::stalwart::Stalwart;
use crate::password::{self, Charset};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

pub const NAMESPACE: &str = "mail";
pub const NAME: &str = "stalwart";
const IMAGE: &str = "stalwartlabs/stalwart";
const CLAIM: &str = "mail-data";
pub const ADMIN_SECRET: &str = "mail-admin";
pub const TLS_SECRET: &str = "mail-tls";
/// Stalwart's plain HTTP listener: the web admin, JMAP, CalDAV and
/// CardDAV. The edge reaches it through [`WEB_DOOR`].
pub const HTTP_PORT: u16 = 8080;
/// The door of Stalwart's gate the Envoys reach [`HTTP_PORT`] through
/// (#195): its port's name and its port.
pub const WEB_DOOR: (&str, u16) = ("mesh-http", 15080);
/// What the edge's WAF (Coraza, see [`envoy_gateway`]) skips on the mail
/// name, before the Core Rule Set. JMAP calls carry mail people write
/// (code, shell lines, HTML), uploads carry attachments of any content
/// type, and CalDAV and CardDAV use WebDAV's methods (`PROPFIND`, `PUT`,
/// `REPORT`) with calendars and contacts in the body: the CRS would turn
/// them down (941*, 932*, 920420, 911100). The URI and headers are still
/// checked, and the user still signs in for each.
pub const WAF_DIRECTIVES: &[&str] = &[
    r#"SecRule REQUEST_FILENAME "@beginsWith /jmap" "id:10300,phase:1,pass,nolog,ctl:requestBodyAccess=Off,ctl:ruleRemoveById=920420""#,
    r#"SecRule REQUEST_FILENAME "@beginsWith /dav/" "id:10301,phase:1,pass,nolog,ctl:requestBodyAccess=Off,ctl:ruleRemoveById=911100,ctl:ruleRemoveById=920420""#,
    r#"SecRule REQUEST_FILENAME "@rx ^/\.well-known/(caldav|carddav)" "id:10302,phase:1,pass,nolog,ctl:ruleRemoveById=911100""#,
];
/// The image runs as this user; the volume is made writable for it.
const UID: u32 = 2000;
/// The Service with the mail ports, and their Gateway on the edge.
pub const MAIL_SERVICE: &str = "mail";
/// The mail ports the edge (or the nodes) answer on.
pub const MAIL_PORTS: [(&str, u16); 5] = [
    ("smtp", 25),
    ("submissions", 465),
    ("submission", 587),
    ("imaps", 993),
    ("pop3s", 995),
];
/// Implicit TLS submission, which the senders inside the cluster use.
pub const SUBMISSIONS_PORT: u16 = 465;

/// Who sends through Stalwart inside the cluster, not through the edge:
/// clusterlean's contact form (see `clusterlean_smtp_host`) and obs's
/// Alertmanager (see `obs_alert_mail`).
fn senders() -> Vec<mesh::Caller<'static>> {
    vec![clusterlean::caller(), super::obs::alerts_caller()]
}

/// The doors of Stalwart's gate for the Envoys, one for each mail port
/// (#193): (its port's name, its port, the mail port).
pub const MAIL_DOORS: [(&str, u16, u16); 5] = [
    ("mesh-25", 15025, 25),
    ("mesh-465", 15465, 465),
    ("mesh-587", 15587, 587),
    ("mesh-993", 15993, 993),
    ("mesh-995", 15995, 995),
];

/// Stalwart's gate: the senders, by their certificate, onto submissions
/// and nothing else (#191); on the edge (`edge`), the Envoys too, by
/// theirs, onto each mail port through a door of its own (#193), and onto
/// the web admin's port through [`WEB_DOOR`] (#195). There the
/// gate takes the Envoys' PROXY protocol header and opens Stalwart's
/// connection with one naming the same client, and opens the senders'
/// with one naming the sender: Stalwart takes the header from the pod's
/// loopback alone ([`proxy_networks`]), so every connection from there has
/// to start with one.
pub fn gate(edge: bool) -> mesh::Gate<'static> {
    let mut gate = mesh::Gate::new(
        NAMESPACE,
        NAME,
        SUBMISSIONS_PORT,
        senders().iter().map(mesh::Caller::identity).collect(),
    );
    if !edge {
        return gate;
    }
    gate.doors[0].proxy = mesh::Proxy::Send;
    for (name, door, port) in MAIL_DOORS {
        gate = gate.with(mesh::Door::for_the_edge(
            name,
            door,
            port,
            mesh::Proxy::Pass,
        ));
    }
    // Web requests carry the client in X-Forwarded-For, which the edge
    // writes: no PROXY header.
    gate.with(mesh::Door::for_the_edge(
        WEB_DOOR.0,
        WEB_DOOR.1,
        HTTP_PORT,
        mesh::Proxy::None,
    ))
}

/// The namespace's policies on the edge (#24): nothing comes in but the
/// Envoys, on the gate's doors, and the namespace's own pods.
fn edge_policies() -> Vec<Value> {
    vec![
        netpol::deny(NAMESPACE),
        envoy_gateway::edge_only_through(NAMESPACE, &[], &gate(true).edge_ports()),
        envoy_gateway::solver_policy(NAMESPACE),
    ]
}

/// The policy that lets the senders' namespaces in on the gate's port
/// only (#24, #191).
fn senders_policy() -> Value {
    netpol::allow(
        NAMESPACE,
        "from-the-senders",
        json!({"app": NAME}),
        netpol::Peers::Only(
            senders()
                .iter()
                .map(|c| netpol::namespace(c.namespace))
                .collect(),
        ),
        &[mesh::PORT],
    )
}

/// The label every node has with its name.
const HOSTNAME: &str = "kubernetes.io/hostname";
/// The pod annotation that restarts Stalwart when its certificate is renewed.
const TLS_ANNOTATION: &str = "uzcode.ai/tls-not-after";
/// Stalwart's own recursive resolver, a sidecar in its pod: DNS blocklists
/// (Spamhaus, ...) refuse queries that come through public resolvers, so
/// the spam filter asks the blocklists itself, through it.
pub const RESOLVER: &str = "resolver";
/// An unbound built without TCP Fast Open (no `--enable-tfo-client`; `unbound
/// -V` says so): on gVisor (#233) a TFO `sendmsg` fails with EINVAL, so its
/// TCP fallback - which the root's DNSKEY takes, truncated over UDP at
/// 1232 bytes - never got an answer and every lookup failed.
const RESOLVER_IMAGE: &str = "crazymax/unbound:1.26.1";
/// Where the resolver answers, inside the pod; above 1024, as it isn't root.
pub const RESOLVER_PORT: u16 = 5335;
/// The image's unbound user.
const RESOLVER_UID: u32 = 1500;
const RESOLVER_GID: u32 = 1500;
/// The pod annotation that restarts Stalwart when the resolver's config changes.
const RESOLVER_ANNOTATION: &str = "uzcode.ai/resolver-conf";
/// unbound's config: validating, recursive, caching, on the pod's loopback
/// only. It starts from unbound's own root hints, and validates with the
/// root's keys from the image (Alpine's `dnssec-root`, KSK-2017 and -2024):
/// the file is read-only, so a new key comes with a new image.
const RESOLVER_CONF: &str = "\
server:
    do-daemonize: no
    username: \"\"
    chroot: \"\"
    directory: \"/etc/unbound\"
    logfile: \"\"
    pidfile: \"\"
    verbosity: 1
    interface: 127.0.0.1
    port: 5335
    access-control: 127.0.0.0/8 allow
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes
    trust-anchor-file: /usr/share/dnssec-root/trusted-key.key
    harden-glue: yes
    harden-dnssec-stripped: yes
    edns-buffer-size: 1232
    prefetch: yes
    num-threads: 1
    so-sndbuf: 0
    msg-cache-size: 16m
    rrset-cache-size: 32m
";

/// Stalwart's `x:DnsResolver` that asks the [`RESOLVER`] sidecar, over UDP
/// and TCP: DANE wants a name server it can reach over TCP.
pub fn dns_resolver() -> Value {
    let server = |protocol: &str| json!({"address": "127.0.0.1", "port": RESOLVER_PORT, "protocol": protocol});
    // Stalwart's lists are maps keyed by their index.
    json!({"@type": "Custom", "servers": {"0": server("udp"), "1": server("tcp")}})
}

/// Whether Stalwart's `x:DnsResolver` asks the [`RESOLVER`] sidecar.
pub fn uses_resolver(current: &Value) -> bool {
    let servers: Vec<&Value> = match &current["servers"] {
        Value::Array(a) => a.iter().collect(),
        Value::Object(m) => m.values().collect(),
        _ => Vec::new(),
    };
    current["@type"] == "Custom"
        && !servers.is_empty()
        && servers
            .iter()
            .all(|s| s["address"] == "127.0.0.1" && s["port"] == RESOLVER_PORT)
}

/// Whether the deployment `deployment` runs the [`RESOLVER`] sidecar.
pub fn has_resolver(deployment: &Value) -> bool {
    deployment["spec"]["template"]["spec"]["initContainers"]
        .as_array()
        .is_some_and(|c| c.iter().any(|c| c["name"] == RESOLVER))
}

/// What the user decided, from the variables.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    pub host: Option<String>,
    pub size: String,
    pub class: String,
    pub admin: String,
    pub recovery_admin: bool,
    pub version: String,
    /// The worker Stalwart is pinned to.
    pub node: Option<String>,
    /// The mail ports are on the edge, not a `LoadBalancer`: Traefik is off.
    pub edge: bool,
    /// The RuntimeClass Stalwart runs with ([`sandbox::Settings::hostnet_class`],
    /// #30): gVisor with the host's sockets, so `kubectl port-forward`
    /// reaches its API, once every node has it, else none (runc).
    pub runtime_class: Option<String>,
}

impl Settings {
    pub fn load(vars: &Vars) -> Result<Settings> {
        let name = |v: Option<String>| {
            v.map(|n| n.trim().trim_end_matches('.').to_lowercase())
                .filter(|n| !n.is_empty())
        };
        let host = name(var(vars, "mail_host")?);
        Ok(Settings {
            host,
            size: var(vars, "mail_size")?.unwrap_or_else(|| "10Gi".into()),
            class: var(vars, "mail_storage_class")?.unwrap_or_else(|| GENERIC_CLASS.into()),
            admin: var(vars, "mail_admin")?.unwrap_or_else(|| "admin".into()),
            recovery_admin: var(vars, "mail_recovery_admin")?.unwrap_or(true),
            version: var(vars, "mail_version")?.unwrap_or_else(|| "v0.16".into()),
            node: name(var(vars, "mail_node")?),
            edge: false,
            runtime_class: None,
        })
    }

    /// Where the mail ports answer on the edge, with the PROXY protocol,
    /// each going to its door of Stalwart's gate ([`MAIL_DOORS`]).
    pub fn passthrough(&self) -> Passthrough<'static> {
        const PORTS: [Port<'static>; 5] = {
            let mut ports = [Port {
                name: "",
                port: 0,
                to: 0,
                udp: false,
            }; 5];
            let mut i = 0;
            while i < MAIL_PORTS.len() {
                ports[i] = Port {
                    name: MAIL_PORTS[i].0,
                    port: MAIL_PORTS[i].1,
                    to: MAIL_DOORS[i].1,
                    udp: false,
                };
                i += 1;
            }
            ports
        };
        Passthrough {
            namespace: NAMESPACE,
            name: MAIL_SERVICE,
            service: NAME,
            ports: &PORTS,
            proxy_protocol: true,
        }
    }

    /// Where the web admin answers on the edge: through the gate's
    /// [`WEB_DOOR`], or while Traefik serves it, on its own port.
    pub fn site(&self) -> Site<'_> {
        Site {
            namespace: NAMESPACE,
            name: NAME,
            host: self.host.as_deref().unwrap_or_default(),
            tls_secret: TLS_SECRET,
            service: NAME,
            port: if self.edge { WEB_DOOR.1 } else { HTTP_PORT },
            also: &[],
            moved: &[],
            staff: envoy_gateway::Staff::default(),
        }
    }

    /// Everything Stalwart is, as one kubectl `List`, with the claim at
    /// `size` and `tls` the current certificate's expiry, if there is one.
    pub fn manifest(&self, size: &str, tls: Option<&str>) -> Value {
        let host = self.host.as_deref().unwrap_or_default();
        let meta = |name: &str| json!({"name": name, "namespace": NAMESPACE});
        let secret = |key: &str| json!({"secretKeyRef": {"name": ADMIN_SECRET, "key": key}});
        let mut env =
            vec![json!({"name": "STALWART_PUBLIC_URL", "value": format!("https://{host}")})];
        if self.recovery_admin {
            env.extend([
                json!({"name": "ADMIN_USER", "valueFrom": secret("username")}),
                json!({"name": "ADMIN_PASSWORD", "valueFrom": secret("password")}),
                json!({"name": "STALWART_RECOVERY_ADMIN", "value": "$(ADMIN_USER):$(ADMIN_PASSWORD)"}),
            ]);
        }
        let mut ports = vec![json!({"name": "http", "containerPort": HTTP_PORT})];
        ports.extend(
            MAIL_PORTS
                .iter()
                .map(|(name, port)| json!({"name": name, "containerPort": port})),
        );
        let mut annotations = tls.map_or_else(|| json!({}), |t| json!({TLS_ANNOTATION: t}));
        annotations[RESOLVER_ANNOTATION] = json!(resolver_hash());
        let mut placement = vec![
            json!({"key": CONTROL_PLANE, "operator": "DoesNotExist"}),
            json!({"key": PROVIDER_KEY, "operator": "In", "values": [PROVIDER]}),
        ];
        if let Some(node) = &self.node {
            placement.push(json!({"key": HOSTNAME, "operator": "In", "values": [node]}));
        }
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
                    "metadata": {"labels": {"app": NAME}, "annotations": annotations},
                    "spec": {
                        // Workers only, and Hetzner Cloud ones, which volumes
                        // reach; the one in mail_node when it's set.
                        "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                            "nodeSelectorTerms": [{"matchExpressions": placement}]
                        }}},
                        "securityContext": restricted_pod(UID),
                        // Stalwart never calls the Kubernetes API.
                        "automountServiceAccountToken": false,
                        // A native sidecar: it starts, and answers, before
                        // Stalwart does, which checks its resolver at start.
                        "initContainers": [{
                            "name": RESOLVER,
                            "image": RESOLVER_IMAGE,
                            "restartPolicy": "Always",
                            "command": ["unbound", "-d", "-c", "/etc/unbound/pod/unbound.conf"],
                            "securityContext": {
                                "allowPrivilegeEscalation": false,
                                "capabilities": {"drop": ["ALL"]},
                                "runAsUser": RESOLVER_UID,
                                "runAsGroup": RESOLVER_GID,
                            },
                            // From inside the pod: it answers on the pod's
                            // loopback only, which the kubelet doesn't reach.
                            // localhost is unbound's own, so no recursion.
                            "startupProbe": {
                                "exec": {"command": [
                                    "drill", "-p", RESOLVER_PORT.to_string(), "@127.0.0.1", "localhost",
                                ]},
                                "periodSeconds": 2,
                                "failureThreshold": 30,
                            },
                            "volumeMounts": [
                                {"name": RESOLVER, "mountPath": "/etc/unbound/pod", "readOnly": true},
                            ],
                            "resources": {
                                "requests": {"cpu": "10m", "memory": "32Mi"},
                                "limits": {"memory": "256Mi"},
                            },
                        }],
                        "containers": [{
                            "name": NAME,
                            "image": format!("{IMAGE}:{}", self.version),
                            // The image's binary carries the file capability
                            // cap_net_bind_service, and the kernel refuses to
                            // exec it (EPERM) unless it's in the bounding set;
                            // restricted allows adding this one.
                            "securityContext": {
                                "allowPrivilegeEscalation": false,
                                "capabilities": {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]},
                            },
                            "ports": ports,
                            "env": env,
                            "volumeMounts": [
                                {"name": "data", "mountPath": "/etc/stalwart", "subPath": "etc"},
                                {"name": "data", "mountPath": "/var/lib/stalwart", "subPath": "data"},
                                {"name": "tls", "mountPath": "/tls", "readOnly": true},
                            ],
                            "readinessProbe": {"tcpSocket": {"port": HTTP_PORT}},
                            "resources": {
                                "requests": {"cpu": "100m", "memory": "256Mi"},
                                "limits": {"memory": "2Gi"},
                            },
                        }],
                        "volumes": [
                            {"name": "data", "persistentVolumeClaim": {"claimName": CLAIM}},
                            // cert-manager makes it once the name resolves.
                            {"name": "tls", "secret": {"secretName": TLS_SECRET, "optional": true}},
                            {"name": RESOLVER, "configMap": {"name": RESOLVER}},
                        ],
                    },
                },
            },
        });
        let gate = gate(self.edge);
        gate.add_to(&mut deployment);
        sandbox::put_on(
            &mut deployment["spec"]["template"]["spec"],
            self.runtime_class.as_deref(),
        );
        let mut web_ports =
            vec![json!({"name": "http", "port": HTTP_PORT, "targetPort": HTTP_PORT})];
        web_ports.extend(gate.service_ports());
        let web = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta(NAME),
            "spec": {"selector": {"app": NAME}, "ports": web_ports},
        });
        let mut mail = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta(MAIL_SERVICE),
            "spec": {
                "selector": {"app": NAME},
                "ports": MAIL_PORTS.iter().map(|(name, port)| json!(
                    {"name": name, "port": port, "targetPort": port, "protocol": "TCP"}
                )).collect::<Vec<_>>(),
            },
        });
        let resolver = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": meta(RESOLVER),
            "data": {"unbound.conf": RESOLVER_CONF},
        });
        let mut items = vec![claim, resolver, deployment, web];
        items.extend(gate.objects());
        if self.edge {
            // The mail ports' own Service stays, for the namespace's pods:
            // the edge goes to the gate's doors on Stalwart's.
            items.push(mail);
            items.extend(self.passthrough().objects());
            items.extend(edge_policies());
            items.push(senders_policy());
            // Stalwart goes by X-Forwarded-For, so only the edge writes it.
            items.push(envoy_gateway::client_address(NAMESPACE, NAME));
        } else {
            mail["spec"]["type"] = json!("LoadBalancer");
            // Keeps the senders' addresses, which SPF and spam checks need.
            mail["spec"]["externalTrafficPolicy"] = json!("Local");
            items.push(mail);
        }
        // On the edge, the web admin's connection limit comes with its
        // client_address policy: a Gateway takes one.
        let limit = envoy_gateway::connection_limit_name(NAME);
        items.extend(
            self.site()
                .objects()
                .into_iter()
                .filter(|o| !(self.edge && o["metadata"]["name"] == limit.as_str())),
        );
        json!({"apiVersion": "v1", "kind": "List", "items": items})
    }
}

/// A short hash of [`RESOLVER_CONF`], so a change to it restarts the pod.
fn resolver_hash() -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(RESOLVER_CONF.as_bytes())[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Where the mail name points on the edge of `context`: its ingress
/// Floating IPs in groups.yaml ([`groups::edge_ips`]), where the web names
/// point too, which go to each replacement node and which the Envoys'
/// Service answers on itself ([`envoy_gateway::Settings::edge_ips`]), else
/// `answering`, the Envoys' `LoadBalancer` addresses: the ingress nodes'
/// own, which a replacement changes (#148).
pub fn edge_targets(context: &str, answering: Vec<IpAddr>) -> Result<Vec<IpAddr>> {
    let ips = groups::context_edge_ips(context)?;
    Ok(if ips.is_empty() { answering } else { ips })
}

/// k3s's `--cluster-cidr` when it isn't given, for each family.
const K3S_CLUSTER_CIDR: [&str; 2] = ["10.42.0.0/16", "fd00:42::/56"];

/// The networks Stalwart's mail listeners take the PROXY protocol from:
/// the pod's loopback, where its gate connects from ([`gate`], #193). The
/// gate believes the Envoys' header only from a caller that passed its
/// TLS with their certificate, and writes the senders' itself, so no pod
/// can name a client's address any more. Before the gate, the listeners
/// took it from the cluster's whole pod network ([`cluster_networks`]),
/// and any pod that reached them could name any address.
pub const PROXY_NETWORKS: [&str; 1] = ["127.0.0.0/8"];

/// [`PROXY_NETWORKS`], as Stalwart's listeners list them.
pub fn proxy_networks() -> Vec<String> {
    PROXY_NETWORKS.iter().map(|n| n.to_string()).collect()
}

/// Whether Stalwart's deployment `deployment` has the gate's doors for the
/// Envoys, so its mail listeners can take the PROXY protocol from the
/// gate alone: before that, the Envoys connect from the pod network.
pub fn gated(deployment: &Value) -> bool {
    let door = MAIL_DOORS[0].0;
    deployment["spec"]["template"]["spec"]["initContainers"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|c| c["ports"].as_array().into_iter().flatten())
        .any(|p| p["name"] == door)
}

/// The cluster's pod networks: k3s's `--cluster-cidr`, as a server's
/// `k3s.io/node-args` names it, else k3s's default for each family the
/// nodes' pods have, plus any node's pod network outside those. Empty when
/// no node has a pod network.
pub fn cluster_networks(cluster: &Cluster) -> Vec<String> {
    let pods = pod_networks(cluster);
    if pods.is_empty() {
        return pods;
    }
    let given: Vec<String> = cluster
        .nodes
        .iter()
        .filter(|n| n.control_plane)
        .find_map(|n| cluster_cidr(n.annotations.get("k3s.io/node-args")?))
        .unwrap_or_else(|| {
            K3S_CLUSTER_CIDR
                .iter()
                .filter(|net| pods.iter().any(|p| same_family(p, net)))
                .map(|net| net.to_string())
                .collect()
        });
    let mut nets = given.clone();
    nets.extend(
        pods.into_iter()
            .filter(|p| !given.iter().any(|net| covers(net, p))),
    );
    nets.sort();
    nets.dedup();
    nets
}

/// `--cluster-cidr` in k3s's `k3s.io/node-args` annotation (a JSON list
/// of the server's arguments, its config file's included).
fn cluster_cidr(args: &str) -> Option<Vec<String>> {
    let args: Vec<String> = serde_json::from_str(args).ok()?;
    let value = args.iter().enumerate().find_map(|(i, a)| {
        if a == "--cluster-cidr" {
            args.get(i + 1).cloned()
        } else {
            a.strip_prefix("--cluster-cidr=").map(str::to_string)
        }
    })?;
    let nets: Vec<String> = value
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect();
    (!nets.is_empty()).then_some(nets)
}

/// Whether two networks are of one family (IPv4 or IPv6).
fn same_family(a: &str, b: &str) -> bool {
    a.contains(':') == b.contains(':')
}

/// Whether network `net` holds all of network `cidr`.
fn covers(net: &str, cidr: &str) -> bool {
    let len = |n: &str| n.split_once('/').and_then(|(_, l)| l.parse::<u32>().ok());
    let (Some(outer), Some(inner)) = (len(net), len(cidr)) else {
        return false;
    };
    let Some(Ok(start)) = cidr.split_once('/').map(|(a, _)| a.parse::<IpAddr>()) else {
        return false;
    };
    inner >= outer && in_network(start, net)
}

/// The trusted networks a Stalwart listener has (`overrideProxyTrustedNetworks`).
pub fn listener_networks(listener: &Value) -> Vec<String> {
    let mut nets: Vec<String> = listener["overrideProxyTrustedNetworks"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(_, on)| **on == json!(true))
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    nets.sort();
    nets
}

/// Entries of a Stalwart list, as (id, address).
pub type Entries = Vec<(String, String)>;

/// What keeps Stalwart's auto-ban off the clients and on the edge, as
/// (id, address) of each: the entries of its allowed list (`x:AllowedIp`)
/// that are a node's pod network (`pods`), and its bans (`x:BlockedIp`) on
/// an address in the Envoys' networks `envoys`.
///
/// Web requests reach Stalwart from the Envoy that passed them on. Until
/// it went by `X-Forwarded-For`, a scanner probing the mail name through
/// the edge got that Envoy banned for `portScanning`, and with it every
/// web request to the mail name (webmail, JMAP), so uz put the Envoys'
/// networks in the allowed list. Allowed addresses skip the auto-ban and
/// the HTTP rate limits, so everything through the edge did too, password
/// guessing on webmail included: those entries go. A ban on an Envoy is
/// lifted, as a scan from before the change may have left one. The mail
/// ports were never hit: their PROXY protocol carries the client's address.
pub fn proxy_bans(
    envoys: &[String],
    pods: &[String],
    allowed: &[Value],
    blocked: &[Value],
) -> (Entries, Entries) {
    let entry = |v: &Value| {
        let address = v["address"].as_str()?;
        Some((
            v["id"].as_str().unwrap_or_default().to_string(),
            address.to_string(),
        ))
    };
    let stale = allowed
        .iter()
        .filter_map(entry)
        .filter(|(_, a)| pods.contains(a))
        .collect();
    let banned = blocked
        .iter()
        .filter_map(entry)
        .filter(|(_, a)| {
            a.parse::<IpAddr>()
                .is_ok_and(|ip| envoys.iter().any(|n| in_network(ip, n)))
        })
        .collect();
    (stale, banned)
}

/// The addresses of `entries`, for a message.
fn addresses(entries: &[(String, String)]) -> String {
    entries
        .iter()
        .map(|(_, a)| a.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Every node's pod networks: what the allowed list may still hold from
/// before Stalwart went by `X-Forwarded-For` ([`proxy_bans`]).
pub fn pod_networks(cluster: &Cluster) -> Vec<String> {
    let mut nets: Vec<String> = cluster
        .nodes
        .iter()
        .flat_map(|n| n.pod_cidrs.iter().cloned())
        .collect();
    nets.sort();
    nets.dedup();
    nets
}

/// Whether Stalwart's `x:Http` takes the client's address from
/// `X-Forwarded-For`.
pub fn uses_forwarded(http: &Value) -> bool {
    http["useXForwarded"] == json!(true)
}

/// Whether `ip` is in `cidr` (`10.42.5.0/24`, or one address).
fn in_network(ip: IpAddr, cidr: &str) -> bool {
    let Some((net, len)) = cidr.split_once('/') else {
        return cidr.parse::<IpAddr>().is_ok_and(|n| n == ip);
    };
    let (Ok(net), Ok(len)) = (net.parse::<IpAddr>(), len.parse::<u32>()) else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) if len <= 32 => {
            let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) if len <= 128 => {
            let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// Has Stalwart take the client's address from `X-Forwarded-For`, takes
/// the nodes' networks off its allowed list and lifts its bans on the
/// Envoys `envoys` ([`proxy_bans`]). Whether it changed anything.
///
/// Only once the edge writes that header itself (`edge_ready`,
/// [`envoy_gateway::client_address`]): before that, a client could name
/// any address in it. Until then the allowed list stays as it is, so a
/// scan through the edge can't get the Envoys banned.
async fn forward_clients(
    ctx: &Ctx,
    stalwart: &Stalwart,
    envoys: &[String],
    pods: &[String],
    edge_ready: bool,
) -> Result<bool> {
    let forwarded = uses_forwarded(&stalwart.singleton("x:Http").await?);
    let allowed = stalwart.get("x:AllowedIp").await?;
    let blocked = stalwart.get("x:BlockedIp").await?;
    let (mut stale, banned) = proxy_bans(envoys, pods, &allowed, &blocked);
    let forward = !forwarded && edge_ready;
    if !forwarded && !edge_ready {
        stale.clear();
    }
    if !forward && stale.is_empty() && banned.is_empty() {
        return Ok(false);
    }
    if forward {
        ctx.log("Stalwart takes the client's address from X-Forwarded-For, which the edge writes");
    }
    if !stale.is_empty() {
        ctx.log(&format!(
            "Stalwart's auto-ban and rate limits cover {} again (off its allowed list)",
            addresses(&stale)
        ));
    }
    if !banned.is_empty() {
        ctx.log(&format!(
            "Stalwart lifts its bans on the Envoys at {}",
            addresses(&banned)
        ));
    }
    if ctx.check() {
        return Ok(true);
    }
    // All of it takes effect together, on the reload below.
    if forward {
        stalwart
            .update("x:Http", "singleton", json!({"useXForwarded": true}))
            .await?;
    }
    for (id, _) in &stale {
        stalwart.destroy("x:AllowedIp", id).await?;
    }
    for (id, _) in &banned {
        stalwart.destroy("x:BlockedIp", id).await?;
    }
    // Stalwart keeps its settings and both lists in memory until told to
    // read them again.
    for action in ["ReloadSettings", "ReloadBlockedIps"] {
        stalwart
            .create("x:Action", json!({"@type": action}))
            .await?;
    }
    Ok(true)
}

/// The mail port a Stalwart listener binds, if it binds one.
pub fn mail_port(listener: &Value) -> Option<u16> {
    let binds = listener["bind"].as_object()?;
    MAIL_PORTS.iter().map(|(_, p)| *p).find(|port| {
        binds
            .keys()
            .any(|a| a.rsplit(':').next() == Some(&port.to_string()))
    })
}

pub fn tasks(
    plan: &mut Plan,
    cluster: &Arc<Cluster>,
    vars: &Vars,
    runtime_class: Option<String>,
) -> Result<()> {
    let settings = Arc::new(Settings {
        edge: !cluster.traefik(),
        runtime_class,
        ..Settings::load(vars)?
    });
    let start = plan.tasks().len();

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "mail/report",
            "Plan the mail server: its name, volume and ports",
        )
        .tags(&["mail"])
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
        Task::new("mail/namespace", "Create the mail namespace")
            .tags(&["mail"])
            .after(["mail/report"])
            .run(move |ctx| async move { apply(&ctx, &c, &namespace).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new("mail/admin", "Keep the recovery admin in mail/mail-admin")
            .tags(&["mail"])
            .after(["mail/namespace"])
            .run(move |ctx| async move { admin(&ctx, &c, &s).await }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new("mail/install", "Run Stalwart on its Hetzner Volume")
            .tags(&["mail"])
            .after([
                "mail/admin",
                // Its volume needs the driver and the storage class.
                "hcloud_csi/storage-classes",
                // Its Gateway needs the class.
                envoy_gateway::READY,
                // Its gate's certificate comes from the mesh's CA.
                "mesh/ca",
                // Its pod may name the RuntimeClass.
                sandbox::READY,
            ])
            .run(move |ctx| async move { install(&ctx, &c, &s).await }),
    );

    let c = cluster.clone();
    plan.add(
        Task::new(
            "mail/traefik",
            "Delete what Traefik served the web admin with",
        )
        .tags(&["mail"])
        .after(["mail/install"])
        .when(
            !cluster.traefik(),
            "Traefik still runs, and serves the web admin until it is off",
        )
        .run(move |ctx| async move {
            let left = Leftovers {
                namespace: NAMESPACE,
                ingresses: &[NAME],
                traefik: &[("middleware.traefik.io", envoy_gateway::TRAEFIK_REDIRECT)],
                gateways: &[NAME],
            };
            forget_traefik(&ctx, &c, &left).await
        }),
    );

    let (c, s) = (cluster.clone(), settings.clone());
    plan.add(
        Task::new(
            "mail/verify",
            "Check Stalwart runs on its Hetzner Volume and has its certificate",
        )
        .tags(&["mail"])
        .after(["mail/install", "mail/traefik"])
        .run(move |ctx| async move { verify(&ctx, &c, &s).await }),
    );

    plan.gate(
        start,
        settings.host.is_some(),
        &unset(cluster, "mail_host", "mail.example.com"),
    );
    Ok(())
}

async fn report(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let host = s.host.clone().unwrap_or_default();
    ctx.note(&format!(
        "https://{host}/admin, Stalwart {} with {} on {} (claim {NAMESPACE}/{CLAIM})",
        s.version, s.size, s.class
    ));
    let ports = MAIL_PORTS.map(|(_, p)| p.to_string()).join(", ");
    if s.edge {
        ctx.note(&format!(
            "mail ports {ports} on the edge, passed through with the PROXY protocol"
        ));
    } else {
        ctx.note(&format!(
            "mail ports {ports} on the node Stalwart runs on, until Traefik is off and \
             they move to the edge"
        ));
    }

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
    let egress = mail_egress(cluster);
    if let Some(node) = &s.node {
        if usable.contains(node) {
            ctx.note(&format!("pinned to {node} (mail_node)"));
            if let Some(ip) = &egress {
                ctx.note(&format!(
                    "warning: mail leaves from the egress IP {ip}, so the pin isn't needed, \
                     and it keeps {node} from being rotated: unset mail_node"
                ));
            }
        } else {
            problems.push(format!(
                "mail_node is {node}, which is not a Hetzner Cloud worker{place} that the \
                 volume reaches; pick one of: {}",
                if usable.is_empty() {
                    "none".into()
                } else {
                    usable.join(", ")
                }
            ));
        }
    }
    match usable.len() {
        0 => problems.push(format!(
            "Stalwart runs on Hetzner Cloud workers only, and there is none{place}: \
             add a worker there, or pick a class in a location that has one \
             (mail_storage_class)"
        )),
        1 => ctx.note(&format!(
            "warning: {} is the only worker{place}: if it goes down, mail waits \
             for it, since its volume never leaves that location",
            usable[0]
        )),
        _ if s.node.is_none() && egress.is_some() => ctx.note(&format!(
            "runs on the workers{place}: {}; mail leaves from the egress IP {}, \
             wherever it runs",
            usable.join(", "),
            egress.as_deref().unwrap_or_default()
        )),
        _ if s.node.is_none() => ctx.note(&format!(
            "runs on the workers{place}: {}; it can move between them, and the mail \
             name and reverse DNS only follow with `uz mail configure`, so consider \
             pinning it with mail_node",
            usable.join(", ")
        )),
        _ => {}
    }

    if problems.is_empty() {
        return Ok(Outcome::Ok);
    }
    bail!("fix these first:\n- {}", problems.join("\n- "))
}

/// The egress Floating IP outgoing mail (port 25) leaves from, as the node
/// holding it says (#113).
fn mail_egress(cluster: &Cluster) -> Option<String> {
    cluster
        .nodes
        .iter()
        .filter_map(|n| n.annotations.get(EGRESS_ANNOTATION))
        .filter_map(|a| serde_json::from_str::<Vec<EgressEntry>>(a).ok())
        .flatten()
        .find(|e| e.traffic.iter().any(|r| r.ports.contains(&25)))
        .map(|e| e.ip)
}

async fn admin(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    let found = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "secret", ADMIN_SECRET, "-o", "name"])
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
        "metadata": {"name": ADMIN_SECRET, "namespace": NAMESPACE},
        "stringData": {"username": s.admin, "password": password},
    });
    kubectl(ctx, cluster)
        .args(["create", "-f", "-"])
        .stdin(secret.to_string())
        .output()
        .await?;
    Ok(Outcome::Changed)
}

/// When the current certificate for the mail ports expires, once
/// cert-manager has one.
async fn certificate_expiry(ctx: &Ctx, cluster: &Cluster) -> Result<Option<String>> {
    let out = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "certificate", TLS_SECRET])
        .args(["-o", "jsonpath={.status.notAfter}"])
        .any_code()
        .read_only()
        .output()
        .await?;
    let after = out.stdout.trim();
    Ok((out.success() && !after.is_empty()).then(|| after.to_string()))
}

async fn install(ctx: &Ctx, cluster: &Cluster, s: &Settings) -> Result<Outcome> {
    // A claim can't shrink: one bigger than mail_size keeps its size.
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
            "{CLAIM} keeps its {current}: a volume grows, never shrinks, so mail_size={} \
             only applies to a new one",
            s.size
        ));
        current
    } else {
        &s.size
    };
    let tls = certificate_expiry(ctx, cluster).await?;
    let manifest =
        envoy_gateway::with_traefik(s.manifest(size, tls.as_deref()), cluster, &[s.site()])
            .to_string();
    let mut moved = Outcome::Ok;
    if s.edge {
        moved = release_lb(ctx, cluster, NAMESPACE, MAIL_SERVICE).await?;
    }
    let moved = moved != Outcome::Ok;
    // Stalwart reads its listeners when it starts. When the apply rolls the
    // pod for a new gate, the listeners' new trust goes in first, so the
    // pod starts with both and mail isn't cut off in between.
    let mut trusted = Outcome::Ok;
    if s.edge {
        let rolls = gate_changes(ctx, cluster).await?;
        trusted = trust_gate(ctx, cluster, moved, !rolls).await?;
    }
    let outcome = Outcome::changed(moved).and(apply(ctx, cluster, &manifest).await?);
    if !ctx.check() && outcome != Outcome::Ok {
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
    }
    if !s.edge {
        return Ok(outcome);
    }
    let trusted = trusted.and(trust_proxies(ctx, cluster, moved).await?);
    if moved && !ctx.check() {
        ctx.note(
            "the mail ports moved to the edge: run `uz mail configure` now, so the mail \
             name points at the edge",
        );
    }
    Ok(outcome.and(trusted))
}

/// Whether applying the manifest changes Stalwart's gate, which rolls its
/// pod: the template's gate hash isn't the one [`gate`] makes.
async fn gate_changes(ctx: &Ctx, cluster: &Cluster) -> Result<bool> {
    let out = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "deployment", NAME, "-o", "json"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if !out.success() {
        return Ok(true);
    }
    let deployment: Value = serde_json::from_str(&out.stdout)?;
    let (key, hash) = gate(true).annotation();
    Ok(deployment["spec"]["template"]["metadata"]["annotations"][key] != json!(hash))
}

/// Stalwart's admin API, once its pod is ready and answers; `None` when it
/// can't be asked yet, which `uz mail configure` sees to once it runs.
/// Moving the mail ports while Stalwart can't be asked fails the run,
/// since mail fails until `uz mail configure` sets its listeners.
async fn stalwart(ctx: &Ctx, cluster: &Cluster, moved: bool) -> Result<Option<Stalwart>> {
    let ready = kubectl(ctx, cluster)
        .args(["-n", NAMESPACE, "get", "deployment", NAME])
        .args(["-o", "jsonpath={.status.readyReplicas}"])
        .any_code()
        .read_only()
        .output()
        .await?;
    if !ready.success() || matches!(ready.stdout.trim(), "" | "0") {
        return Ok(None);
    }
    match Stalwart::admin(&cluster.context).await {
        Ok(stalwart) => Ok(Some(stalwart)),
        Err(err) if moved && !ctx.check() => bail!(
            "the mail ports moved to the edge, but uz can't tell Stalwart to take the PROXY \
             protocol from its gate ({err:#}), so mail through the edge fails: run `uz mail \
             configure`"
        ),
        Err(err) => {
            ctx.note(&format!(
                "can't ask Stalwart whether its mail listeners take the PROXY protocol from its \
                 gate ({err:#}); `uz mail configure` sees to it"
            ));
            Ok(None)
        }
    }
}

/// Has Stalwart's mail listeners take the PROXY protocol from its gate
/// alone ([`proxy_networks`]). With `restart` it restarts Stalwart for new
/// listeners; without, the caller's apply is about to roll the pod for the
/// gate's new doors. Nothing but the gate connects from the pod's
/// loopback, so this can go in before the doors do.
async fn trust_gate(ctx: &Ctx, cluster: &Cluster, moved: bool, restart: bool) -> Result<Outcome> {
    let Some(stalwart) = stalwart(ctx, cluster, moved).await? else {
        return Ok(Outcome::Ok);
    };
    let want = proxy_networks();
    let listeners = stalwart.get("x:NetworkListener").await?;
    let trusted: serde_json::Map<String, Value> =
        want.iter().map(|n| (n.clone(), json!(true))).collect();
    let wrong: Vec<(&str, u16)> = listeners
        .iter()
        .filter_map(|l| {
            let port = mail_port(l)?;
            (listener_networks(l) != want).then(|| (l["id"].as_str().unwrap_or_default(), port))
        })
        .collect();
    if wrong.is_empty() {
        return Ok(Outcome::Ok);
    }
    ctx.log(&format!(
        "Stalwart's listeners on {} take the PROXY protocol from its gate alone ({}){}",
        wrong
            .iter()
            .map(|(_, p)| p.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        want.join(", "),
        if restart {
            ""
        } else {
            ", as the pod restarts for the gate's new doors"
        }
    ));
    if ctx.check() {
        return Ok(Outcome::Changed);
    }
    for (id, _) in &wrong {
        stalwart
            .update(
                "x:NetworkListener",
                id,
                json!({"overrideProxyTrustedNetworks": trusted}),
            )
            .await?;
    }
    drop(stalwart);
    if !restart {
        return Ok(Outcome::Changed);
    }
    // Stalwart reads its listeners when it starts.
    for args in [
        vec!["rollout", "restart"],
        vec!["rollout", "status", "--timeout=300s"],
    ] {
        kubectl(ctx, cluster)
            .args(["-n", NAMESPACE])
            .args(args)
            .arg(format!("deployment/{NAME}"))
            .output()
            .await?;
    }
    Ok(Outcome::Changed)
}

/// Has Stalwart's web side go by the client's address ([`forward_clients`])
/// once the edge writes it, after the manifest with the edge's policy is
/// applied.
async fn trust_proxies(ctx: &Ctx, cluster: &Cluster, moved: bool) -> Result<Outcome> {
    let Some(stalwart) = stalwart(ctx, cluster, moved).await? else {
        return Ok(Outcome::Ok);
    };
    let refused = client_address_refused(ctx, cluster).await?;
    if refused.is_some() && ctx.check() {
        ctx.log(&format!(
            "once the edge writes X-Forwarded-For for the mail name ({NAMESPACE}/{}), \
             Stalwart takes the client's address from it, on a run that isn't a check",
            envoy_gateway::client_address_name(NAME)
        ));
    } else if let Some(why) = &refused {
        ctx.note(&format!(
            "Stalwart keeps going by the Envoys' own address on the web: the edge doesn't \
             write X-Forwarded-For itself yet ({NAMESPACE}/{}: {why})",
            envoy_gateway::client_address_name(NAME)
        ));
    }
    // Without X-Forwarded-For the web side sees the connection's own
    // address: the gate's on the pod's loopback (#195), or an Envoy's in the
    // pod network before the gate had the web's door.
    let mut envoys = cluster_networks(cluster);
    envoys.extend(proxy_networks());
    let changed = forward_clients(
        ctx,
        &stalwart,
        &envoys,
        &pod_networks(cluster),
        refused.is_none(),
    )
    .await?;
    Ok(Outcome::changed(changed))
}

/// Why the edge doesn't write `X-Forwarded-For` for the mail name itself
/// yet: Envoy Gateway hasn't accepted [`envoy_gateway::client_address`].
/// `None` once it has. It waits a minute for a policy just applied, except
/// in a check, where the policy may not be there at all yet.
async fn client_address_refused(ctx: &Ctx, cluster: &Cluster) -> Result<Option<String>> {
    let name = envoy_gateway::client_address_name(NAME);
    let mut why = None;
    for attempt in 0..20 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }
        let out = kubectl(ctx, cluster)
            .args([
                "-n",
                NAMESPACE,
                "get",
                "clienttrafficpolicy",
                &name,
                "-o",
                "json",
            ])
            .any_code()
            .read_only()
            .output()
            .await?;
        why = if out.success() {
            let policy: Value = serde_json::from_str(&out.stdout)?;
            envoy_gateway::policy_refused(&policy)
        } else {
            Some("not there".into())
        };
        if why.is_none() || ctx.check() {
            break;
        }
    }
    Ok(why)
}

/// The tail of Stalwart's logs and the claim's events, for a failure
/// message.
async fn logs(ctx: &Ctx, cluster: &Cluster) -> String {
    let deployment = format!("deployment/{NAME}");
    let mut text = String::new();
    for args in [
        vec!["logs", deployment.as_str(), "--tail=30"],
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
             so move the data to a new claim or set mail_storage_class={class}",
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
                "mail on {pv} ({}, {driver})",
                volume["spec"]["capacity"]["storage"]
                    .as_str()
                    .unwrap_or("?")
            ));
        }
    }

    let host = s.host.as_deref().unwrap_or_default();
    match certificate_expiry(ctx, cluster).await? {
        Some(after) => ctx.log(&format!("certificate for {host} until {after}")),
        None => ctx.note(&format!(
            "the certificate for {host} is not ready yet; once `uz mail configure` \
             points the name at the mail node and the {ISSUER} ClusterIssuer exists, \
             cert-manager gets it (kubectl -n {NAMESPACE} describe certificate \
             {TLS_SECRET}); run `uz mail configure` again then, so the mail ports get it too"
        )),
    }

    let pods = get_json(
        ctx,
        cluster,
        &["-n", NAMESPACE, "get", "pods", "-l", &format!("app={NAME}")],
    )
    .await?;
    if let Some(node) = pods["items"][0]["spec"]["nodeName"].as_str() {
        if s.edge {
            ctx.log(&format!(
                "Stalwart runs on {node}, the mail ports on the edge"
            ));
        } else {
            // With externalTrafficPolicy Local only Stalwart's node answers.
            ctx.log(&format!("the mail ports answer on {node}"));
        }
    }
    if let Some(problem) = dns_follows(ctx, cluster, s, host).await? {
        problems.push(problem);
    }
    if s.edge && rollout.success() {
        problems.extend(proxy_trusted(ctx, cluster).await);
    }
    if rollout.success() {
        resolver_used(ctx, cluster).await;
    }

    if !problems.is_empty() {
        bail!("{}\n\n{}", problems.join("\n"), logs(ctx, cluster).await);
    }
    ctx.log(&format!("https://{host}/admin is up"));
    if s.recovery_admin {
        ctx.note(&format!(
            "admin password: kubectl -n {NAMESPACE} get secret {ADMIN_SECRET} \
             -o jsonpath='{{.data.password}}' | base64 -d  (user {})",
            s.admin
        ));
    }
    ctx.note(&format!(
        "first time? In the wizard at https://{host}/admin: server hostname {host}, keep \
         the HTTP listener on {HTTP_PORT} (the edge talks to it). Stalwart reads that setup \
         only when it starts, so restart it once the wizard is done (kubectl -n \
         {NAMESPACE} rollout restart deployment/{NAME}); before that it shows the wizard \
         again. Then add your domain, and `uz mail configure` does its DNS, the workers' \
         reverse DNS and the certificate on the mail ports"
    ));
    ctx.note(
        "Hetzner blocks outgoing mail on ports 25 and 465 for new projects: ask them to \
         lift it",
    );
    Ok(Outcome::Ok)
}

/// Whether the mail name points where the mail ports answer, which a move
/// to another worker changes: other servers would deliver to a node that
/// drops the connection.
async fn dns_follows(
    ctx: &Ctx,
    cluster: &Cluster,
    s: &Settings,
    host: &str,
) -> Result<Option<String>> {
    let answers: BTreeSet<IpAddr> = if s.edge {
        edge_targets(
            &cluster.context,
            envoy_gateway::edge_addresses(ctx, cluster).await?,
        )?
    } else {
        let service = get_json(
            ctx,
            cluster,
            &["-n", NAMESPACE, "get", "service", MAIL_SERVICE],
        )
        .await?;
        envoy_gateway::answers(&service)
    }
    .into_iter()
    .filter(IpAddr::is_ipv4)
    .collect();
    if answers.is_empty() {
        ctx.note(if s.edge {
            "the edge has no address yet (envoy_gateway/verify says why)"
        } else {
            "the mail ports have no address yet (kubectl -n mail describe service mail)"
        });
        return Ok(None);
    }
    let resolved: BTreeSet<IpAddr> = cloudflare::resolve(host)
        .await?
        .into_iter()
        .filter(IpAddr::is_ipv4)
        .collect();
    let list = |ips: &BTreeSet<IpAddr>| {
        ips.iter()
            .map(IpAddr::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    if resolved.is_empty() {
        ctx.note(&format!(
            "{host} does not resolve yet; `uz mail configure` points it at {}",
            list(&answers)
        ));
        return Ok(None);
    }
    if resolved != answers {
        return Ok(Some(format!(
            "{host} points at {}, but the mail ports answer on {}, so mail to it doesn't \
             arrive; run `uz mail configure`{}",
            list(&resolved),
            list(&answers),
            if s.edge {
                ""
            } else {
                " (and pin Stalwart with mail_node)"
            }
        )));
    }
    ctx.log(&format!("{host} points where the mail ports answer"));
    Ok(None)
}

/// Tells when Stalwart asks another resolver than its [`RESOLVER`] sidecar,
/// so the blocklists refuse its spam filter.
async fn resolver_used(ctx: &Ctx, cluster: &Cluster) {
    let current = match Stalwart::admin(&cluster.context).await {
        Ok(stalwart) => stalwart.singleton("x:DnsResolver").await,
        Err(err) => Err(err),
    };
    match current {
        Ok(r) if uses_resolver(&r) => ctx.log(&format!(
            "Stalwart resolves through its own unbound (127.0.0.1:{RESOLVER_PORT})"
        )),
        Ok(r) => ctx.note(&format!(
            "warning: Stalwart resolves through {}, not its own unbound, so Spamhaus and \
             other blocklists refuse its spam filter: run `uz mail configure`",
            r["@type"].as_str().unwrap_or("another resolver")
        )),
        Err(err) => ctx.note(&format!(
            "can't ask Stalwart which resolver it uses ({err:#}); `uz mail configure` \
             sees to it"
        )),
    }
}

/// What keeps Stalwart's mail listeners from taking the PROXY protocol
/// from its gate: a listener that doesn't trust the pod's loopback reads
/// the header as the client's first words, and the connection fails; one
/// that trusts more lets any pod there name any client.
async fn proxy_trusted(ctx: &Ctx, cluster: &Cluster) -> Vec<String> {
    let want = proxy_networks();
    let asked = async {
        let stalwart = Stalwart::admin(&cluster.context).await?;
        anyhow::Ok((
            stalwart.get("x:NetworkListener").await?,
            stalwart.get("x:AllowedIp").await?,
            stalwart.get("x:BlockedIp").await?,
            stalwart.singleton("x:Http").await?,
        ))
    }
    .await;
    let (listeners, allowed, blocked, http) = match asked {
        Ok(found) => found,
        Err(err) => {
            ctx.note(&format!(
                "can't ask Stalwart whether its mail listeners take the PROXY protocol from its \
                 gate ({err:#}); `uz mail configure` sees to it"
            ));
            return Vec::new();
        }
    };
    let wrong: Vec<String> = listeners
        .iter()
        .filter_map(|l| {
            let port = mail_port(l)?;
            (listener_networks(l) != want).then(|| port.to_string())
        })
        .collect();
    let mut problems = Vec::new();
    if wrong.is_empty() {
        ctx.log(&format!(
            "Stalwart takes the PROXY protocol from its gate alone ({})",
            want.join(", ")
        ));
    } else {
        problems.push(format!(
            "Stalwart's listeners on {} don't take the PROXY protocol from its gate alone \
             ({}), so mail through the edge fails there, or any pod that reaches them can name \
             any client: run `uz kube sync -t mail`",
            wrong.join(", "),
            want.join(", ")
        ));
    }
    let (stale, banned) = proxy_bans(
        &cluster_networks(cluster),
        &pod_networks(cluster),
        &allowed,
        &blocked,
    );
    if !banned.is_empty() {
        problems.push(format!(
            "Stalwart has banned the Envoys at {}, so the mail name's web pages fail: run \
             `uz kube sync -t mail`",
            addresses(&banned)
        ));
    }
    if !uses_forwarded(&http) {
        problems.push(
            "Stalwart goes by the Envoys' own address on the web (useXForwarded is off), so a \
             scan through the edge gets the edge banned, or the Envoys are on its allowed list \
             and nothing through the edge is banned or rate limited: run `uz kube sync -t mail`"
                .into(),
        );
    } else if !stale.is_empty() {
        problems.push(format!(
            "Stalwart's allowed list has {}, so its auto-ban and rate limits skip everything \
             through the edge (password guessing on webmail too): run `uz kube sync -t mail`",
            addresses(&stale)
        ));
    } else {
        match client_address_refused(ctx, cluster).await {
            Ok(None) => ctx.log(
                "Stalwart takes the client's address from X-Forwarded-For, which only the edge \
                 writes",
            ),
            Ok(Some(why)) => problems.push(format!(
                "Stalwart takes the client's address from X-Forwarded-For, but the edge passes \
                 on what a client sends there ({NAMESPACE}/{}: {why}), so a client can choose \
                 the address it bans: run `uz kube sync -t mail`",
                envoy_gateway::client_address_name(NAME)
            )),
            Err(err) => ctx.note(&format!(
                "can't tell whether the edge writes X-Forwarded-For itself ({err:#})"
            )),
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            host: Some("mail.example.com".into()),
            size: "10Gi".into(),
            class: GENERIC_CLASS.into(),
            admin: "admin".into(),
            recovery_admin: true,
            version: "v0.16".into(),
            node: None,
            edge: false,
            runtime_class: None,
        }
    }

    #[test]
    fn stalwart_runs_on_gvisor_when_every_node_has_it() {
        let m = settings().manifest("10Gi", None);
        let spec = &item(&m, "Deployment")["spec"]["template"]["spec"];
        assert!(spec.get("runtimeClassName").is_none());
        let s = Settings {
            runtime_class: Some("gvisor".into()),
            ..settings()
        };
        let m = s.manifest("10Gi", None);
        let spec = &item(&m, "Deployment")["spec"]["template"]["spec"];
        assert_eq!(spec["runtimeClassName"], "gvisor");
    }

    fn items<'a>(list: &'a Value, kind: &str) -> Vec<&'a Value> {
        list["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["kind"] == kind)
            .collect()
    }

    fn item<'a>(list: &'a Value, kind: &str) -> &'a Value {
        items(list, kind)[0]
    }

    fn container(m: &Value) -> &Value {
        &item(m, "Deployment")["spec"]["template"]["spec"]["containers"][0]
    }

    #[test]
    fn keeps_the_mail_on_a_hetzner_volume() {
        let s = settings();
        let m = s.manifest(&s.size, None);
        let claim = item(&m, "PersistentVolumeClaim");
        assert_eq!(claim["metadata"]["name"], CLAIM);
        assert_eq!(claim["spec"]["storageClassName"], "hcloud-volumes");
        assert_eq!(claim["spec"]["resources"]["requests"]["storage"], "10Gi");
        let deployment = item(&m, "Deployment");
        assert_eq!(deployment["spec"]["strategy"]["type"], "Recreate");
        let mounts = container(&m)["volumeMounts"].as_array().unwrap();
        for path in ["/etc/stalwart", "/var/lib/stalwart"] {
            assert!(
                mounts
                    .iter()
                    .any(|v| v["name"] == "data" && v["mountPath"] == path)
            );
        }
    }

    #[test]
    fn runs_on_hetzner_workers_only() {
        let m = settings().manifest("10Gi", None);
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
    fn mail_node_pins_stalwart_to_one_worker() {
        let pinned = |s: &Settings| {
            let m = s.manifest("10Gi", None);
            item(&m, "Deployment")["spec"]["template"]["spec"]["affinity"]["nodeAffinity"]
                ["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"][0]
                ["matchExpressions"]
                .as_array()
                .unwrap()
                .contains(&json!({"key": HOSTNAME, "operator": "In", "values": ["worker-1"]}))
        };
        let mut s = settings();
        assert!(!pinned(&s));
        s.node = Some("worker-1".into());
        assert!(pinned(&s));
    }

    #[test]
    fn serves_the_mail_ports_keeping_client_addresses() {
        let m = settings().manifest("10Gi", None);
        let mail = items(&m, "Service")
            .into_iter()
            .find(|s| s["spec"]["type"] == "LoadBalancer")
            .unwrap();
        assert_eq!(mail["spec"]["externalTrafficPolicy"], "Local");
        let ports: Vec<_> = mail["spec"]["ports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["port"].as_u64().unwrap())
            .collect();
        assert_eq!(ports, [25, 465, 587, 993, 995]);
    }

    #[test]
    fn the_mail_ports_move_to_the_edge_once_traefik_is_off() {
        let s = Settings {
            edge: true,
            ..settings()
        };
        let m = s.manifest("10Gi", None);
        let mail = items(&m, "Service")
            .into_iter()
            .find(|svc| svc["metadata"]["name"] == MAIL_SERVICE)
            .unwrap();
        assert!(mail["spec"].get("type").is_none());
        assert!(mail["spec"].get("externalTrafficPolicy").is_none());
        let gateway = items(&m, "Gateway")
            .into_iter()
            .find(|g| g["metadata"]["name"] == MAIL_SERVICE)
            .unwrap();
        let ports: Vec<_> = gateway["spec"]["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| (l["port"].as_u64().unwrap(), l["protocol"].as_str().unwrap()))
            .collect();
        assert_eq!(
            ports,
            [
                (25, "TCP"),
                (465, "TCP"),
                (587, "TCP"),
                (993, "TCP"),
                (995, "TCP")
            ]
        );
        // Each mail port goes to its door of Stalwart's gate (#193).
        let routes = items(&m, "TCPRoute");
        assert_eq!(routes.len(), 5);
        for (route, (_, door, _)) in routes.iter().zip(MAIL_DOORS) {
            assert_eq!(
                route["spec"]["rules"][0]["backendRefs"][0],
                json!({"name": NAME, "port": door})
            );
        }
        let policy = item(&m, "BackendTrafficPolicy");
        assert_eq!(policy["spec"]["proxyProtocol"]["version"], "V2");
        assert_eq!(policy["spec"]["targetRefs"].as_array().unwrap().len(), 5);
        // Nothing comes in but the edge, on the gate's doors (the web
        // admin's too), and clusterlean's contact form on the gate's port
        // (#24, #191, #193, #195).
        assert_eq!(netpol::problems(&m, &[NAMESPACE]), Vec::<String>::new());
        let edge = netpol::find(&m, NAMESPACE, envoy_gateway::EDGE_ONLY).unwrap();
        let ports: Vec<u64> = edge["spec"]["ingress"][0]["ports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["port"].as_u64().unwrap())
            .collect();
        assert_eq!(ports, [15025, 15465, 15587, 15993, 15995, 15080]);
        let senders = netpol::find(&m, NAMESPACE, "from-the-senders").unwrap();
        assert_eq!(
            senders["spec"]["podSelector"]["matchLabels"],
            json!({"app": NAME})
        );
        assert_eq!(
            senders["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "clusterlean"
        );
        assert_eq!(
            senders["spec"]["ingress"][0]["ports"],
            json!([{"port": mesh::PORT, "protocol": "TCP"}])
        );
        // The gate lets the form in by its certificate, onto submissions
        // only, and writes it a PROXY header; the Envoys come in on the
        // other doors, by theirs, with their header passed on.
        let g = gate(true);
        assert_eq!(g.app_port(), 465);
        assert_eq!(
            g.callers(),
            [
                "spiffe://cluster.local/ns/clusterlean/svc/web",
                "spiffe://cluster.local/ns/obs/svc/alertmanager",
            ]
        );
        assert_eq!(
            senders["spec"]["ingress"][0]["from"][1]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "obs"
        );
        assert_eq!(g.doors[0].proxy, mesh::Proxy::Send);
        let mail_doors = &g.doors[1..=MAIL_DOORS.len()];
        assert!(mail_doors.iter().all(|d| d.proxy == mesh::Proxy::Pass));
        let doors: Vec<u16> = mail_doors.iter().map(|d| d.app_port).collect();
        assert_eq!(doors, MAIL_PORTS.map(|(_, p)| p));
        // The web admin's door: the Envoys onto 8080, bytes in, bytes out.
        let web_door = g.doors.last().unwrap();
        assert_eq!(
            (web_door.name, web_door.port, web_door.app_port),
            (WEB_DOOR.0, WEB_DOOR.1, HTTP_PORT)
        );
        assert_eq!(web_door.proxy, mesh::Proxy::None);
        assert_eq!(web_door.callers, [mesh::edge_identity()]);
        // The Envoys check the gate on every door of theirs, not on the
        // web admin's own port.
        let policy = item(&m, "BackendTLSPolicy");
        let sections: Vec<&str> = policy["spec"]["targetRefs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["sectionName"].as_str().unwrap())
            .collect();
        let mut doors = MAIL_DOORS.map(|(n, _, _)| n).to_vec();
        doors.push(WEB_DOOR.0);
        assert_eq!(sections, doors);
        let web = items(&m, "Service")
            .into_iter()
            .find(|svc| svc["metadata"]["name"] == NAME)
            .unwrap();
        assert_eq!(web["spec"]["ports"][1]["port"], mesh::PORT);
        assert_eq!(web["spec"]["ports"].as_array().unwrap().len(), 8);
        // The web admin's route goes to its door.
        let route = item(&m, "HTTPRoute");
        assert_eq!(
            route["spec"]["rules"][0]["backendRefs"][0]["port"],
            WEB_DOOR.1
        );
        let spec = &item(&m, "Deployment")["spec"]["template"]["spec"];
        assert_eq!(spec["initContainers"][1]["name"], "mesh-gate");
        assert!(gated(item(&m, "Deployment")));
        // While Traefik runs, the form's door is as it was: no header,
        // and no doors for the edge.
        let before = gate(false);
        assert_eq!(before.doors.len(), 1);
        assert_eq!(before.doors[0].proxy, mesh::Proxy::None);
        assert!(!gated(item(
            &settings().manifest("10Gi", None),
            "Deployment"
        )));
        let named = |m: &Value, name: &str| {
            items(m, "ClientTrafficPolicy")
                .into_iter()
                .find(|p| p["metadata"]["name"] == name)
                .cloned()
        };
        let client = named(&m, &envoy_gateway::client_address_name(NAME)).unwrap();
        assert_eq!(client["spec"]["targetRefs"][0]["name"], NAME);
        assert_eq!(
            client["spec"]["headers"]["earlyRequestHeaders"]["remove"],
            json!(["X-Forwarded-For", "Forwarded"])
        );
        // The web admin's Gateway takes one policy, which holds its
        // connections too; the mail ports' Gateway has its own.
        assert_eq!(
            client["spec"]["connection"]["connectionLimit"]["value"],
            envoy_gateway::CONNECTION_LIMIT
        );
        assert!(named(&m, &envoy_gateway::connection_limit_name(NAME)).is_none());
        let ports = named(&m, &envoy_gateway::connection_limit_name(MAIL_SERVICE)).unwrap();
        assert_eq!(ports["spec"]["targetRefs"].as_array().unwrap().len(), 5);
        assert_eq!(
            ports["spec"]["targetRefs"][0]["sectionName"],
            MAIL_PORTS[0].0
        );
        // While Traefik serves the web admin, the edge isn't in front of it.
        let traefik = settings().manifest("10Gi", None);
        assert!(named(&traefik, &envoy_gateway::client_address_name(NAME)).is_none());
    }

    #[test]
    fn stalwart_trusts_its_gate_alone_and_knows_the_pod_network() {
        // Only the gate's loopback may name a client (#193).
        assert_eq!(proxy_networks(), ["127.0.0.0/8"]);
        // The pod network: where the Envoys' web requests come from, and
        // whom the listeners trusted before the gate.
        use crate::kube::cluster::{Node, ZONE_INGRESS, ZONE_LABEL};
        let node = |name: &str, cidrs: &[&str], control: bool, zone: Option<&str>| Node {
            name: name.into(),
            control_plane: control,
            labels: zone
                .map(|z| [(ZONE_LABEL.to_string(), z.to_string())].into())
                .unwrap_or_default(),
            pod_cidrs: cidrs.iter().map(|c| c.to_string()).collect(),
            ..Node::default()
        };
        let mut cluster = Cluster {
            nodes: vec![
                node("cp-1", &["10.42.0.0/24"], true, None),
                node("worker-1", &["10.42.3.0/24"], false, None),
                node("ingress-1", &["10.42.5.0/24"], false, Some(ZONE_INGRESS)),
            ],
            ..Cluster::default()
        };
        assert_eq!(cluster_networks(&cluster), ["10.42.0.0/16"]);
        // A replaced ingress node gets another pod network: still trusted.
        cluster.nodes[2] = node("ingress-2", &["10.42.20.0/24"], false, Some(ZONE_INGRESS));
        assert_eq!(cluster_networks(&cluster), ["10.42.0.0/16"]);
        // Dual-stack pods: k3s's IPv6 default too.
        cluster.nodes[1] = node(
            "worker-1",
            &["10.42.3.0/24", "fd00:42:0:3::/64"],
            false,
            None,
        );
        assert_eq!(cluster_networks(&cluster), ["10.42.0.0/16", "fd00:42::/56"]);
        // The server's own --cluster-cidr wins, and a pod network outside
        // it is trusted on its own.
        cluster.nodes[0].annotations.insert(
            "k3s.io/node-args".into(),
            r#"["server","--node-name","cp-1","--cluster-cidr","10.42.0.0/20,fd00:42::/56"]"#
                .into(),
        );
        assert_eq!(
            cluster_networks(&cluster),
            ["10.42.0.0/20", "10.42.20.0/24", "fd00:42::/56"]
        );
        assert_eq!(
            cluster_cidr(r#"["server","--cluster-cidr=10.100.0.0/16"]"#),
            Some(vec!["10.100.0.0/16".to_string()])
        );
        assert_eq!(cluster_cidr(r#"["agent","--node-name","w-1"]"#), None);
        assert!(cluster_networks(&Cluster::default()).is_empty());

        let listener = json!({
            "bind": {"[::]:993": true},
            "overrideProxyTrustedNetworks": {"10.42.5.0/24": true},
        });
        assert_eq!(mail_port(&listener), Some(993));
        assert_eq!(listener_networks(&listener), ["10.42.5.0/24"]);
        assert_eq!(mail_port(&json!({"bind": {"[::]:8080": true}})), None);
    }

    #[test]
    fn stalwart_bans_the_clients_not_the_envoys() {
        let envoys = ["10.42.5.0/24".to_string(), "10.42.8.0/24".to_string()];
        let pods = [
            "10.42.3.0/24".to_string(),
            "10.42.5.0/24".to_string(),
            "10.42.8.0/24".to_string(),
        ];
        let allowed = [
            json!({"id": "a1", "address": "10.42.5.0/24"}),
            json!({"id": "a2", "address": "203.0.113.7"}),
        ];
        let blocked = [
            json!({"id": "b1", "address": "10.42.8.7", "reason": "portScanning"}),
            json!({"id": "b2", "address": "45.148.10.62", "reason": "portScanning"}),
            json!({"id": "b3", "address": "10.42.3.12", "reason": "portScanning"}),
        ];
        let (stale, banned) = proxy_bans(&envoys, &pods, &allowed, &blocked);
        // The Envoys' network goes; an address the user allowed stays.
        assert_eq!(stale, [("a1".to_string(), "10.42.5.0/24".to_string())]);
        assert_eq!(banned, [("b1".to_string(), "10.42.8.7".to_string())]);

        assert!(uses_forwarded(&json!({"useXForwarded": true})));
        assert!(!uses_forwarded(&json!({"useXForwarded": false})));
        assert!(!uses_forwarded(&json!({})));

        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(in_network(ip("10.42.5.255"), "10.42.5.0/24"));
        assert!(!in_network(ip("10.42.6.0"), "10.42.5.0/24"));
        assert!(in_network(ip("1.2.3.4"), "0.0.0.0/0"));
        assert!(in_network(ip("10.42.5.1"), "10.42.5.1"));
        assert!(in_network(ip("fd00::1"), "fd00::/64"));
        assert!(!in_network(ip("fd00::1"), "10.42.5.0/24"));
    }

    #[test]
    fn serves_the_admin_on_the_host() {
        let m = settings().manifest("10Gi", None);
        let gateway = item(&m, "Gateway");
        assert_eq!(
            gateway["spec"]["listeners"][0]["hostname"],
            "mail.example.com"
        );
        assert_eq!(
            gateway["spec"]["listeners"][0]["tls"]["certificateRefs"][0]["name"],
            TLS_SECRET
        );
        let route = item(&m, "HTTPRoute");
        assert_eq!(
            route["spec"]["rules"][0]["backendRefs"][0]["port"],
            HTTP_PORT
        );
        let env = container(&m)["env"].as_array().unwrap();
        assert!(env.contains(&json!(
            {"name": "STALWART_PUBLIC_URL", "value": "https://mail.example.com"}
        )));
    }

    #[test]
    fn the_recovery_admin_can_go() {
        let has = |s: &Settings| {
            container(&s.manifest("10Gi", None))["env"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["name"] == "STALWART_RECOVERY_ADMIN")
        };
        let mut s = settings();
        assert!(has(&s));
        s.recovery_admin = false;
        assert!(!has(&s));
    }

    #[test]
    fn a_renewed_certificate_restarts_stalwart() {
        let s = settings();
        let annotations = |tls| {
            item(&s.manifest("10Gi", tls), "Deployment")["spec"]["template"]["metadata"]
                ["annotations"]
                .clone()
        };
        assert!(annotations(None).get(TLS_ANNOTATION).is_none());
        assert_eq!(
            annotations(Some("2027-01-01T00:00:00Z"))[TLS_ANNOTATION],
            "2027-01-01T00:00:00Z"
        );
    }

    #[test]
    fn resolves_through_its_own_unbound() {
        let m = settings().manifest("10Gi", None);
        let deployment = item(&m, "Deployment");
        assert!(has_resolver(deployment));
        let spec = &deployment["spec"]["template"]["spec"];
        let sidecar = &spec["initContainers"][0];
        assert_eq!(sidecar["restartPolicy"], "Always");
        let probe = sidecar["startupProbe"]["exec"]["command"]
            .as_array()
            .unwrap();
        assert!(probe.contains(&json!(RESOLVER_PORT.to_string())));
        assert!(
            spec["volumes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["configMap"]["name"] == RESOLVER)
        );
        let conf = item(&m, "ConfigMap")["data"]["unbound.conf"]
            .as_str()
            .unwrap();
        assert!(conf.contains(&format!("port: {RESOLVER_PORT}\n")));
        assert!(conf.contains("interface: 127.0.0.1\n"));
        // Validating, with the keys the image brings.
        assert!(conf.contains("trust-anchor-file: /usr/share/dnssec-root/trusted-key.key\n"));
        assert_eq!(
            deployment["spec"]["template"]["metadata"]["annotations"][RESOLVER_ANNOTATION],
            resolver_hash()
        );
        assert_eq!(
            crate::kube::restricted_violations(spec),
            Vec::<String>::new()
        );
    }

    #[test]
    fn tells_whether_stalwart_asks_the_sidecar() {
        assert!(uses_resolver(&dns_resolver()));
        let servers = dns_resolver()["servers"].clone();
        let as_list = json!({"@type": "Custom", "servers": [servers["0"], servers["1"]]});
        assert!(uses_resolver(&as_list));
        assert!(!uses_resolver(
            &json!({"@type": "System", "id": "singleton"})
        ));
        assert!(!uses_resolver(&json!({"@type": "Custom", "servers": [
            {"address": "8.8.8.8", "port": 53, "protocol": "udp"}
        ]})));
        // DANE needs one it reaches over TCP.
        assert!(
            servers
                .as_object()
                .unwrap()
                .values()
                .any(|s| s["protocol"] == "tcp")
        );
    }

    #[test]
    fn holds_no_kubernetes_api_token() {
        let m = settings().manifest("10Gi", None);
        assert_eq!(crate::kube::roles::tokens::workload_specs(&m).len(), 1);
        assert_eq!(
            crate::kube::roles::tokens::problems(&m),
            Vec::<String>::new()
        );
    }
}
