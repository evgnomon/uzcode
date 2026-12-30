// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz forward`: the services of a namespace on localhost, with
//! `kubectl port-forward`, one per Service, started again when it drops
//! (a pod restarting ends it).
//!
//! Each port is forwarded to the same port on localhost when that one is
//! free, so the links stay the same from one run to the next; ports below
//! 1024 go to 10000 + the port, which needs no root. A taken one gets any
//! free port.
//!
//! A port-forward doesn't reach every pod. containerd opens it in the
//! pod's network namespace on the node, and an app on gVisor's own network
//! stack listens inside the sandbox, so the node's side says "connection
//! refused". And a Service whose port is the mTLS gate
//! ([`mesh`](crate::kube::roles::mesh)) takes no plain connection. For
//! those ([`place`]) each connection goes over a `kubectl exec` into the
//! app's container ([`RELAY`]), to the app's own port on the pod's
//! loopback, behind the gate. That opens nothing new: nothing in the
//! cluster listens for it, and whoever may not exec into the pod gets the
//! API server's refusal.
//!
//! The password vault gets https on localhost, with a certificate made here
//! ([`localhost_tls`]): Bitwarden's clients, the web vault included, don't
//! log in over plain http, not on localhost either.
//!
//! Each port is tried before its address is printed ([`check`]); one that
//! doesn't answer is named with the reason instead.
//!
//! Workspaces (`uz forward ws`) are different: their Service is only
//! sshd, so what is forwarded is what listens in the workspace, followed
//! as it comes and goes, like an editor does over SSH. They run on gVisor,
//! so it goes over `kubectl exec` too.

use crate::kube::remote::{kubectl, kubectl_json, port_forward};
use crate::kube::roles::{mesh, sandbox, vaultwarden};
use crate::remote::localhost_tls;
use crate::workspace;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::process::Command;

/// One port of a Service to forward.
#[derive(Debug, Clone, PartialEq)]
pub struct Port {
    pub port: u16,
    /// The Service's name for it, maybe empty.
    pub name: String,
    pub local: u16,
    /// The app's own port in the pod: behind the gate, when `port` is one.
    pub inside: u16,
    /// `port` is a gate's, which takes no plain connection.
    pub gated: bool,
}

impl Port {
    /// The port people know the app by: its own when a gate is in front.
    fn known(&self) -> u16 {
        if self.gated { self.inside } else { self.port }
    }
}

/// How a Service's ports come to localhost.
#[derive(Debug, Clone, PartialEq)]
pub enum Via {
    /// One `kubectl port-forward` for all of them.
    PortForward,
    /// A `kubectl exec` for each connection, in the first of these
    /// containers that can ([`RELAY`]). They share the pod's loopback, so
    /// any of them does.
    Exec { containers: Vec<String> },
}

/// A Service and the ports of it to forward.
#[derive(Debug, Clone, PartialEq)]
pub struct Service {
    pub namespace: String,
    pub name: String,
    /// What kubectl port-forward takes: `svc/vmsingle`, `deploy/ws-dev`.
    pub target: String,
    pub ports: Vec<Port>,
    pub via: Via,
}

/// A port that can't be forwarded, and why.
#[derive(Debug, Clone, PartialEq)]
pub struct Dead {
    /// `vaultwarden/vaultwarden:15443`.
    pub what: String,
    pub why: String,
}

impl Dead {
    fn new(service: &Service, port: &Port, why: impl Into<String>) -> Dead {
        Dead::all(service, std::slice::from_ref(port), why)
    }

    /// `ports` of `service`, for one reason.
    fn all(service: &Service, ports: &[Port], why: impl Into<String>) -> Dead {
        let ports: Vec<String> = ports.iter().map(|p| p.port.to_string()).collect();
        Dead {
            what: format!("{}/{}:{}", service.namespace, service.name, ports.join(",")),
            why: why.into(),
        }
    }
}

/// What a known port is, and where on it to start.
struct Hint {
    namespace: &'static str,
    service: &'static str,
    port: u16,
    what: &'static str,
    path: &'static str,
    /// Its clients take https only, on localhost too, so that's what it
    /// gets there ([`localhost_tls`]).
    https: bool,
}

fn hint(service: &Service, port: &Port) -> Option<&'static Hint> {
    HINTS.iter().find(|h| {
        h.namespace == service.namespace && h.service == service.name && h.port == port.known()
    })
}

/// Whether `port` is served over https on localhost.
pub fn https(service: &Service, port: &Port) -> bool {
    hint(service, port).is_some_and(|h| h.https)
}

const HINTS: &[Hint] = &[
    Hint {
        namespace: "obs",
        service: "vmsingle",
        port: 8428,
        what: "metrics and dashboards (vmui)",
        path: "/vmui/",
        https: false,
    },
    Hint {
        namespace: "obs",
        service: "vlsingle",
        port: 9428,
        what: "logs (vmui)",
        path: "/select/vmui/",
        https: false,
    },
    Hint {
        namespace: "obs",
        service: "vmalert",
        port: 8880,
        what: "alerts",
        path: "/",
        https: false,
    },
    Hint {
        namespace: "obs",
        service: "vmalert-logs",
        port: 8880,
        what: "alerts on Falco's events and kube-bench's regressions",
        path: "/",
        https: false,
    },
    Hint {
        namespace: "obs",
        service: "kube-state-metrics",
        port: 8080,
        what: "kube-state-metrics",
        path: "/metrics",
        https: false,
    },
    Hint {
        namespace: "obs-agents",
        service: "node-exporter",
        port: 9100,
        what: "node-exporter (one node)",
        path: "/metrics",
        https: false,
    },
    Hint {
        namespace: "rustfs",
        service: "rustfs",
        port: 9000,
        what: "S3 API",
        path: "",
        https: false,
    },
    Hint {
        namespace: "rustfs",
        service: "rustfs",
        port: 9001,
        what: "console",
        path: "/rustfs/console/",
        https: false,
    },
    Hint {
        namespace: "mail",
        service: "stalwart",
        port: 8080,
        what: "Stalwart admin",
        path: "/",
        https: false,
    },
    Hint {
        namespace: "forgejo",
        service: "forgejo-http",
        port: 3000,
        what: "Forgejo",
        path: "/",
        https: false,
    },
    Hint {
        namespace: "console",
        service: "console",
        port: 8080,
        what: "console",
        path: "/",
        https: false,
    },
    Hint {
        namespace: "registry",
        service: "registry",
        port: 5000,
        what: "registry API",
        path: "/v2/_catalog",
        https: false,
    },
    Hint {
        namespace: vaultwarden::NAMESPACE,
        service: vaultwarden::NAME,
        port: vaultwarden::PORT,
        what: "password vault",
        path: "/",
        https: true,
    },
];

/// Port names that are not spoken over HTTP.
const NOT_HTTP: &[&str] = &[
    "ssh",
    "smtp",
    "submission",
    "submissions",
    "imap",
    "imaps",
    "pop3",
    "pop3s",
    "postgres",
    "postgresql",
    "mysql",
    "redis",
    "dns",
    "dns-tcp",
    "grpc",
];

/// The Services of `namespace` with TCP ports, `only` those named when it
/// isn't empty; each with `port` only, when one is given.
pub fn services(
    namespace: &str,
    list: &Value,
    only: &[(String, Option<u16>)],
) -> Result<Vec<Service>> {
    let mut found = Vec::new();
    for item in list["items"].as_array().into_iter().flatten() {
        let name = item["metadata"]["name"].as_str().unwrap_or_default();
        let wanted = only.iter().find(|(n, _)| n == name);
        if !only.is_empty() && wanted.is_none() {
            continue;
        }
        // A Service without pods behind it has nothing to forward to.
        if item["spec"]["selector"]
            .as_object()
            .is_none_or(|s| s.is_empty())
        {
            continue;
        }
        let ports: Vec<Port> = item["spec"]["ports"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["protocol"].as_str().unwrap_or("TCP") == "TCP")
            .filter_map(|p| {
                let port = u16::try_from(p["port"].as_u64()?).ok()?;
                Some(Port {
                    port,
                    name: p["name"].as_str().unwrap_or_default().to_string(),
                    local: 0,
                    inside: port,
                    gated: false,
                })
            })
            .filter(|p| {
                wanted
                    .and_then(|(_, port)| *port)
                    .is_none_or(|w| w == p.port)
            })
            .collect();
        if !ports.is_empty() {
            found.push(Service {
                namespace: namespace.to_string(),
                name: name.to_string(),
                target: format!("svc/{name}"),
                ports,
                via: Via::PortForward,
            });
        }
    }
    for (name, port) in only {
        let Some(service) = found.iter().find(|s| &s.name == name) else {
            bail!("{namespace} has no Service {name} with a TCP port to forward");
        };
        if let Some(port) = port
            && !service.ports.iter().any(|p| p.port == *port)
        {
            bail!("{namespace}/{name} has no TCP port {port}");
        }
    }
    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(found)
}

/// The containers of `pod`, its native sidecars too.
fn containers(pod: &Value) -> impl Iterator<Item = &Value> {
    let list = |k: &str| pod["spec"][k].as_array().into_iter().flatten();
    let sidecars = list("initContainers").filter(|c| c["restartPolicy"] == "Always");
    list("containers").chain(sidecars)
}

/// The port of `container` that `wanted` picks.
fn container_port(container: &Value, wanted: impl Fn(&Value) -> bool) -> Option<&Value> {
    container["ports"].as_array()?.iter().find(|p| wanted(p))
}

/// The running pod behind the Service `spec`, a ready one when there is.
fn backend<'a>(spec: &Value, pods: &'a Value) -> Option<&'a Value> {
    let selector = spec["selector"].as_object()?;
    let ready = |pod: &Value| {
        pod["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["type"] == "Ready" && c["status"] == "True")
    };
    let running: Vec<&Value> = pods["items"]
        .as_array()?
        .iter()
        .filter(|pod| {
            pod["status"]["phase"] == "Running"
                && pod["metadata"]["deletionTimestamp"].is_null()
                && selector
                    .iter()
                    .all(|(k, v)| pod["metadata"]["labels"][k] == *v)
        })
        .collect();
    let first = running.first().copied();
    running.into_iter().find(|p| ready(p)).or(first)
}

/// Whether `pod` listens on a network stack of its own (gVisor's), where a
/// port-forward finds nothing. Its RuntimeClass's handler says so; for who
/// may not read those, the names `sandbox` gives them.
fn own_network_stack(pod: &Value, classes: &Value) -> bool {
    let Some(class) = pod["spec"]["runtimeClassName"].as_str() else {
        return false;
    };
    classes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["metadata"]["name"] == class)
        .and_then(|c| c["handler"].as_str())
        .map_or(
            [sandbox::CLASS, sandbox::WORKSPACE_CLASS].contains(&class),
            |handler| handler.starts_with("runsc") && handler != sandbox::HOSTNET_HANDLER,
        )
}

/// How each of a namespace's `services` is reached, from its Services
/// (`list`), pods, the ConfigMaps of their gates and the RuntimeClasses:
/// the app's port behind a gate and any port of a pod on gVisor's network
/// stack over `kubectl exec`, the others with a port-forward. A gate's
/// port is left out when the app's own is forwarded already. Second come
/// the ports that have nothing to go to.
pub fn place(
    services: Vec<Service>,
    list: &Value,
    pods: &Value,
    configs: &Value,
    classes: &Value,
) -> (Vec<Service>, Vec<Dead>) {
    let mut placed = Vec::new();
    let mut dead = Vec::new();
    // The app ports with a way to them, by pod.
    let mut reached: BTreeSet<(String, u16)> = BTreeSet::new();
    let mut gated = Vec::new();
    for service in services {
        let spec = list["items"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s["metadata"]["name"] == service.name.as_str())
            .map_or(&Value::Null, |s| &s["spec"]);
        let Some(pod) = backend(spec, pods) else {
            let why = "none of its pods is running";
            dead.push(Dead::all(&service, &service.ports, why));
            continue;
        };
        let pod_name = pod["metadata"]["name"].as_str().unwrap_or_default();
        let doors = mesh::gate_config(pod)
            .and_then(|name| {
                configs["items"]
                    .as_array()?
                    .iter()
                    .find(|c| c["metadata"]["name"] == name)
            })
            .map(mesh::app_ports)
            .unwrap_or_default();
        let own_stack = own_network_stack(pod, classes);
        for mut port in service.ports.clone() {
            let target = spec["ports"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|p| {
                    p["port"] == port.port && p["protocol"].as_str().unwrap_or("TCP") == "TCP"
                })
                .map_or(&Value::Null, |p| &p["targetPort"]);
            let inside = match target.as_str() {
                Some(name) => containers(pod)
                    .find_map(|c| container_port(c, |p| p["name"] == name))
                    .map(|p| &p["containerPort"]),
                None => Some(target),
            };
            port.inside = match inside {
                None => {
                    let why = format!("its pod {pod_name} has no port named {target}");
                    dead.push(Dead::new(&service, &port, why));
                    continue;
                }
                Some(n) => n
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(port.port),
            };
            port.gated = containers(pod).any(|c| {
                c["name"] == mesh::GATE_CONTAINER
                    && container_port(c, |p| p["containerPort"] == port.inside).is_some()
            });
            if port.gated {
                let Some(&app) = doors.get(&port.inside) else {
                    let why = "it's the mTLS gate, which takes no plain connection, and its \
                               ConfigMap can't be read to say which port the app is on";
                    dead.push(Dead::new(&service, &port, why));
                    continue;
                };
                port.inside = app;
                port.name = containers(pod)
                    .find_map(|c| container_port(c, |p| p["containerPort"] == app))
                    .and_then(|p| p["name"].as_str())
                    .unwrap_or_default()
                    .to_string();
            }
            // A port-forward is kubectl's own listener, with no TLS to put
            // on it.
            let via = if port.gated || own_stack || https(&service, &port) {
                // The container that says it has the port first, and not
                // the Envoys, whose image is a program and nothing else.
                let (mut first, rest): (Vec<_>, Vec<_>) = containers(pod)
                    .filter(|c| {
                        c["name"] != mesh::GATE_CONTAINER && c["name"] != mesh::CALLER_CONTAINER
                    })
                    .partition(|c| {
                        container_port(c, |p| p["containerPort"] == port.inside).is_some()
                    });
                first.extend(rest);
                Via::Exec {
                    containers: first
                        .iter()
                        .filter_map(|c| c["name"].as_str().map(String::from))
                        .collect(),
                }
            } else {
                Via::PortForward
            };
            let to = (pod_name.to_string(), port.inside);
            let one = Service {
                ports: vec![port],
                via,
                ..service.clone()
            };
            if one.ports[0].gated {
                gated.push((to, one));
            } else {
                reached.insert(to);
                placed.push(one);
            }
        }
    }
    for (to, one) in gated {
        if reached.insert(to) {
            placed.push(one);
        }
    }
    // The ports that go the same way, together again.
    let mut merged: Vec<Service> = Vec::new();
    for mut one in placed {
        match merged
            .iter_mut()
            .find(|s| s.name == one.name && s.via == one.via)
        {
            Some(service) => service.ports.append(&mut one.ports),
            None => merged.push(one),
        }
    }
    merged.sort_by(|a, b| a.name.cmp(&b.name));
    (merged, dead)
}

/// [`place`] with what it needs read from the cluster.
pub async fn locate(
    context: &str,
    namespace: &str,
    services: Vec<Service>,
    list: &Value,
) -> Result<(Vec<Service>, Vec<Dead>)> {
    let pods = kubectl_json(context, &["-n", namespace, "get", "pods"]).await?;
    let gates: BTreeSet<&str> = pods["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(mesh::gate_config)
        .collect();
    let mut configs = Vec::new();
    for name in gates {
        // One that can't be read is said with the port it's about.
        if let Ok(config) =
            kubectl_json(context, &["-n", namespace, "get", "configmap", name]).await
        {
            configs.push(config);
        }
    }
    let classes = kubectl_json(context, &["get", "runtimeclass"])
        .await
        .unwrap_or_default();
    Ok(place(
        services,
        list,
        &pods,
        &json!({"items": configs}),
        &classes,
    ))
}

/// Tries every port of `service`, and gives back the service with those
/// that answer, or none, and the others with why they don't.
pub async fn check(context: &str, mut service: Service) -> (Option<Service>, Vec<Dead>) {
    let mut dead = Vec::new();
    if let Via::Exec { containers } = &service.via {
        let Some(first) = service.ports.first() else {
            return (None, dead);
        };
        let mut able = None;
        for container in containers {
            if probe_exec(context, &service, container, first.inside).await != Probe::NoTool {
                able = Some(container.clone());
                break;
            }
        }
        let Some(container) = able else {
            let why = format!(
                "only a program inside its pod reaches it, and none of the pod's containers \
                 ({}) has a shell with python3, perl or nc for kubectl exec to run",
                containers.join(", ")
            );
            dead.push(Dead::all(&service, &service.ports, why));
            return (None, dead);
        };
        service.via = Via::Exec {
            containers: vec![container],
        };
    }
    let tried = futures_util::future::join_all(service.ports.iter().map(|port| async {
        match &service.via {
            Via::PortForward => probe_port_forward(context, &service, port.port).await,
            Via::Exec { containers } => {
                match probe_exec(context, &service, &containers[0], port.inside).await {
                    Probe::Fails(why) => Some(why),
                    Probe::Works | Probe::NoTool => None,
                }
            }
        }
    }))
    .await;
    let mut ports = Vec::new();
    for (port, why) in service.ports.iter().zip(tried) {
        match why {
            Some(why) => dead.push(Dead::new(&service, port, why)),
            None => ports.push(port.clone()),
        }
    }
    service.ports = ports;
    ((!service.ports.is_empty()).then_some(service), dead)
}

/// How long a port has to say no. One that doesn't by then has the
/// connection open.
const PROBE_TIME: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq)]
enum Probe {
    Works,
    /// The container has nothing to run [`RELAY`] with.
    NoTool,
    Fails(String),
}

/// Opens a connection to `port` the way [`relay_conn`] does, with nothing
/// to send: the app hangs up, or keeps it open.
async fn probe_exec(context: &str, service: &Service, container: &str, port: u16) -> Probe {
    let run = Command::new("kubectl")
        .args(relay_args(context, service, container, port))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(PROBE_TIME, run).await {
        Err(_) => Probe::Works,
        Ok(Err(err)) => Probe::Fails(format!("running kubectl: {err}")),
        Ok(Ok(out)) => verdict(
            out.status.code(),
            &String::from_utf8_lossy(&out.stderr),
            port,
        ),
    }
}

/// What the end of a [`RELAY`] says about the port.
fn verdict(code: Option<i32>, stderr: &str, port: u16) -> Probe {
    if code == Some(0) {
        return Probe::Works;
    }
    let missing = ["not found", "no such file"]
        .iter()
        .any(|m| stderr.contains(m));
    if code == Some(NO_TOOL) || (stderr.contains("\"sh\"") && missing) {
        return Probe::NoTool;
    }
    let said = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("command terminated with exit code"))
        .rfind(|l| !l.starts_with("Defaulted container"));
    Probe::Fails(match said {
        // busybox's nc says nothing when it's refused.
        None => format!("nothing answers on port {port} in its pod"),
        Some(l) if l.to_lowercase().contains("connection refused") => {
            format!("nothing answers on port {port} in its pod")
        }
        Some(l) => l.to_string(),
    })
}

/// Opens a connection to `port` through a port-forward of its own, and
/// says why when it's refused at the other end.
async fn probe_port_forward(context: &str, service: &Service, port: u16) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let forward = match port_forward(context, &service.namespace, &service.target, port).await {
        Ok(forward) => forward,
        Err(err) => return Some(format!("{err:#}")),
    };
    let addr = forward.url.trim_start_matches("http://").to_string();
    let hung_up = async {
        let mut conn = tokio::net::TcpStream::connect(addr).await?;
        // The end of our side, so that a server waiting for a request
        // hangs up rather than keeping us waiting.
        conn.shutdown().await?;
        conn.read(&mut [0; 1]).await
    };
    // kubectl takes the connection first and finds out after. Then it
    // hangs up, as a server that's there may, but says why.
    match tokio::time::timeout(Duration::from_secs(3), hung_up).await {
        Err(_) | Ok(Ok(1..)) => None,
        Ok(_) => {
            let said = forward.refusal(Duration::from_millis(700)).await?;
            Some(if said.contains("connection refused") {
                format!("nothing answers on port {port} of its pod to kubectl port-forward")
            } else {
                said
            })
        }
    }
}

/// `svc`, `svc:port` or a bare port number off `namespace/...`.
pub fn parse_pick(pick: &str) -> Result<(String, Option<u16>)> {
    match pick.rsplit_once(':') {
        Some((name, port)) => Ok((
            name.to_string(),
            Some(
                port.parse()
                    .with_context(|| format!("'{port}' is not a port"))?,
            ),
        )),
        None => Ok((pick.to_string(), None)),
    }
}

/// The local port to ask for first.
pub fn preferred(port: u16) -> u16 {
    if port < 1024 { port + 10_000 } else { port }
}

/// The local ports this run has handed out, so two forwards never get
/// the same one before kubectl has bound it.
#[derive(Default, Clone)]
pub struct Taken(Arc<Mutex<BTreeSet<u16>>>);

impl Taken {
    /// A free local port for `port`, `preferred` when it can.
    pub fn take(&self, port: u16, free: impl Fn(u16) -> bool) -> Result<u16> {
        let mut taken = self.0.lock().expect("not poisoned");
        let want = preferred(port);
        let local = if !taken.contains(&want) && free(want) {
            want
        } else {
            loop {
                let p = any_free_port()?;
                if !taken.contains(&p) {
                    break p;
                }
            }
        };
        taken.insert(local);
        Ok(local)
    }

    /// Gives `local` back once nothing forwards on it.
    pub fn give_back(&self, local: u16) {
        self.0.lock().expect("not poisoned").remove(&local);
    }
}

/// Gives every port a free local one, `preferred` when it can.
pub fn assign(services: &mut [Service], taken: &Taken, free: impl Fn(u16) -> bool) -> Result<()> {
    for service in services.iter_mut() {
        for p in &mut service.ports {
            p.local = taken.take(p.known(), &free)?;
        }
    }
    Ok(())
}

pub fn is_free(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

fn any_free_port() -> Result<u16> {
    Ok(TcpListener::bind(("127.0.0.1", 0))
        .context("finding a free local port")?
        .local_addr()?
        .port())
}

/// What the port is, and how to reach it on localhost.
pub fn describe(service: &Service, port: &Port) -> (String, String) {
    let hint = hint(service, port);
    let what = match hint {
        Some(h) => h.what.to_string(),
        None if port.name.is_empty() => String::new(),
        None => port.name.clone(),
    };
    let http = hint.is_some() || !NOT_HTTP.contains(&port.name.as_str());
    let at = if http {
        format!(
            "http{}://localhost:{}{}",
            if https(service, port) { "s" } else { "" },
            port.local,
            hint.map_or("/", |h| h.path)
        )
    } else {
        format!("localhost:{}", port.local)
    };
    (what, at)
}

/// Forwards `service` until the process ends, starting kubectl again
/// whenever it stops.
pub async fn keep_forwarding(context: String, service: Service) {
    if let Via::Exec { containers } = &service.via {
        let container = containers.first().cloned().unwrap_or_default();
        return relay(context, service, container).await;
    }
    let label = format!("{}/{}", service.namespace, service.name);
    let mut args = vec![
        "--context".to_string(),
        context,
        "-n".into(),
        service.namespace.clone(),
        "port-forward".into(),
        service.target.clone(),
    ];
    args.extend(
        service
            .ports
            .iter()
            .map(|p| format!("{}:{}", p.local, p.port)),
    );
    let mut up_before = false;
    loop {
        let why = forward_once(&args, &label, &mut up_before).await;
        eprintln!("{label}: {why}; again in 3s");
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// One run of kubectl port-forward, and why it ended.
async fn forward_once(args: &[String], label: &str, up_before: &mut bool) -> String {
    let child = Command::new("kubectl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(err) => return format!("running kubectl: {err}"),
    };
    let mut out = BufReader::new(child.stdout.take().expect("stdout is piped")).lines();
    let mut err = BufReader::new(child.stderr.take().expect("stderr is piped")).lines();
    let mut last_error = String::new();
    loop {
        tokio::select! {
            line = out.next_line() => match line {
                Ok(Some(line)) => {
                    // "Forwarding from 127.0.0.1:8428 -> 8428", once per port.
                    if line.starts_with("Forwarding from 127.0.0.1") && *up_before {
                        eprintln!("{label}: forwarding again");
                        *up_before = false;
                    }
                }
                _ => break,
            },
            line = err.next_line() => match line {
                // kubectl's last word on a refused connection is only
                // "lost connection to pod"; the reason came before it.
                Ok(Some(line)) if !line.trim().is_empty() && !(line.contains("lost connection to pod") && !last_error.is_empty()) => {
                    last_error = line.trim().to_string();
                }
                Ok(Some(_)) => {}
                _ => break,
            },
        }
    }
    let status = child.wait().await;
    *up_before = true;
    match (last_error.is_empty(), status) {
        (false, _) => format!("kubectl port-forward stopped: {last_error}"),
        (true, Ok(s)) => format!("kubectl port-forward stopped ({s})"),
        (true, Err(e)) => format!("kubectl port-forward stopped: {e}"),
    }
}

/// The exit code of [`RELAY`] in a container with nothing to run it.
const NO_TOOL: i32 = 42;

/// What `kubectl exec` runs in a container for one connection brought home
/// ([`relay_args`]): connects to the port, its first argument, on the pod's
/// loopback and relays it to stdin and stdout, passing on an end of input
/// as a half close. With what the image has: python3 ([`RELAY_PYTHON`],
/// every workspace), perl ([`RELAY_PERL`], every Debian) or nc (every
/// Alpine; OpenBSD's only half closes with `-N`).
const RELAY: &str = r#"has() { command -v "$1" >/dev/null 2>&1; }
if has python3; then exec python3 -c "$2" "$1"; fi
if has perl; then exec perl -e "$3" "$1"; fi
has nc || exit 42
case "$(nc -h 2>&1)" in *-N*) exec nc -N 127.0.0.1 "$1" ;; esac
exec nc 127.0.0.1 "$1"
"#;

const RELAY_PYTHON: &str = r#"import socket, sys, threading
def dial(port):
    try:
        return socket.create_connection(("127.0.0.1", port))
    except OSError as e:
        try:
            return socket.create_connection(("::1", port))
        except OSError:
            raise e from None
s = dial(int(sys.argv[1]))
def up():
    i = sys.stdin.buffer.raw
    while b := i.read(65536):
        s.sendall(b)
    s.shutdown(socket.SHUT_WR)
threading.Thread(target=up, daemon=True).start()
o = sys.stdout.buffer
while b := s.recv(65536):
    o.write(b)
    o.flush()
"#;

/// A process each way, so neither side waits for the other to read.
const RELAY_PERL: &str = r#"use IO::Socket::INET;
my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1", PeerPort => $ARGV[0]) or die "$!\n";
sub pump {
    my ($from, $to) = @_;
    while (sysread($from, my $b, 65536)) {
        my $at = 0;
        while ($at < length $b) {
            $at += syswrite($to, $b, length($b) - $at, $at) || return;
        }
    }
}
my $up = fork // die "$!\n";
if (!$up) { pump(\*STDIN, $s); shutdown($s, 1); exit 0 }
pump($s, \*STDOUT);
kill "KILL", $up;
waitpid $up, 0;
exit 0;
"#;

/// The kubectl arguments that relay one connection to `port` in the pod
/// behind `service`, through `container`. kubectl finds the pod each time,
/// so a new one takes over from one that's gone.
fn relay_args(context: &str, service: &Service, container: &str, port: u16) -> Vec<String> {
    [
        "--context",
        context,
        "-n",
        &service.namespace,
        "exec",
        "-i",
        &service.target,
        "-c",
        container,
        "--",
        "sh",
        "-c",
        RELAY,
        "sh",
        &port.to_string(),
        RELAY_PYTHON,
        RELAY_PERL,
    ]
    .map(String::from)
    .to_vec()
}

/// Forwards the ports of `service` over `kubectl exec` until the process
/// ends: a listener on each local port, and for each connection to it an
/// exec into `container` that connects to the port on the pod's loopback
/// ([`RELAY`]). A new connection costs an exec, a few hundred milliseconds;
/// one that is open is as quick as any.
async fn relay(context: String, service: Service, container: String) {
    // Dropped, when the port closes, it ends every listener and connection.
    let mut ports = tokio::task::JoinSet::new();
    for port in service.ports.clone() {
        let args = relay_args(&context, &service, &container, port.inside);
        let label = format!("{}/{}:{}", service.namespace, service.name, port.port);
        let tls = https(&service, &port);
        ports.spawn(relay_port(label, args, port, tls));
    }
    while ports.join_next().await.is_some() {}
}

/// One local port of [`relay`], each connection with a kubectl of `args`;
/// with `tls`, localhost speaks https and the pod still http.
async fn relay_port(label: String, args: Vec<String>, port: Port, tls: bool) {
    let tls = match tls.then(localhost_tls).transpose() {
        Ok(tls) => tls.map(|(config, _)| tokio_rustls::TlsAcceptor::from(Arc::new(config))),
        Err(err) => return eprintln!("{label}: no certificate for localhost: {err:#}"),
    };
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port.local)).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("{label}: can't listen on localhost:{}: {err}", port.local);
            return;
        }
    };
    let mut conns = tokio::task::JoinSet::new();
    loop {
        match listener.accept().await {
            Ok((conn, _)) => {
                let (label, args, tls) = (label.clone(), args.clone(), tls.clone());
                conns.spawn(async move {
                    match tls {
                        None => relay_conn(label, args, port.inside, conn).await,
                        // A browser that hasn't been told to trust the
                        // certificate hangs up here, and says so itself.
                        Some(tls) => {
                            if let Ok(conn) = tls.accept(conn).await {
                                relay_conn(label, args, port.inside, conn).await;
                            }
                        }
                    }
                });
            }
            Err(err) => {
                eprintln!("{label}: {err}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        while conns.try_join_next().is_some() {}
    }
}

/// One connection of [`relay_port`], to `port` in the pod.
async fn relay_conn(
    label: String,
    args: Vec<String>,
    port: u16,
    conn: impl AsyncRead + AsyncWrite,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let child = Command::new("kubectl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(err) => return eprintln!("{label}: running kubectl: {err}"),
    };
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut stderr = child.stderr.take().expect("stderr is piped");
    let errors = tokio::spawn(async move {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text).await;
        text
    });
    let (mut from, mut to) = tokio::io::split(conn);
    let up = async move {
        let _ = tokio::io::copy(&mut from, &mut stdin).await;
        // The end of stdin is a half close on the other side.
        drop(stdin);
        std::future::pending::<()>().await
    };
    let down = async {
        let _ = tokio::io::copy(&mut stdout, &mut to).await;
        let _ = to.shutdown().await;
    };
    tokio::select! {
        _ = up => {}
        _ = down => {}
    }
    let status = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    if let Ok(Ok(status)) = status
        && !status.success()
        && let Ok(text) = errors.await
        && let Probe::Fails(why) = verdict(status.code(), &text, port)
    {
        eprintln!("{label}: {why}");
    }
}

/// Whether `uz forward` is pointed at the workspaces: `ws` or `workspace`.
pub fn is_workspaces(namespace: &str) -> bool {
    namespace == "ws" || namespace == workspace::NAMESPACE
}

/// The forwards to a workspace's pod for `ports`, before they are given
/// local ones.
pub fn workspace_service(name: &str, ports: &[u16]) -> Service {
    Service {
        namespace: workspace::NAMESPACE.into(),
        name: name.into(),
        target: format!("deploy/{}", workspace::object(name)),
        ports: ports
            .iter()
            .map(|&port| Port {
                port,
                name: String::new(),
                local: 0,
                inside: port,
                gated: false,
            })
            .collect(),
        via: Via::Exec {
            containers: vec![workspace::CONTAINER.into()],
        },
    }
}

/// The ports listened on in `/proc/net/tcp` and `/proc/net/tcp6`, but
/// sshd's, which `ssh` is for, and the ephemeral ones (32768 and up) the
/// editor's server, language servers and debuggers pick at random. Name
/// one of those to forward it anyway.
pub fn listening(proc_net: &str) -> BTreeSet<u16> {
    proc_net
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let local = fields.nth(1)?;
            // 0A is LISTEN.
            if fields.nth(1)? != "0A" {
                return None;
            }
            u16::from_str_radix(local.rsplit_once(':')?.1, 16).ok()
        })
        .filter(|&p| p != workspace::SSH_PORT && p < 32_768)
        .collect()
}

/// Forwards what listens in workspace `name` until the process ends:
/// looks every two seconds, forwards a port that opens and lets go of one
/// that closes.
pub async fn follow_workspace(context: String, name: String, taken: Taken) {
    let label = format!("{}/{name}", workspace::NAMESPACE);
    let target = format!("deploy/{}", workspace::object(&name));
    let mut forwards: BTreeMap<u16, (u16, tokio::task::JoinHandle<()>)> = BTreeMap::new();
    let mut failing = false;
    loop {
        let out = kubectl(
            &context,
            &[
                "-n",
                workspace::NAMESPACE,
                "exec",
                &target,
                "--",
                "cat",
                "/proc/net/tcp",
                "/proc/net/tcp6",
            ],
        )
        .await;
        match out {
            Ok(out) => {
                failing = false;
                let open = listening(&out);
                forwards.retain(|port, (local, forward)| {
                    if open.contains(port) {
                        return true;
                    }
                    forward.abort();
                    taken.give_back(*local);
                    println!("  {label}:{port} closed");
                    false
                });
                for &port in open.difference(&forwards.keys().copied().collect()) {
                    let mut service = workspace_service(&name, &[port]);
                    let local = match taken.take(port, is_free) {
                        Ok(local) => local,
                        Err(err) => {
                            eprintln!("{label}:{port}: {err:#}");
                            continue;
                        }
                    };
                    service.ports[0].local = local;
                    let (_, at) = describe(&service, &service.ports[0]);
                    println!("  {label}:{port}  {at}");
                    let forward = tokio::spawn(keep_forwarding(context.clone(), service));
                    forwards.insert(port, (local, forward));
                }
            }
            Err(err) if !failing => {
                failing = true;
                eprintln!("{label}: can't see what listens in it, trying again: {err:#}");
            }
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list() -> Value {
        json!({"items": [
            {"metadata": {"name": "vmsingle"}, "spec": {"selector": {"app": "vm"}, "ports": [
                {"name": "http", "port": 8428, "protocol": "TCP"}]}},
            {"metadata": {"name": "pdns"}, "spec": {"selector": {"app": "pdns"}, "ports": [
                {"name": "dns", "port": 53, "protocol": "UDP"},
                {"name": "dns-tcp", "port": 53, "protocol": "TCP"}]}},
            {"metadata": {"name": "external"}, "spec": {"ports": [{"port": 443}]}},
            {"metadata": {"name": "mail"}, "spec": {"selector": {"app": "mail"}, "ports": [
                {"name": "smtp", "port": 25}, {"name": "imaps", "port": 993}]}},
        ]})
    }

    #[test]
    fn forwards_tcp_ports_of_services_with_pods() {
        let found = services("obs", &list(), &[]).unwrap();
        let names: Vec<_> = found.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["mail", "pdns", "vmsingle"]);
        // UDP is left out.
        assert_eq!(found[1].ports.len(), 1);
        assert_eq!(found[1].ports[0].name, "dns-tcp");
    }

    #[test]
    fn picks_one_service_or_port() {
        let found = services("mail", &list(), &[parse_pick("mail:993").unwrap()]).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].ports.len(), 1);
        assert_eq!(found[0].ports[0].port, 993);
        assert!(services("mail", &list(), &[parse_pick("nope").unwrap()]).is_err());
        assert!(services("mail", &list(), &[parse_pick("mail:80").unwrap()]).is_err());
        assert!(parse_pick("mail:x").is_err());
    }

    #[test]
    fn keeps_ports_where_it_can() {
        let mut found = services("mail", &list(), &[]).unwrap();
        assign(&mut found, &Taken::default(), |p| p != 8428).unwrap();
        let mail = &found[0].ports;
        // Below 1024 needs root, so 10000 is added.
        assert_eq!((mail[0].local, mail[1].local), (10_025, 10_993));
        // 8428 is taken here, so another one.
        assert_ne!(found[2].ports[0].local, 8428);
    }

    #[test]
    fn links_to_the_known_ones() {
        let mut found = services("obs", &list(), &[parse_pick("vmsingle").unwrap()]).unwrap();
        assign(&mut found, &Taken::default(), |_| true).unwrap();
        let (what, at) = describe(&found[0], &found[0].ports[0]);
        assert_eq!(what, "metrics and dashboards (vmui)");
        assert_eq!(at, "http://localhost:8428/vmui/");
        let mut mail = services("mail", &list(), &[]).unwrap();
        assign(&mut mail, &Taken::default(), |_| true).unwrap();
        assert_eq!(describe(&mail[0], &mail[0].ports[0]).1, "localhost:10025");
    }

    #[test]
    fn sees_what_listens_in_a_workspace() {
        let proc_net = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1
   1: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2
   2: 0100007F:9C40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3
   3: 0100007F:0BB8 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 4
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1435 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 5
";
        // sshd, a connection and an ephemeral port are left out.
        assert_eq!(listening(proc_net), BTreeSet::from([3000, 5173]));
    }

    #[test]
    fn hands_out_a_port_once() {
        let taken = Taken::default();
        let a = taken.take(3000, |_| true).unwrap();
        let b = taken.take(3000, |_| true).unwrap();
        assert_eq!(a, 3000);
        assert_ne!(b, 3000);
        taken.give_back(3000);
        assert_eq!(taken.take(3000, |_| true).unwrap(), 3000);
    }

    /// A namespace as `vaultwarden` is: a pod on gVisor, its app on 8080
    /// and the gate in front, whose port is all the Service has.
    fn gated_namespace(class: &str) -> (Value, Value, Value) {
        let gate = mesh::Gate::behind_the_edge("vault", "vault", 8080);
        let mut deployment = json!({"spec": {"template": {"metadata": {"annotations": {}}, "spec": {
            "runtimeClassName": class,
            "initContainers": [{"name": "setup"}],
            "containers": [
                {"name": "backup", "ports": [{"name": "metrics", "containerPort": 9102}]},
                {"name": "vault", "ports": [{"name": "http", "containerPort": 8080}]},
            ],
            "volumes": [],
        }}}});
        gate.add_to(&mut deployment);
        let pod = |name: &str, phase: &str| {
            json!({
                "metadata": {"name": name, "namespace": "vault", "labels": {"app": "vault", "x": "y"}},
                "spec": deployment["spec"]["template"]["spec"],
                "status": {"phase": phase, "conditions": [{"type": "Ready", "status": "True"}]},
            })
        };
        let configs: Vec<Value> = gate
            .objects()
            .into_iter()
            .filter(|o| o["kind"] == "ConfigMap")
            .collect();
        (
            json!({"items": [{"metadata": {"name": "vault"}, "spec": {
                "selector": {"app": "vault"}, "ports": gate.service_ports(),
            }}]}),
            json!({"items": [pod("vault-old", "Failed"), pod("vault-new", "Running")]}),
            json!({"items": configs}),
        )
    }

    fn exec(containers: &[&str]) -> Via {
        Via::Exec {
            containers: containers.iter().map(|c| c.to_string()).collect(),
        }
    }

    #[test]
    fn goes_behind_the_gate_with_exec() {
        for class in [sandbox::CLASS, sandbox::HOSTNET_CLASS] {
            let (list, pods, configs) = gated_namespace(class);
            let found = services("vault", &list, &[]).unwrap();
            let (mut placed, dead) = place(found, &list, &pods, &configs, &Value::Null);
            assert_eq!(dead, []);
            assert_eq!(placed.len(), 1);
            // The app's container first; the gate's never.
            assert_eq!(placed[0].via, exec(&["vault", "backup"]));
            assign(&mut placed, &Taken::default(), |_| true).unwrap();
            let port = &placed[0].ports[0];
            assert_eq!((port.port, port.inside, port.local), (15443, 8080, 8080));
            assert_eq!(
                describe(&placed[0], port),
                ("http".into(), "http://localhost:8080/".into())
            );
        }
    }

    #[test]
    fn the_vault_gets_https() {
        let port = Port {
            port: mesh::PORT,
            name: "http".into(),
            local: 8080,
            inside: vaultwarden::PORT,
            gated: true,
        };
        let service = Service {
            namespace: vaultwarden::NAMESPACE.into(),
            name: vaultwarden::NAME.into(),
            target: String::new(),
            ports: vec![],
            via: exec(&[]),
        };
        let (what, at) = describe(&service, &port);
        assert_eq!(what, "password vault");
        assert_eq!(at, "https://localhost:8080/");
    }

    #[test]
    fn leaves_a_gate_out_when_the_app_has_a_port() {
        let (mut list, pods, configs) = gated_namespace(sandbox::HOSTNET_CLASS);
        let ports = list["items"][0]["spec"]["ports"].as_array_mut().unwrap();
        ports.push(json!({"name": "http", "port": 80, "targetPort": "http"}));
        let found = services("vault", &list, &[]).unwrap();
        let (placed, dead) = place(found, &list, &pods, &configs, &Value::Null);
        assert_eq!(dead, []);
        assert_eq!(placed.len(), 1);
        assert_eq!(placed[0].via, Via::PortForward);
        assert_eq!(placed[0].ports.len(), 1);
        assert_eq!(
            (placed[0].ports[0].port, placed[0].ports[0].inside),
            (80, 8080)
        );
    }

    #[test]
    fn port_forwards_only_where_that_reaches() {
        let list = json!({"items": [{"metadata": {"name": "web"}, "spec": {
            "selector": {"app": "web"}, "ports": [{"port": 80, "targetPort": 8080}]}}]});
        let classes = json!({"items": [
            {"metadata": {"name": "ours"}, "handler": "runsc"},
            {"metadata": {"name": "ours-hostnet"}, "handler": "runsc-hostnet"},
            {"metadata": {"name": "crun"}, "handler": "crun"},
        ]});
        let via = |class: Option<&str>, classes: &Value| {
            let pods = json!({"items": [{
                "metadata": {"name": "web-1", "labels": {"app": "web"}},
                "spec": {"runtimeClassName": class, "containers": [{"name": "web"}]},
                "status": {"phase": "Running"},
            }]});
            let found = services("shop", &list, &[]).unwrap();
            let (placed, _) = place(found, &list, &pods, &Value::Null, classes);
            placed[0].via.clone()
        };
        assert_eq!(via(None, &classes), Via::PortForward);
        assert_eq!(via(Some("crun"), &classes), Via::PortForward);
        assert_eq!(via(Some("ours-hostnet"), &classes), Via::PortForward);
        assert_eq!(via(Some("ours"), &classes), exec(&["web"]));
        // Who may not read the RuntimeClasses goes by the names.
        assert_eq!(via(Some(sandbox::CLASS), &Value::Null), exec(&["web"]));
        assert_eq!(
            via(Some(sandbox::HOSTNET_CLASS), &Value::Null),
            Via::PortForward
        );
    }

    #[test]
    fn says_why_a_port_has_nowhere_to_go() {
        let (list, pods, configs) = gated_namespace(sandbox::CLASS);
        let found = || services("vault", &list, &[]).unwrap();
        let (placed, dead) = place(
            found(),
            &list,
            &json!({"items": []}),
            &configs,
            &Value::Null,
        );
        assert_eq!(placed, []);
        assert_eq!(dead[0].what, "vault/vault:15443");
        assert_eq!(dead[0].why, "none of its pods is running");
        let (placed, dead) = place(found(), &list, &pods, &Value::Null, &Value::Null);
        assert_eq!(placed, []);
        assert!(dead[0].why.contains("ConfigMap can't be read"));
    }

    #[test]
    fn tells_what_kubectl_exec_said() {
        let gvisor = "error: Internal error occurred: OCI runtime exec failed: error finding \
                      executable \"sh\" in PATH [/bin]: no such file or directory";
        let runc = "OCI runtime exec failed: exec: \"sh\": executable file not found in $PATH";
        assert_eq!(verdict(Some(1), gvisor, 8080), Probe::NoTool);
        assert_eq!(verdict(Some(126), runc, 8080), Probe::NoTool);
        assert_eq!(verdict(Some(NO_TOOL), "", 8080), Probe::NoTool);
        assert_eq!(verdict(Some(0), "", 8080), Probe::Works);
        let refused = Probe::Fails("nothing answers on port 8080 in its pod".into());
        let ended = "command terminated with exit code 1\n";
        assert_eq!(verdict(Some(1), ended, 8080), refused);
        let python = format!("ConnectionRefusedError: [Errno 111] Connection refused\n{ended}");
        assert_eq!(verdict(Some(1), &python, 8080), refused);
        // Whoever may not exec into the pod is told so.
        let forbidden = "Error from server (Forbidden): pods \"vault-new\" is forbidden: User \
                         \"ada\" cannot create resource \"pods/exec\"";
        assert_eq!(
            verdict(Some(1), forbidden, 8080),
            Probe::Fails(forbidden.into())
        );
    }

    /// The relay itself, run here as `kubectl exec` runs it in a container
    /// with only python3, only perl, only nc and none of them.
    #[tokio::test]
    async fn relays_with_what_the_container_has() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let which = |tool: &str| {
            std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                .map(|dir| dir.join(tool))
                .find(|p| p.is_file())
        };
        let service = workspace_service("dev", &[]);
        let run = |tool: Option<&std::path::Path>, port: u16| {
            let bin = tempfile::tempdir().unwrap();
            if let Some(tool) = tool {
                let name = tool.file_name().unwrap();
                std::os::unix::fs::symlink(tool, bin.path().join(name)).unwrap();
            }
            let args = relay_args("core", &service, "workspace", port);
            let at = args.iter().position(|a| a == "--").unwrap();
            let child = Command::new(which(&args[at + 1]).unwrap())
                .args(&args[at + 2..])
                .env("PATH", bin.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            (child, bin)
        };
        let (child, _bin) = run(None, 1);
        let out = child.wait_with_output().await.unwrap();
        assert_eq!(out.status.code(), Some(NO_TOOL));

        for tool in ["python3", "perl", "nc"] {
            // Not every machine the tests run on has all of them.
            let Some(tool) = which(tool) else { continue };
            let app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = app.local_addr().unwrap().port();
            // Binary both ways, and an answer that only comes after the end
            // of the input: a half close has to get through.
            let sent: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
            let (mut child, _bin) = run(Some(&tool), port);
            let mut stdin = child.stdin.take().unwrap();
            let talk = async {
                stdin.write_all(&sent).await.unwrap();
                drop(stdin);
                child.wait_with_output().await.unwrap()
            };
            let answer = async {
                let (mut conn, _) = app.accept().await.unwrap();
                let mut got = Vec::new();
                conn.read_to_end(&mut got).await.unwrap();
                got.reverse();
                conn.write_all(&got).await.unwrap();
            };
            let both = async { tokio::join!(talk, answer).0 };
            let out = tokio::time::timeout(Duration::from_secs(20), both)
                .await
                .unwrap_or_else(|_| panic!("{} hangs", tool.display()));
            let mut want = sent.clone();
            want.reverse();
            assert!(out.stdout == want, "{} garbles", tool.display());
            assert_eq!(out.status.code(), Some(0), "{}", tool.display());
            drop(app);

            // Nothing listens there any more.
            let (child, _bin) = run(Some(&tool), port);
            let out = child.wait_with_output().await.unwrap();
            assert_eq!(
                verdict(
                    out.status.code(),
                    &String::from_utf8_lossy(&out.stderr),
                    port
                ),
                Probe::Fails(format!("nothing answers on port {port} in its pod")),
                "{}",
                tool.display()
            );
        }
    }
}
