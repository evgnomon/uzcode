// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Logs, as a daemon module (#25): the edge ships its own logs to
//! VictoriaLogs from the host, so no privileged pod with an API token has
//! to run on the nodes the internet talks to.
//!
//! The `obs` role of `uz kube sync` puts [`ANNOTATION`] on VictoriaLogs'
//! Service, naming the zones whose nodes ship their logs this way
//! (`ingress`). Every node reads its own Node, the Services and their
//! EndpointSlices with kube-proxy's credentials, which may read nothing
//! else, and on a node of such a zone sends to that Service: its cluster
//! IP, or straight to its ready pod when it's headless (VictoriaLogs'
//! chart makes it so), found again every minute:
//!
//! * every container's log, tailed from [`PODS_DIR`]
//!   (`<namespace>_<pod>_<uid>/<container>/<n>.log`, in the CRI format),
//!   with the namespace, pod and container taken from the path, under the
//!   names vl-collector gives them (`kubernetes.pod_namespace`, ...), so
//!   `uz kube logs` finds them the same way. Pod labels aren't there:
//!   they would need the API;
//! * the host's journal (k3s, the kernel, `uzcode.service`, sshd, ...),
//!   from `journalctl`, with its unit, identifier and level.
//!
//! Every line carries `host` (the node) and `collector: uzcoded`, which
//! is how the role sees the edge's logs are in before it takes
//! vl-collector off the ingress nodes.
//!
//! Every other node sends a part of its journal (#31, #253): when
//! VictoriaLogs' Service also says [`RUNTIME_ANNOTATION`] (`*`, every
//! node), the journal entries of Falco ([`RUNTIME_IDENTIFIER`], run by the
//! runtime module), kube-bench, `k3s.service` (or `k3s-agent.service`),
//! `uzcode.service`, systemd's own (`systemd.unit`, `systemd.exit_code`
//! and `systemd.exit_status` say which unit and how it exited) and the
//! kernel's go there from every node ([`RUNTIME_MATCHES`]), the ingress
//! nodes' with the rest of their journal. The kubelet's volume noise is
//! dropped and k3s's flood of 503s held to a few a minute ([`NOISE`]). Falco's JSON is taken apart: its message is the
//! line, and its rule, priority, tags and output fields are fields
//! (`falco.rule`, `falco.k8s.pod.name`, ...), which `vmalert-logs` alerts
//! on.
//!
//! What was sent is kept in [`STATE_PATH`] (each file's inode and offset,
//! the journal's cursor) only once VictoriaLogs took it, so a restart, of
//! the daemon or the host, carries on where it was. A file the kubelet
//! rotated is read to its end before its successor; on a restart it's
//! found again by its inode, as long as it isn't compressed yet. The first
//! start takes the files from their end (vl-collector had them up to
//! then) and the journal's last [`FIRST_JOURNAL`] entries.
//!
//! The way in is VictoriaLogs' NetworkPolicy, which lets every node's own
//! address on the pod network (where a host's connections into it come
//! from, as the API server's proxy's do) at its port, and nothing else in
//! `obs`; its own node's always get in. The host firewall has nothing to open: it holds what comes in,
//! not what a node sends to the pod network.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::kube::{KUBEPROXY_KUBECONFIG, kubectl, node_name};
use crate::daemon::Module;
use crate::error::{Context, Result};
use crate::kube;

/// On a Service of VictoriaLogs: the zones whose nodes send it their logs
/// from the host, comma separated. The same name as
/// `uz::kube::roles::obs::HOST_LOGS_ANNOTATION`.
pub const ANNOTATION: &str = "uzcode.ai/host-logs";

/// On the same Service: the zones whose nodes send it their runtime
/// detector's events, `*` for every node. The same name as
/// `uz::kube::roles::obs::RUNTIME_ANNOTATION`.
pub const RUNTIME_ANNOTATION: &str = "uzcode.ai/runtime-events";

/// The journal identifier of the runtime detector's events (Falco, run by
/// the runtime module).
pub const RUNTIME_IDENTIFIER: &str = "falco";

/// What every node sends under [`RUNTIME_ANNOTATION`], as `journalctl`
/// matches (`+` between groups that are or-ed): Falco's events and
/// kube-bench's results (the bench module, #32); k3s, the daemon and
/// systemd's own lines about units (#253), so a k3s that died can be read
/// without a debug pod on its node; and the kernel's (the OOM killer).
const RUNTIME_MATCHES: &[&str] = &[
    "SYSLOG_IDENTIFIER=falco",
    "SYSLOG_IDENTIFIER=kube-bench",
    "+",
    "_SYSTEMD_UNIT=k3s.service",
    "_SYSTEMD_UNIT=k3s-agent.service",
    "_SYSTEMD_UNIT=uzcode.service",
    "+",
    "_TRANSPORT=kernel",
    "+",
    "_PID=1",
];

/// Journal lines that come by the hundred and say nothing, each with how
/// many a minute go through on a node; the rest of the minute's are
/// dropped. A line is one when it holds all of a rule's words.
const NOISE: &[(&[&str], u32)] = &[
    // The kubelet's volume reconciler, at info, for every pod it mounts.
    (&["reconciler_common.go"], 0),
    (&["operationExecutor.VerifyControllerAttachedVolume"], 0),
    // k3s turning callers away while its apiserver isn't up: thousands
    // a minute then; a few say it happened.
    (&["Sending HTTP/", " 503 response"], 5),
    // AppArmor's audit mode, a line for every exec it watches.
    (&["apparmor=\"AUDIT\""], 5),
];

/// Where the kubelet keeps the containers' logs.
pub const PODS_DIR: &str = "/var/log/pods";

/// What was sent so far.
pub const STATE_PATH: &str = "/var/lib/uzcode/logs.json";
const STATE_DIR: &str = "/var/lib/uzcode";

/// The value of the `collector` field of every line sent from here.
pub const COLLECTOR: &str = "uzcoded";

/// How much goes in one request, about.
const BATCH_BYTES: usize = 1 << 20;
/// How much of one file is read at a time.
const FILE_READ: usize = 256 << 10;
/// The journal entries taken in on the first start.
const FIRST_JOURNAL: usize = 1000;
/// The journal entries held in memory, read but not sent yet.
const JOURNAL_PENDING: usize = 5000;

/// The fields that make a stream: one per container, and one per journal
/// identifier, on each node.
const STREAM_FIELDS: &str = "host,kubernetes.pod_namespace,kubernetes.pod_name,kubernetes.container_name,journal.identifier";

/// Where the logs go, as the cluster says for this node.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    /// VictoriaLogs' base URL.
    url: String,
    /// This node's name.
    node: String,
    scope: Scope,
}

/// What a node sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// The containers' logs and the whole journal: a zone named by
    /// [`ANNOTATION`].
    All,
    /// The journal entries of the runtime detector, kube-bench, k3s, the
    /// daemon, systemd and the kernel ([`RUNTIME_ANNOTATION`],
    /// [`RUNTIME_MATCHES`]).
    Runtime,
}

#[derive(Default)]
struct Shared {
    target: Mutex<Option<Target>>,
    /// What went wrong sending, while it does.
    status: Mutex<Option<String>>,
}

impl Shared {
    fn target(&self) -> Option<Target> {
        self.target.lock().ok().and_then(|t| t.clone())
    }

    fn set_status(&self, status: Option<String>) {
        if let Ok(mut s) = self.status.lock() {
            *s = status;
        }
    }
}

#[derive(Default)]
pub struct Logs {
    shared: Arc<Shared>,
    shipper: Option<JoinHandle<()>>,
    /// Where it sent as of the last reconcile, to say when that changes.
    sending: Option<Target>,
}

impl Module for Logs {
    fn name(&self) -> &'static str {
        "logs"
    }

    fn reconcile(&mut self, _force: bool) -> Result<()> {
        let settings = kube::Settings::load(kube::SETTINGS_PATH)?;
        // Before k3s runs there is no cluster to ask.
        let target = if settings.enabled && Path::new(KUBEPROXY_KUBECONFIG).exists() {
            find_target(&node_name(&settings))?
        } else {
            None
        };
        if target != self.sending {
            match &target {
                Some(t) if t.scope == Scope::All => {
                    eprintln!("logs: sending this node's logs and journal to {}", t.url)
                }
                Some(t) => eprintln!(
                    "logs: sending this node's Falco events, k3s, uzcoded, systemd and kernel journal to {}",
                    t.url
                ),
                None if self.sending.is_some() => eprintln!("logs: no longer sending logs"),
                None => {}
            }
        }
        if let Ok(mut t) = self.shared.target.lock() {
            *t = target.clone();
        }
        self.sending = target;
        if self.sending.is_some() && self.shipper.as_ref().is_none_or(|h| h.is_finished()) {
            let shared = self.shared.clone();
            self.shipper = Some(
                std::thread::Builder::new()
                    .name("logs".into())
                    .spawn(move || ship_loop(&shared))
                    .ctx("start the logs thread")?,
            );
        }
        match self.shared.status.lock().ok().and_then(|s| s.clone()) {
            Some(e) if self.sending.is_some() => bail!("{e}"),
            _ => Ok(()),
        }
    }

    fn on(&self) -> bool {
        self.sending.is_some()
    }

    fn stop(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Where this node sends its logs: the Service with [`ANNOTATION`] naming
/// its zone, else one with [`RUNTIME_ANNOTATION`] naming it, if there is
/// one.
fn find_target(me: &str) -> Result<Option<Target>> {
    let node: Value = serde_json::from_str(&kubectl(
        KUBEPROXY_KUBECONFIG,
        &["get", "node", me, "-o", "json"],
    )?)
    .ctx("read this node")?;
    // The controllers have none: only `*` names them.
    let zone = node["metadata"]["labels"][kube::ZONE_LABEL]
        .as_str()
        .unwrap_or_default();
    // kube-proxy may list the Services, not get one.
    let services: Value = serde_json::from_str(&kubectl(
        KUBEPROXY_KUBECONFIG,
        &["get", "services", "-A", "-o", "json"],
    )?)
    .ctx("read the Services")?;
    let Some((service, scope)) = pick(&services, zone) else {
        return Ok(None);
    };
    let (ip, port) = match &service.cluster_ip {
        Some(ip) => (ip.clone(), service.port),
        None => {
            let selector = format!("kubernetes.io/service-name={}", service.name);
            let slices: Value = serde_json::from_str(&kubectl(
                KUBEPROXY_KUBECONFIG,
                &[
                    "get",
                    "endpointslices",
                    "-n",
                    &service.namespace,
                    "-l",
                    &selector,
                    "-o",
                    "json",
                ],
            )?)
            .ctx("read the EndpointSlices")?;
            endpoint(&slices, &service).ok_or_else(|| {
                err!(
                    "{}/{} has no pod ready to take the logs yet",
                    service.namespace,
                    service.name
                )
            })?
        }
    };
    let url = if ip.contains(':') {
        format!("http://[{ip}]:{port}")
    } else {
        format!("http://{ip}:{port}")
    };
    Ok(Some(Target {
        url,
        node: me.to_string(),
        scope,
    }))
}

/// A Service that takes a zone's logs.
#[derive(Debug, PartialEq, Eq)]
struct Service {
    namespace: String,
    name: String,
    /// `None` for a headless one.
    cluster_ip: Option<String>,
    /// Its `http` port, or its first.
    port: u64,
    port_name: Option<String>,
}

/// The first Service in `services` (a List) whose [`ANNOTATION`] names
/// `zone`, to send it everything; else the first whose
/// [`RUNTIME_ANNOTATION`] names it or says `*`, to send it the runtime
/// detector's events.
fn pick(services: &Value, zone: &str) -> Option<(Service, Scope)> {
    let names = |s: &Value, annotation: &str, any: bool| {
        s["metadata"]["annotations"][annotation]
            .as_str()
            .is_some_and(|zones| {
                zones
                    .split(',')
                    .map(str::trim)
                    .any(|z| (!zone.is_empty() && z == zone) || (any && z == "*"))
            })
    };
    let items = services["items"].as_array()?;
    items
        .iter()
        .find(|s| names(s, ANNOTATION, false))
        .and_then(|s| service(s).map(|svc| (svc, Scope::All)))
        .or_else(|| {
            items
                .iter()
                .find(|s| names(s, RUNTIME_ANNOTATION, true))
                .and_then(|s| service(s).map(|svc| (svc, Scope::Runtime)))
        })
}

/// A Service's name, address and port, as [`pick`] gives it.
fn service(s: &Value) -> Option<Service> {
    let ports = s["spec"]["ports"].as_array()?;
    let port = ports
        .iter()
        .find(|p| p["name"] == "http")
        .or_else(|| ports.first())?;
    Some(Service {
        namespace: s["metadata"]["namespace"].as_str()?.to_string(),
        name: s["metadata"]["name"].as_str()?.to_string(),
        cluster_ip: s["spec"]["clusterIP"]
            .as_str()
            .filter(|ip| !ip.is_empty() && *ip != "None")
            .map(str::to_string),
        port: port["port"].as_u64()?,
        port_name: port["name"].as_str().map(str::to_string),
    })
}

/// A ready pod of a headless `service`, from its EndpointSlices (a
/// List): its address and the port its Service port goes to.
fn endpoint(slices: &Value, service: &Service) -> Option<(String, u64)> {
    slices["items"].as_array()?.iter().find_map(|slice| {
        let ports = slice["ports"].as_array();
        let port = ports
            .and_then(|ports| {
                ports
                    .iter()
                    .find(|p| p["name"].as_str() == service.port_name.as_deref())
                    .or_else(|| ports.first())
            })
            .and_then(|p| p["port"].as_u64())
            .unwrap_or(service.port);
        slice["endpoints"].as_array()?.iter().find_map(|e| {
            if e["conditions"]["ready"] == false {
                return None;
            }
            Some((e["addresses"][0].as_str()?.to_string(), port))
        })
    })
}

/// Read, send, remember, for as long as the daemon runs. While there is
/// nowhere to send, it waits, holding its place.
fn ship_loop(shared: &Shared) {
    let client = match client() {
        Ok(c) => c,
        Err(e) => {
            shared.set_status(Some(e.to_string()));
            return;
        }
    };
    let state = State::load(STATE_PATH);
    // Made when the node first sends its containers' logs, from where it
    // left off; again from their end when it starts again later.
    let mut saved = state.as_ref().and_then(|s| s.files.clone());
    let mut pods: Option<Pods> = None;
    let mut journal = Journal::new(state.and_then(|s| s.cursor));
    let mut said: Option<String> = None;
    let mut backoff = Duration::from_secs(1);
    loop {
        let Some(target) = shared.target() else {
            journal.pause();
            std::thread::sleep(Duration::from_secs(5));
            continue;
        };
        let mut batch = Batch::new(&target.node);
        let mut problem = None;
        if target.scope == Scope::All {
            let pods = pods.get_or_insert_with(|| Pods::new(PODS_DIR, saved.take().as_deref()));
            problem = pods.scan().err();
            pods.read(&mut batch);
        } else {
            pods = None;
        }
        journal.only(match target.scope {
            Scope::All => None,
            Scope::Runtime => Some(RUNTIME_MATCHES),
        });
        if let Err(e) = journal.read(&mut batch) {
            problem.get_or_insert(e);
        }
        let sent = if batch.is_empty() {
            Ok(())
        } else {
            send(&client, &target.url, &batch.body)
        };
        let failed = sent.is_err();
        match sent {
            Ok(()) => {
                if let Some(pods) = &mut pods {
                    pods.commit();
                }
                journal.commit();
                backoff = Duration::from_secs(1);
                if pods.as_ref().is_some_and(|p| p.dirty) || journal.dirty {
                    let state = State {
                        files: pods.as_ref().map(Pods::positions),
                        cursor: journal.cursor.clone(),
                    };
                    match state.save(STATE_PATH) {
                        Ok(()) => {
                            if let Some(pods) = &mut pods {
                                pods.dirty = false;
                            }
                            journal.dirty = false;
                        }
                        Err(e) => {
                            problem.get_or_insert(e);
                        }
                    }
                }
            }
            Err(e) => {
                if let Some(pods) = &mut pods {
                    pods.rollback();
                }
                journal.rollback();
                problem = Some(e);
            }
        }
        let now = problem.map(|e| e.to_string());
        if now != said {
            match &now {
                Some(e) => eprintln!("logs: {e}"),
                None => eprintln!("logs: sending again"),
            }
            said = now.clone();
            shared.set_status(now.clone());
        }
        if failed {
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(60));
        } else if !batch.full() {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

fn client() -> Result<reqwest::blocking::Client> {
    crate::tls::install();
    reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("uzcoded/", env!("UZCODE_VERSION")))
        .build()
        .ctx("make an HTTP client")
}

/// Hand one batch of JSON lines to VictoriaLogs.
fn send(client: &reqwest::blocking::Client, url: &str, body: &[u8]) -> Result<()> {
    let endpoint = format!(
        "{url}/insert/jsonline?_stream_fields={STREAM_FIELDS}&_msg_field=_msg&_time_field=_time"
    );
    let resp = client
        .post(&endpoint)
        .header("Content-Type", "application/stream+json")
        .body(body.to_vec())
        .send()
        .with_ctx(|| format!("send logs to VictoriaLogs at {url}"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().unwrap_or_default();
        bail!(
            "VictoriaLogs at {url} took no logs: {status} {}",
            text.trim().chars().take(200).collect::<String>()
        );
    }
    Ok(())
}

/// The lines of one request: JSON, one object a line, each with the node
/// and the collector.
struct Batch {
    node: String,
    body: Vec<u8>,
}

impl Batch {
    fn new(node: &str) -> Batch {
        Batch {
            node: node.to_string(),
            body: Vec::new(),
        }
    }

    fn room(&self) -> usize {
        BATCH_BYTES.saturating_sub(self.body.len())
    }

    fn full(&self) -> bool {
        self.room() == 0
    }

    fn is_empty(&self) -> bool {
        self.body.is_empty()
    }

    fn push(&mut self, mut record: Map<String, Value>) {
        record.insert("host".into(), json!(self.node));
        record.insert("collector".into(), json!(COLLECTOR));
        if serde_json::to_writer(&mut self.body, &Value::Object(record)).is_ok() {
            self.body.push(b'\n');
        }
    }
}

/// What [`STATE_PATH`] keeps.
#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    /// None while the node sends no containers' logs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    files: Option<Vec<Position>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
}

/// How far a log file was sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Position {
    /// Where it was found: its name before any rotation.
    path: PathBuf,
    inode: u64,
    offset: u64,
}

impl State {
    /// `None` when nothing was ever sent from here: the first start.
    fn load(path: &str) -> Option<State> {
        let body = fs::read_to_string(path).ok()?;
        match serde_json::from_str(&body) {
            Ok(state) => Some(state),
            Err(e) => {
                eprintln!("logs: {path} is unreadable ({e}); starting from the logs' end");
                None
            }
        }
    }

    /// Written whole or not at all, never logged: it changes every second.
    fn save(&self, path: &str) -> Result<()> {
        let body = serde_json::to_vec(self).ctx("encode the logs' state")?;
        let dir = Path::new(path)
            .parent()
            .map_or(STATE_DIR.into(), Path::to_path_buf);
        fs::create_dir_all(&dir).with_ctx(|| format!("create {}", dir.display()))?;
        let tmp = format!("{path}.tmp");
        let write = || -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
            fs::rename(&tmp, path)
        };
        write().with_ctx(|| format!("write {path}"))
    }
}

/// The pod, namespace and container a log file belongs to, from its path.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PodMeta {
    namespace: String,
    pod: String,
    container: String,
}

impl PodMeta {
    /// From `<root>/<namespace>_<pod>_<uid>/<container>/<n>.log`. Neither
    /// a namespace nor a pod name may hold `_`.
    fn of(path: &Path) -> Option<PodMeta> {
        let container = path.parent()?;
        let pod_dir = container.parent()?.file_name()?.to_str()?;
        let mut parts = pod_dir.splitn(3, '_');
        let (namespace, pod, uid) = (parts.next()?, parts.next()?, parts.next()?);
        if namespace.is_empty() || pod.is_empty() || uid.is_empty() {
            return None;
        }
        Some(PodMeta {
            namespace: namespace.to_string(),
            pod: pod.to_string(),
            container: container.file_name()?.to_str()?.to_string(),
        })
    }
}

/// One log file being read, by its inode: a rotated file is still this
/// one until it's read to its end.
struct Tracked {
    path: PathBuf,
    meta: PodMeta,
    file: File,
    inode: u64,
    /// Sent up to here.
    offset: u64,
    /// Read into the batch in flight up to here.
    read_to: u64,
}

/// The containers' logs under one directory.
struct Pods {
    root: PathBuf,
    files: BTreeMap<u64, Tracked>,
    /// Take files found now from their end: nothing was sent before.
    from_end: bool,
    /// The positions changed since they were last saved.
    dirty: bool,
}

impl Pods {
    /// Picks up where `saved` says, or from the files' end when nothing
    /// was saved.
    fn new(root: &str, saved: Option<&[Position]>) -> Pods {
        let mut pods = Pods {
            root: PathBuf::from(root),
            files: BTreeMap::new(),
            from_end: saved.is_none(),
            dirty: saved.is_none(),
        };
        for p in saved.unwrap_or_default() {
            match reopen(p) {
                Some(t) => {
                    pods.files.insert(t.inode, t);
                }
                None => eprintln!(
                    "logs: {} (inode {}) is gone, rotated away while the daemon was down; \
                     what it held past offset {} wasn't sent",
                    p.path.display(),
                    p.inode,
                    p.offset
                ),
            }
        }
        pods
    }

    /// Take in the files there are now, and let go of those read to
    /// their end that the kubelet rotated or removed.
    fn scan(&mut self) -> Result<()> {
        let mut current = BTreeSet::new();
        let pods = match fs::read_dir(&self.root) {
            Ok(dir) => dir,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => bail!("read {}: {e}", self.root.display()),
        };
        for pod in pods.flatten() {
            for container in fs::read_dir(pod.path()).into_iter().flatten().flatten() {
                for log in fs::read_dir(container.path())
                    .into_iter()
                    .flatten()
                    .flatten()
                {
                    let path = log.path();
                    // `<n>.log`, the current file; rotated ones have a date after.
                    if path.extension().is_none_or(|e| e != "log") {
                        continue;
                    }
                    let Ok(meta) = fs::metadata(&path) else {
                        continue;
                    };
                    current.insert(meta.ino());
                    if self.files.contains_key(&meta.ino()) {
                        continue;
                    }
                    let (Some(pod_meta), Ok(file)) = (PodMeta::of(&path), File::open(&path)) else {
                        continue;
                    };
                    let offset = if self.from_end { meta.len() } else { 0 };
                    self.files.insert(
                        meta.ino(),
                        Tracked {
                            path,
                            meta: pod_meta,
                            file,
                            inode: meta.ino(),
                            offset,
                            read_to: offset,
                        },
                    );
                    self.dirty = true;
                }
            }
        }
        self.from_end = false;
        let before = self.files.len();
        self.files.retain(|inode, t| {
            current.contains(inode)
                || t.read_to != t.offset
                || t.file.metadata().is_ok_and(|m| m.len() > t.offset)
        });
        self.dirty |= self.files.len() != before;
        Ok(())
    }

    /// Read what's new of every file into `batch`, as far as it has room.
    fn read(&mut self, batch: &mut Batch) {
        for t in self.files.values_mut() {
            let room = batch.room().min(FILE_READ);
            if room == 0 {
                return;
            }
            let len = t.file.metadata().map(|m| m.len()).unwrap_or(0);
            if len < t.read_to {
                // Truncated in place: start it over.
                eprintln!(
                    "logs: {} was truncated; reading it from the start",
                    t.path.display()
                );
                (t.offset, t.read_to) = (0, 0);
                self.dirty = true;
            }
            if len == t.read_to {
                continue;
            }
            let mut buf = vec![0; room.min((len - t.read_to) as usize)];
            let Ok(n) = t.file.read_at(&mut buf, t.read_to) else {
                continue;
            };
            buf.truncate(n);
            let (entries, used) = parse_cri(&buf, n == room);
            for e in entries {
                let mut r = Map::new();
                r.insert("_time".into(), json!(e.time));
                r.insert("_msg".into(), json!(e.message));
                r.insert("stream".into(), json!(e.stream));
                r.insert("kubernetes.pod_namespace".into(), json!(t.meta.namespace));
                r.insert("kubernetes.pod_name".into(), json!(t.meta.pod));
                r.insert("kubernetes.container_name".into(), json!(t.meta.container));
                r.insert("kubernetes.pod_node_name".into(), json!(batch.node));
                batch.push(r);
            }
            t.read_to += used as u64;
        }
    }

    fn commit(&mut self) {
        for t in self.files.values_mut() {
            if t.offset != t.read_to {
                t.offset = t.read_to;
                self.dirty = true;
            }
        }
    }

    fn rollback(&mut self) {
        for t in self.files.values_mut() {
            t.read_to = t.offset;
        }
    }

    fn positions(&self) -> Vec<Position> {
        self.files
            .values()
            .map(|t| Position {
                path: t.path.clone(),
                inode: t.inode,
                offset: t.offset,
            })
            .collect()
    }
}

/// The file a saved position was in: at its path still, or rotated next
/// to it (by its inode).
fn reopen(p: &Position) -> Option<Tracked> {
    let meta = PodMeta::of(&p.path)?;
    let at = |path: &Path| -> Option<File> {
        let file = File::open(path).ok()?;
        (file.metadata().ok()?.ino() == p.inode).then_some(file)
    };
    let file = at(&p.path).or_else(|| {
        fs::read_dir(p.path.parent()?)
            .ok()?
            .flatten()
            .filter(|e| e.metadata().is_ok_and(|m| m.ino() == p.inode))
            .find_map(|e| at(&e.path()))
    })?;
    Some(Tracked {
        path: p.path.clone(),
        meta,
        file,
        inode: p.inode,
        offset: p.offset,
        read_to: p.offset,
    })
}

/// One log entry, its partial lines joined.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    time: String,
    stream: String,
    message: String,
}

/// The whole entries in `buf` (lines in the CRI format, `<time> <stream>
/// <P|F> <message>`), and how many bytes they took. An entry whose last
/// part isn't in `buf` yet is left for the next read, unless `buf` is all
/// that one read takes (`full`) and nothing in it is whole: then it goes
/// as far as it got, so a huge entry can't hold the file up.
fn parse_cri(buf: &[u8], full: bool) -> (Vec<Entry>, usize) {
    let mut entries = Vec::new();
    let mut used = 0;
    let mut at = 0;
    let mut partial: Option<Entry> = None;
    while let Some(end) = buf[at..].iter().position(|b| *b == b'\n') {
        let line = String::from_utf8_lossy(&buf[at..at + end]);
        at += end + 1;
        let mut fields = line.splitn(4, ' ');
        let (time, stream, tag, message) = (
            fields.next().unwrap_or_default(),
            fields.next().unwrap_or_default(),
            fields.next().unwrap_or_default(),
            fields.next().unwrap_or_default(),
        );
        if !matches!(tag, "P" | "F") {
            // Not CRI: the line as it is.
            if let Some(p) = partial.take() {
                entries.push(p);
            }
            entries.push(Entry {
                time: String::new(),
                stream: String::new(),
                message: line.into_owned(),
            });
            used = at;
            continue;
        }
        let entry = partial.get_or_insert_with(|| Entry {
            time: time.to_string(),
            stream: stream.to_string(),
            message: String::new(),
        });
        entry.message.push_str(message);
        if tag == "F" {
            entries.extend(partial.take());
            used = at;
        }
    }
    if full
        && used == 0
        && let Some(p) = partial
    {
        entries.push(p);
        used = at;
    }
    // No time: VictoriaLogs takes the time it gets it.
    for e in &mut entries {
        if e.time.is_empty() {
            e.time = rfc3339_now();
        }
    }
    (entries, used)
}

/// The host's journal, from `journalctl --follow` in a thread of its own.
struct Journal {
    /// Sent up to here.
    cursor: Option<String>,
    /// Read up to here: where a new `journalctl` starts.
    read_cursor: Option<String>,
    /// Read, not sent yet: each entry's cursor and record.
    pending: Vec<(String, Map<String, Value>)>,
    /// How many of `pending` are in the batch in flight.
    in_flight: usize,
    follower: Option<(Child, Receiver<String>)>,
    dirty: bool,
    /// Only the entries these `journalctl` matches take, or all of them.
    only: Option<&'static [&'static str]>,
    noise: Noise,
}

impl Journal {
    fn new(cursor: Option<String>) -> Journal {
        Journal {
            read_cursor: cursor.clone(),
            cursor,
            pending: Vec::new(),
            in_flight: 0,
            follower: None,
            dirty: false,
            only: None,
            noise: Noise::default(),
        }
    }

    /// Follow only the entries `matches` take from now on, or all of them.
    fn only(&mut self, matches: Option<&'static [&'static str]>) {
        if self.only != matches {
            self.pause();
            self.only = matches;
        }
    }

    fn follow(&mut self) -> Result<()> {
        let mut cmd = Command::new("journalctl");
        // --all: without it, a field over 4096 bytes comes as null, and
        // Falco's events and heartbeats are often longer.
        cmd.args([
            "--follow",
            "--output=json",
            "--all",
            "--no-pager",
            "--quiet",
        ]);
        match &self.read_cursor {
            Some(c) => cmd.arg(format!("--after-cursor={c}")),
            None => cmd.arg(format!("--lines={FIRST_JOURNAL}")),
        };
        cmd.args(self.only.unwrap_or_default());
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ctx("run journalctl")?;
        let out = child
            .stdout
            .take()
            .ok_or_else(|| err!("journalctl gave no output"))?;
        // Bounded: journalctl waits while the entries aren't sent.
        let (tx, rx) = mpsc::sync_channel(1024);
        std::thread::Builder::new()
            .name("logs-journal".into())
            .spawn(move || {
                for line in BufReader::new(out).lines().map_while(std::io::Result::ok) {
                    if tx.send(line).is_err() {
                        return;
                    }
                }
            })
            .ctx("start the journal reader")?;
        self.follower = Some((child, rx));
        Ok(())
    }

    /// Stop `journalctl`; what was read stays pending.
    fn pause(&mut self) {
        if let Some((mut child, _)) = self.follower.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn read(&mut self, batch: &mut Batch) -> Result<()> {
        if self.follower.is_none() {
            self.follow()?;
        }
        let mut ended = false;
        if let Some((_, rx)) = &self.follower {
            while self.pending.len() < JOURNAL_PENDING {
                match rx.try_recv() {
                    Ok(line) => {
                        if let Some((cursor, record)) = serde_json::from_str(&line)
                            .ok()
                            .as_ref()
                            .and_then(journal_record)
                        {
                            self.read_cursor = Some(cursor.clone());
                            if self.noise.keep(&record) {
                                self.pending.push((cursor, record));
                            }
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        ended = true;
                        break;
                    }
                }
            }
        }
        if ended {
            // Started again on the next read, after what it gave.
            self.pause();
        }
        self.in_flight = 0;
        for (_, record) in &self.pending {
            if batch.full() {
                break;
            }
            batch.push(record.clone());
            self.in_flight += 1;
        }
        Ok(())
    }

    fn commit(&mut self) {
        if self.in_flight == 0 {
            return;
        }
        let sent: Vec<_> = self.pending.drain(..self.in_flight).collect();
        self.cursor = sent.last().map(|(c, _)| c.clone());
        self.in_flight = 0;
        self.dirty = true;
    }

    fn rollback(&mut self) {
        self.in_flight = 0;
    }
}

/// How many of each [`NOISE`] rule's lines went through in the minute.
#[derive(Default)]
struct Noise {
    /// Per rule: the minute (of the lines' own time) and the count in it.
    seen: Vec<(String, u32)>,
}

impl Noise {
    /// Whether `record` goes: it isn't noise, or its rule has room left
    /// in its minute.
    fn keep(&mut self, record: &Map<String, Value>) -> bool {
        let message = record["_msg"].as_str().unwrap_or_default();
        let Some(rule) = NOISE
            .iter()
            .position(|(words, _)| words.iter().all(|w| message.contains(w)))
        else {
            return true;
        };
        // `2026-01-01T00:00`, of an RFC 3339 time.
        let minute = record
            .get("_time")
            .and_then(Value::as_str)
            .and_then(|t| t.get(..16))
            .unwrap_or_default();
        self.seen.resize(NOISE.len(), (String::new(), 0));
        let (at, count) = &mut self.seen[rule];
        if at != minute {
            (*at, *count) = (minute.to_string(), 0);
        }
        *count += 1;
        *count <= NOISE[rule].1
    }
}

/// An entry of `journalctl --output=json` as a record, with its cursor.
fn journal_record(entry: &Value) -> Option<(String, Map<String, Value>)> {
    let cursor = entry["__CURSOR"].as_str()?.to_string();
    let micros: u64 = entry["__REALTIME_TIMESTAMP"].as_str()?.parse().ok()?;
    let message = match &entry["MESSAGE"] {
        Value::String(s) => s.clone(),
        // What isn't UTF-8 comes as its bytes.
        Value::Array(bytes) => {
            let bytes: Vec<u8> = bytes
                .iter()
                .filter_map(|b| b.as_u64().map(|b| b as u8))
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => String::new(),
    };
    let mut r = Map::new();
    r.insert("_time".into(), json!(rfc3339(micros)));
    r.insert("_msg".into(), json!(message));
    for (field, name) in [
        ("_SYSTEMD_UNIT", "journal.unit"),
        ("SYSLOG_IDENTIFIER", "journal.identifier"),
        ("_TRANSPORT", "journal.transport"),
        ("_PID", "journal.pid"),
        ("PRIORITY", "journal.priority"),
        // systemd's own lines about a unit: which, and how it exited.
        ("UNIT", "systemd.unit"),
        ("EXIT_CODE", "systemd.exit_code"),
        ("EXIT_STATUS", "systemd.exit_status"),
    ] {
        if let Some(v) = entry[field].as_str() {
            r.insert(name.into(), json!(v));
        }
    }
    // The words `uz kube logs -e` looks for.
    let level = match entry["PRIORITY"].as_str() {
        Some("0" | "1" | "2") => Some("fatal"),
        Some("3") => Some("error"),
        Some("4") => Some("warning"),
        Some("5" | "6") => Some("info"),
        Some("7") => Some("debug"),
        _ => None,
    };
    if let Some(level) = level {
        r.insert("level".into(), json!(level));
    }
    if entry["SYSLOG_IDENTIFIER"] == RUNTIME_IDENTIFIER {
        falco_fields(&message, &mut r);
    }
    if entry["SYSLOG_IDENTIFIER"] == super::bench::IDENTIFIER {
        bench_fields(entry, &mut r);
    }
    Some((cursor, r))
}

/// A kube-bench result's own journal fields (`BENCH_ID`, `BENCH_STATUS`,
/// ..., written by the bench module) as `bench.id`, `bench.status`, ...
fn bench_fields(entry: &Value, r: &mut Map<String, Value>) {
    let Some(fields) = entry.as_object() else {
        return;
    };
    for (name, value) in fields {
        if let (Some(rest), Some(value)) = (name.strip_prefix("BENCH_"), value.as_str()) {
            r.insert(format!("bench.{}", rest.to_lowercase()), json!(value));
        }
    }
}

/// A Falco event (one JSON object, [`RUNTIME_IDENTIFIER`]'s line) taken
/// apart into `r`: its message without the time and priority is the line,
/// and its rule, priority, tags, time and output fields are fields under
/// `falco.`. It has no `_time`, so VictoriaLogs stamps it when it takes it:
/// one sent late (VictoriaLogs was away) still lands in the window
/// `vmalert-logs` looks at next, and alerts. Falco's own log lines stay as
/// they are.
fn falco_fields(message: &str, r: &mut Map<String, Value>) {
    let Ok(Value::Object(event)) = serde_json::from_str::<Value>(message) else {
        return;
    };
    let Some(rule) = event.get("rule").and_then(Value::as_str) else {
        return;
    };
    r.insert("falco.rule".into(), json!(rule));
    if let Some(text) = event
        .get("message")
        .or_else(|| event.get("output"))
        .and_then(Value::as_str)
    {
        r.insert("_msg".into(), json!(text));
    }
    r.remove("_time");
    if let Some(time) = event.get("time").and_then(Value::as_str) {
        r.insert("falco.time".into(), json!(time));
    }
    if let Some(priority) = event.get("priority").and_then(Value::as_str) {
        r.insert("falco.priority".into(), json!(priority));
        let level = match priority {
            "Emergency" | "Alert" | "Critical" | "Error" => "error",
            "Warning" => "warning",
            _ => "info",
        };
        r.insert("level".into(), json!(level));
    }
    if let Some(tags) = event.get("tags").and_then(Value::as_array) {
        let tags: Vec<&str> = tags.iter().filter_map(Value::as_str).collect();
        r.insert("falco.tags".into(), json!(tags.join(",")));
    }
    if let Some(Value::Object(fields)) = event.get("output_fields") {
        for (name, value) in fields {
            if value.is_null() || name == "evt.time" {
                continue;
            }
            // Falco's own (its heartbeat's) are under falco. already.
            let field = if name.starts_with("falco.") {
                name.clone()
            } else {
                format!("falco.{name}")
            };
            r.insert(field, value.clone());
        }
    }
}

fn rfc3339_now() -> String {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    rfc3339(micros)
}

/// Microseconds since the epoch as an RFC 3339 time in UTC.
fn rfc3339(micros: u64) -> String {
    let secs = micros / 1_000_000;
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        micros % 1_000_000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_naming_the_zone_is_where_logs_go() {
        let services = json!({"items": [
            {"metadata": {"name": "other", "namespace": "a"}, "spec": {"clusterIP": "10.43.0.9", "ports": [{"port": 80}]}},
            {
                "metadata": {"name": "vlsingle", "namespace": "obs", "annotations": {ANNOTATION: "ci, ingress"}},
                "spec": {"clusterIP": "None", "ports": [
                    {"name": "metrics", "port": 9000}, {"name": "http", "port": 9428},
                ]},
            },
        ]});
        let (service, scope) = pick(&services, "ingress").unwrap();
        assert_eq!(scope, Scope::All);
        assert_eq!(
            service,
            Service {
                namespace: "obs".into(),
                name: "vlsingle".into(),
                cluster_ip: None,
                port: 9428,
                port_name: Some("http".into()),
            }
        );
        assert_eq!(pick(&services, "workspace"), None);
        assert_eq!(pick(&services, "ingres"), None);
        // Headless: its ready pod.
        let slices = json!({"items": [{
            "ports": [{"name": "http", "port": 9428}],
            "endpoints": [
                {"addresses": ["10.42.3.9"], "conditions": {"ready": false}},
                {"addresses": ["10.42.3.10"], "conditions": {"ready": true}},
            ],
        }]});
        assert_eq!(
            endpoint(&slices, &service),
            Some(("10.42.3.10".to_string(), 9428))
        );
        assert_eq!(endpoint(&json!({"items": []}), &service), None);
    }

    #[test]
    fn the_pod_comes_from_the_path() {
        let meta = PodMeta::of(Path::new(
            "/var/log/pods/envoy-gateway-system_envoy-abc-123_0f1e-22/envoy/0.log",
        ))
        .unwrap();
        assert_eq!(meta.namespace, "envoy-gateway-system");
        assert_eq!(meta.pod, "envoy-abc-123");
        assert_eq!(meta.container, "envoy");
        assert_eq!(PodMeta::of(Path::new("/var/log/pods/broken/c/0.log")), None);
    }

    #[test]
    fn partial_lines_are_joined_and_unfinished_ones_wait() {
        let buf = b"2026-01-01T00:00:00.1Z stdout F one\n\
                    2026-01-01T00:00:01.1Z stderr P two \n\
                    2026-01-01T00:00:01.2Z stderr F halves\n\
                    2026-01-01T00:00:02.1Z stdout P not yet\n\
                    2026-01-01T00:00:02.2Z stdout F unfinished";
        let (entries, used) = parse_cri(buf, false);
        assert_eq!(
            entries,
            vec![
                Entry {
                    time: "2026-01-01T00:00:00.1Z".into(),
                    stream: "stdout".into(),
                    message: "one".into(),
                },
                Entry {
                    time: "2026-01-01T00:00:01.1Z".into(),
                    stream: "stderr".into(),
                    message: "two halves".into(),
                },
            ]
        );
        // Up to the end of "halves".
        let text = std::str::from_utf8(buf).unwrap();
        assert_eq!(used, text.find("halves\n").unwrap() + "halves\n".len());
        // A read that is all partial goes as far as it got.
        let (entries, used) = parse_cri(b"t stdout P huge\nt stdout P r\n", true);
        assert_eq!(entries[0].message, "huger");
        assert_eq!(used, 29);
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("uzcoded-logs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn messages(batch: &Batch) -> Vec<String> {
        String::from_utf8_lossy(&batch.body)
            .lines()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["_msg"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect()
    }

    fn append(path: &Path, text: &str) {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    /// One round as the loop does it, the batch taken.
    fn round(pods: &mut Pods) -> Vec<String> {
        let mut batch = Batch::new("ingress-1");
        pods.scan().unwrap();
        pods.read(&mut batch);
        pods.commit();
        messages(&batch)
    }

    #[test]
    fn rotation_and_restarts_lose_and_repeat_nothing() {
        let root = temp_dir("rotate");
        let dir = root.join("edge_envoy-1_uid/envoy");
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("0.log");
        append(&log, "t stdout F before\n");

        // The first start takes the file from its end.
        let mut pods = Pods::new(root.to_str().unwrap(), None);
        assert!(round(&mut pods).is_empty());
        append(&log, "t stdout F a\n");
        assert_eq!(round(&mut pods), ["a"]);

        // Not taken: read again.
        append(&log, "t stdout F b\n");
        let mut batch = Batch::new("ingress-1");
        pods.read(&mut batch);
        pods.rollback();
        assert_eq!(round(&mut pods), ["b"]);

        // The kubelet rotates; the old file gets a last line first.
        append(&log, "t stdout F c\n");
        fs::rename(&log, dir.join("0.log.20260101-000000")).unwrap();
        append(&log, "t stdout F d\n");
        let mut got = round(&mut pods);
        got.sort();
        assert_eq!(got, ["c", "d"]);
        // The rotated file, read to its end, is let go.
        round(&mut pods);
        assert_eq!(pods.files.len(), 1);

        // A restart picks up where it was, rotated or not.
        append(&log, "t stdout F e\n");
        let saved = pods.positions();
        fs::rename(&log, dir.join("0.log.20260101-000100")).unwrap();
        append(&log, "t stdout F f\n");
        let mut again = Pods::new(root.to_str().unwrap(), Some(saved.as_slice()));
        let mut got = round(&mut again);
        got.sort();
        assert_eq!(got, ["e", "f"]);
        // A new container's file is read from its start.
        let other = root.join("edge_envoy-2_uid2/envoy");
        fs::create_dir_all(&other).unwrap();
        append(&other.join("0.log"), "t stdout F g\n");
        assert_eq!(round(&mut again), ["g"]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_pod_line_says_where_it_came_from() {
        let root = temp_dir("fields");
        let dir = root.join("edge_envoy-1_uid/envoy");
        fs::create_dir_all(&dir).unwrap();
        let mut pods = Pods::new(root.to_str().unwrap(), Some(&[][..]));
        append(&dir.join("0.log"), "2026-01-01T00:00:00Z stderr F hi\n");
        let mut batch = Batch::new("ingress-1");
        pods.scan().unwrap();
        pods.read(&mut batch);
        let line: Value = serde_json::from_slice(batch.body.strip_suffix(b"\n").unwrap()).unwrap();
        assert_eq!(line["kubernetes.pod_namespace"], "edge");
        assert_eq!(line["kubernetes.pod_name"], "envoy-1");
        assert_eq!(line["kubernetes.container_name"], "envoy");
        assert_eq!(line["kubernetes.pod_node_name"], "ingress-1");
        assert_eq!(line["host"], "ingress-1");
        assert_eq!(line["collector"], COLLECTOR);
        assert_eq!(line["stream"], "stderr");
        assert_eq!(line["_time"], "2026-01-01T00:00:00Z");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_state_round_trips() {
        let dir = temp_dir("state");
        let path = dir.join("logs.json");
        let state = State {
            files: Some(vec![Position {
                path: "/var/log/pods/a_b_c/d/0.log".into(),
                inode: 7,
                offset: 42,
            }]),
            cursor: Some("s=abc".into()),
        };
        state.save(path.to_str().unwrap()).unwrap();
        let back = State::load(path.to_str().unwrap()).unwrap();
        assert_eq!(back.files, state.files);
        assert_eq!(back.cursor, state.cursor);
        assert!(State::load(dir.join("none.json").to_str().unwrap()).is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_journal_entry_becomes_a_record() {
        let entry = json!({
            "__CURSOR": "s=1;i=2",
            "__REALTIME_TIMESTAMP": "1767225600123456",
            "MESSAGE": "Started k3s",
            "_SYSTEMD_UNIT": "k3s-agent.service",
            "SYSLOG_IDENTIFIER": "k3s",
            "PRIORITY": "3",
            "_TRANSPORT": "stdout",
        });
        let (cursor, r) = journal_record(&entry).unwrap();
        assert_eq!(cursor, "s=1;i=2");
        assert_eq!(r["_time"], "2026-01-01T00:00:00.123456Z");
        assert_eq!(r["_msg"], "Started k3s");
        assert_eq!(r["journal.unit"], "k3s-agent.service");
        assert_eq!(r["level"], "error");
        let binary = json!({"__CURSOR": "c", "__REALTIME_TIMESTAMP": "0", "MESSAGE": [104, 105]});
        let (_, r) = journal_record(&binary).unwrap();
        assert_eq!(r["_msg"], "hi");
        assert_eq!(r["_time"], "1970-01-01T00:00:00.000000Z");
    }

    #[test]
    fn a_falco_event_becomes_fields() {
        let event = json!({
            "hostname": "workers-1",
            "message": "Warning A shell was exec'd into a container | command=sh",
            "output": "2026-12-22T17:53:41.072169486+0000: Warning A shell was exec'd into a container | command=sh",
            "output_fields": {
                "evt.time": 1,
                "k8s.ns.name": "default",
                "k8s.pod.name": "nginx-1",
                "proc.cmdline": "sh",
                "user.loginuid": null,
                "falco.memory_rss_mb": 120.5,
            },
            "priority": "Warning",
            "rule": "Shell exec'd into a container",
            "source": "syscall",
            "tags": ["container", "shell"],
            "time": "2026-12-22T17:53:41.072169486Z",
        });
        let entry = json!({
            "__CURSOR": "c",
            "__REALTIME_TIMESTAMP": "1767225600123456",
            "MESSAGE": event.to_string(),
            "SYSLOG_IDENTIFIER": "falco",
            "PRIORITY": "6",
        });
        let (_, r) = journal_record(&entry).unwrap();
        assert_eq!(
            r["_msg"],
            "Warning A shell was exec'd into a container | command=sh"
        );
        assert_eq!(r["falco.time"], "2026-12-22T17:53:41.072169486Z");
        assert!(!r.contains_key("_time"));
        assert_eq!(r["falco.rule"], "Shell exec'd into a container");
        assert_eq!(r["falco.priority"], "Warning");
        assert_eq!(r["falco.tags"], "container,shell");
        assert_eq!(r["falco.k8s.ns.name"], "default");
        assert_eq!(r["falco.k8s.pod.name"], "nginx-1");
        assert_eq!(r["level"], "warning");
        assert!(!r.contains_key("falco.user.loginuid"));
        assert!(!r.contains_key("falco.evt.time"));
        assert_eq!(r["falco.memory_rss_mb"], 120.5);
        // Falco's own lines, and anyone else's JSON, stay as they are.
        let own = json!({"__CURSOR": "c", "__REALTIME_TIMESTAMP": "0",
            "MESSAGE": "Opening 'syscall' source", "SYSLOG_IDENTIFIER": "falco"});
        let (_, r) = journal_record(&own).unwrap();
        assert_eq!(r["_msg"], "Opening 'syscall' source");
        assert!(!r.contains_key("falco.rule"));
        let other = json!({"__CURSOR": "c", "__REALTIME_TIMESTAMP": "0",
            "MESSAGE": event.to_string(), "SYSLOG_IDENTIFIER": "k3s"});
        assert!(!journal_record(&other).unwrap().1.contains_key("falco.rule"));
    }

    #[test]
    fn a_kube_bench_result_becomes_fields() {
        let entry = json!({
            "__CURSOR": "c",
            "__REALTIME_TIMESTAMP": "1767225600123456",
            "MESSAGE": "FAIL 1.2.1 Ensure that the --anonymous-auth argument is set to false (Automated)",
            "SYSLOG_IDENTIFIER": "kube-bench",
            "PRIORITY": "3",
            "BENCH_ID": "1.2.1",
            "BENCH_STATUS": "FAIL",
            "BENCH_REGRESSED": "true",
        });
        let (_, r) = journal_record(&entry).unwrap();
        assert_eq!(r["bench.id"], "1.2.1");
        assert_eq!(r["bench.status"], "FAIL");
        assert_eq!(r["bench.regressed"], "true");
        assert_eq!(r["level"], "error");
        assert!(r["_time"].is_string());
        // Only kube-bench's own.
        let mut other = entry.clone();
        other["SYSLOG_IDENTIFIER"] = json!("k3s");
        assert!(!journal_record(&other).unwrap().1.contains_key("bench.id"));
        assert!(RUNTIME_MATCHES.contains(&"SYSLOG_IDENTIFIER=kube-bench"));
    }

    #[test]
    fn the_other_nodes_send_their_falco_events() {
        let services = json!({"items": [{
            "metadata": {"name": "vlsingle", "namespace": "obs", "annotations": {
                ANNOTATION: "ingress", RUNTIME_ANNOTATION: "*",
            }},
            "spec": {"clusterIP": "None", "ports": [{"name": "http", "port": 9428}]},
        }]});
        assert_eq!(pick(&services, "ingress").unwrap().1, Scope::All);
        assert_eq!(pick(&services, "worker").unwrap().1, Scope::Runtime);
        // A controller has no zone.
        assert_eq!(pick(&services, "").unwrap().1, Scope::Runtime);
        // Without the runtime annotation, only the zone sends.
        let mut edge_only = services.clone();
        edge_only["items"][0]["metadata"]["annotations"] = json!({ANNOTATION: "ingress"});
        assert_eq!(pick(&edge_only, "worker"), None);
        assert_eq!(pick(&edge_only, ""), None);
        // Named zones only.
        let mut named = services.clone();
        named["items"][0]["metadata"]["annotations"][RUNTIME_ANNOTATION] = json!("worker");
        assert_eq!(pick(&named, "worker").unwrap().1, Scope::Runtime);
        assert_eq!(pick(&named, ""), None);
    }

    #[test]
    fn every_node_sends_k3s_the_daemon_systemd_and_the_kernel() {
        let groups: Vec<&[&str]> = RUNTIME_MATCHES.split(|m| *m == "+").collect();
        for wanted in [
            "SYSLOG_IDENTIFIER=falco",
            "_SYSTEMD_UNIT=k3s.service",
            "_SYSTEMD_UNIT=k3s-agent.service",
            "_SYSTEMD_UNIT=uzcode.service",
            "_TRANSPORT=kernel",
            "_PID=1",
        ] {
            assert!(groups.iter().any(|g| g.contains(&wanted)), "{wanted}");
        }
        // journalctl ands the fields of a group: one field each.
        for g in &groups {
            let fields: BTreeSet<&str> = g.iter().filter_map(|m| m.split('=').next()).collect();
            assert_eq!(fields.len(), 1, "{g:?}");
        }
    }

    #[test]
    fn systemd_says_how_a_unit_exited() {
        let entry = json!({
            "__CURSOR": "c",
            "__REALTIME_TIMESTAMP": "0",
            "MESSAGE": "k3s.service: Main process exited, code=exited, status=1/FAILURE",
            "SYSLOG_IDENTIFIER": "systemd",
            "_PID": "1",
            "UNIT": "k3s.service",
            "EXIT_CODE": "exited",
            "EXIT_STATUS": "1",
        });
        let (_, r) = journal_record(&entry).unwrap();
        assert_eq!(r["systemd.unit"], "k3s.service");
        assert_eq!(r["systemd.exit_code"], "exited");
        assert_eq!(r["systemd.exit_status"], "1");
    }

    #[test]
    fn noise_is_dropped_or_held_to_a_few_a_minute() {
        let line = |time: &str, msg: &str| {
            let mut r = Map::new();
            r.insert("_time".into(), json!(time));
            r.insert("_msg".into(), json!(msg));
            r
        };
        let mut noise = Noise::default();
        let volume = "I0105 10:00:00.1 1 reconciler_common.go:258] \"operationExecutor.VerifyControllerAttachedVolume started\"";
        assert!(!noise.keep(&line("2026-01-05T10:00:00.1Z", volume)));
        let refused = "Sending HTTP/2.0 503 response to 10.0.0.2:4431: runtime core not ready";
        let kept = (0..100)
            .filter(|_| noise.keep(&line("2026-01-05T10:00:30.0Z", refused)))
            .count();
        assert_eq!(kept, 5);
        assert!(noise.keep(&line("2026-01-05T10:01:00.0Z", refused)));
        assert!(noise.keep(&line("2026-01-05T10:01:00.0Z", "leaderelection lost")));
        assert!(noise.keep(&line(
            "2026-01-05T10:01:00.0Z",
            "Sending HTTP/2.0 200 response"
        )));
    }

    #[test]
    fn times_are_rfc3339() {
        assert_eq!(rfc3339(951_782_400_000_000), "2000-02-29T00:00:00.000000Z");
        assert_eq!(
            rfc3339(4_102_444_799_999_999),
            "2099-12-31T23:59:59.999999Z"
        );
    }

    #[test]
    fn the_journal_sends_only_once_taken() {
        let mut j = Journal::new(None);
        for i in 0..3 {
            j.pending.push((format!("c{i}"), Map::new()));
        }
        let mut batch = Batch::new("n");
        // Without a follower: as read() does after draining.
        j.in_flight = 0;
        for (_, r) in &j.pending {
            batch.push(r.clone());
            j.in_flight += 1;
        }
        j.rollback();
        j.commit();
        assert_eq!(j.cursor, None);
        j.in_flight = 2;
        j.commit();
        assert_eq!(j.cursor.as_deref(), Some("c1"));
        assert_eq!(j.pending.len(), 1);
    }
}
