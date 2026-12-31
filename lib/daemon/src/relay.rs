// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Shells into this cluster's workspaces (`uz ws`), from the console.
//!
//! A browser can't reach the cluster, but a controller can reach the
//! uzcode API. So a registered controller keeps one WebSocket open to it
//! (`/hosts/connect`, with the host's own secret), says on it which
//! workspaces there are, and every shell the console opens rides it: the
//! API sends `open`, `input`, `resize` and `close` for a session as JSON,
//! and the daemon answers with the terminal's output in binary frames (the
//! session's number in four bytes, big endian, then the bytes) and
//! `closed` when the shell ends. The API's side is in lib/api's relay.rs.
//!
//! The console makes, stops, starts and closes workspaces on it, too: the
//! API sends `{"type": "workspace", "request": 9, "workspace": "dev",
//! "do": "close"}` (`"purge"` closes it with its home, `"stop"` and
//! `"start"` are `uz ws stop` and `start`, `"make"` with a `"user"` is
//! `uz ws up`), the daemon does it as `uz ws` would and answers
//! `{"type": "done", "request": 9}`, with an `error` when it couldn't. A
//! workspace made or started is listed again as it comes up.
//!
//! It hands the API the cluster's node groups too, as the autoscaler says
//! how they're doing, and rotates a group or a node of it when the console
//! asks ([`crate::node_groups`]).
//!
//! A shell is `k3s kubectl exec -it` into the workspace's pod on a
//! pseudo-terminal of the daemon's, logged in as the workspace's user, as
//! `ssh` would. Nothing listens on the host and nothing is exposed: the
//! socket goes out, as the heartbeat does.
//!
//! On a bastion the socket carries admin shells instead
//! ([`crate::daemon::shell`]): an `open` with `"host": true` and `"who"`
//! (the console account it is for) is a login shell on the host itself, as
//! [`shell::USER`], recorded into the session logs. A shell that can't be
//! recorded doesn't open. Its `open` carries a `"kube_token"` too, an ID
//! token for the console account, which kubectl in that shell logs in to
//! the cluster with (#140); the API sends a fresh one before it runs out,
//! as `{"type": "token", "session": 7, "kube_token": "..."}`.
//!
//! On a controller it carries the admins' token signer's work too
//! ([`crate::signer`], #152): `{"type": "signer", "request": 9, "do":
//! "challenge"}` (or `"sign"` with an `"assertion"`, `"refresh"` with a
//! `"session"`, `"nonce"`, `"login"`), answered `{"type": "done", "request": 9, "result": {...}}`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{Value, json};
use tungstenite::client::IntoClientRequest;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{HandshakeError, Message, WebSocket};

use crate::callhome::State;
use crate::daemon::shell;
use crate::error::{Context, Result};
use crate::node_groups;

/// k3s, which has kubectl in it.
const K3S: &str = "/usr/local/bin/k3s";
/// What logs an admin shell in.
const SU: &str = "/bin/su";
/// The workspaces' namespace and the label on their objects, as `uz ws`
/// makes them.
const NAMESPACE: &str = "workspace";
const LABEL: &str = "uzcode.ai/workspace";

/// The most shells this host carries at once.
pub const MAX_SESSIONS: usize = 16;

/// How often the socket is pinged, and three of them silent is a dead one.
const PING: Duration = Duration::from_secs(30);
/// How often the workspaces are looked at again.
const LIST_EVERY: Duration = Duration::from_secs(30);
/// How often the groups' status is: the autoscaler writes it when
/// something changes, so the console sees a node come and go as it does.
const GROUPS_EVERY: Duration = Duration::from_secs(5);
/// How long a read waits: short while a shell is open, so its output goes
/// out without a wait, longer while none is.
const BUSY: Duration = Duration::from_millis(15);
const IDLE: Duration = Duration::from_millis(500);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// One workspace, as the API is told.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Workspace {
    pub name: String,
    /// running, starting or stopped.
    pub state: String,
    /// Who you are in there.
    pub user: String,
    pub image: String,
}

/// Whether this host is a Kubernetes controller, which sees its cluster's
/// workspaces: k3s is here and wrote its admin kubeconfig.
pub fn controller() -> bool {
    Path::new(crate::kube::KUBECONFIG_PATH).exists() && Path::new(K3S).exists()
}

pub(crate) fn kubectl(args: &[&str]) -> Result<String> {
    let out = Command::new(K3S)
        .arg("kubectl")
        .args(args)
        .arg("--request-timeout=10s")
        .stdin(Stdio::null())
        .output()
        .with_ctx(|| format!("run {K3S} kubectl"))?;
    kubectl_said(args, out)
}

/// kubectl with `input` on its stdin, for `apply -f -`.
pub(crate) fn kubectl_stdin(args: &[&str], input: &str) -> Result<String> {
    let mut child = Command::new(K3S)
        .arg("kubectl")
        .args(args)
        .arg("--request-timeout=10s")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_ctx(|| format!("run {K3S} kubectl"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).ctx("write to kubectl")?;
    }
    let out = child.wait_with_output().ctx("run kubectl")?;
    kubectl_said(args, out)
}

fn kubectl_said(args: &[&str], out: std::process::Output) -> Result<String> {
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("kubectl {}: {}", args.join(" "), err.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The cluster's id: kube-system's uid, the same from every controller.
fn cluster_id() -> Result<String> {
    let cluster = kubectl(&[
        "get",
        "namespace",
        "kube-system",
        "-o",
        "jsonpath={.metadata.uid}",
    ])?;
    Ok(cluster.trim().to_string())
}

/// The cluster's id and its workspaces.
pub fn workspaces() -> Result<(String, Vec<Workspace>)> {
    let cluster = cluster_id()?;
    let list = kubectl(&[
        "get",
        "deployments",
        "-n",
        NAMESPACE,
        "-l",
        LABEL,
        "-o",
        "json",
    ])?;
    let list: Value = serde_json::from_str(&list).ctx("read the workspaces")?;
    Ok((cluster, parse_workspaces(&list)))
}

/// For the heartbeat: the workspaces, when this host is a controller and
/// Kubernetes answers.
pub fn report() -> Option<(String, Vec<Workspace>)> {
    if !controller() {
        return None;
    }
    workspaces()
        .map_err(|e| eprintln!("relay: listing the workspaces: {e}"))
        .ok()
}

/// The workspaces in a `kubectl get deployments -o json` list.
pub fn parse_workspaces(list: &Value) -> Vec<Workspace> {
    let mut all: Vec<Workspace> = list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(workspace_of)
        .collect();
    all.sort_by(|a, b| a.name.cmp(&b.name));
    all
}

fn workspace_of(deployment: &Value) -> Option<Workspace> {
    let name = deployment["metadata"]["labels"][LABEL].as_str()?;
    if !valid_name(name) {
        return None;
    }
    let want = deployment["spec"]["replicas"].as_u64().unwrap_or(1);
    let ready = deployment["status"]["readyReplicas"].as_u64().unwrap_or(0);
    let state = match (want, ready) {
        (0, _) => "stopped",
        (_, 0) => "starting",
        _ => "running",
    };
    let container = &deployment["spec"]["template"]["spec"]["containers"][0];
    let user = container["env"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["name"] == "UZCODE_USER")
        .and_then(|e| e["value"].as_str())
        .filter(|u| valid_user(u))
        // What the image's entrypoint makes without one.
        .unwrap_or("dev");
    Some(Workspace {
        name: name.to_string(),
        state: state.to_string(),
        user: user.to_string(),
        image: container["image"].as_str().unwrap_or_default().to_string(),
    })
}

/// A workspace name `uz ws` takes: a DNS label once `ws-` is in front.
fn valid_name(name: &str) -> bool {
    (1..=60).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// A login name useradd takes.
fn valid_user(name: &str) -> bool {
    let mut bytes = name.bytes();
    (1..=32).contains(&name.len())
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// How long a workspace's objects have to be gone, once deleted.
const DELETE_TIMEOUT: &str = "--timeout=40s";

/// What the shells, the lister and the acts tell the socket loop.
enum Up {
    Output(u32, Vec<u8>),
    Closed {
        session: u32,
        code: i32,
    },
    Workspaces(Value),
    /// The groups' status, as [`crate::node_groups::listing`] has it.
    Groups(Value),
    /// An act on a workspace is over: why it failed, if it did.
    Done {
        request: u32,
        error: Option<String>,
    },
    /// What the signer said to an ask, ready to send.
    Signed(Value),
}

/// What the console may have done to a workspace.
#[derive(Debug, Clone, PartialEq)]
enum Act {
    /// Remove it, keeping its home: `uz ws down`.
    Close,
    /// Remove it with its home: `uz ws down --purge`.
    Purge,
    /// Stop it, keeping its home: `uz ws stop`.
    Stop,
    /// Start it again: `uz ws start`.
    Start,
    /// Make it, with `user` the one in it: `uz ws up`.
    Make { user: String },
}

impl Act {
    /// The act a `do` (and, to make one, a `user`) names.
    fn parse(name: &str, user: &str) -> Option<Act> {
        match name {
            "close" => Some(Act::Close),
            "purge" => Some(Act::Purge),
            "stop" => Some(Act::Stop),
            "start" => Some(Act::Start),
            "make" => Some(Act::Make {
                user: user.to_string(),
            }),
            _ => None,
        }
    }

    /// What it does, for "Couldn't ... dev".
    fn verb(&self) -> &'static str {
        match self {
            Act::Close | Act::Purge => "close",
            Act::Stop => "stop",
            Act::Start => "start",
            Act::Make { .. } => "make",
        }
    }

    /// Whether the workspace is coming up once it's done, and is listed
    /// again until it's up.
    fn starts(&self) -> bool {
        matches!(self, Act::Start | Act::Make { .. })
    }

    /// Do it to workspace `name`.
    fn run(&self, name: &str) -> Result<()> {
        match self {
            Act::Close | Act::Purge => {
                let args = delete_args(name, *self == Act::Purge);
                kubectl(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
            }
            Act::Stop => scale(name, 0)?,
            Act::Start => start(name)?,
            Act::Make { user } => make(name, user)?,
        }
        Ok(())
    }
}

/// The kubectl arguments that remove workspace `name`, its home too when
/// `purge`.
fn delete_args(name: &str, purge: bool) -> Vec<String> {
    let kinds = if purge {
        "deployment,service,configmap,persistentvolumeclaim"
    } else {
        "deployment,service,configmap"
    };
    [
        "delete",
        "-n",
        NAMESPACE,
        kinds,
        &workspace_spec::object(name),
        "--ignore-not-found",
        "--wait",
        DELETE_TIMEOUT,
    ]
    .map(String::from)
    .to_vec()
}

/// Stop (0) or start (1) workspace `name`; its home stays either way.
fn scale(name: &str, replicas: u32) -> Result<()> {
    let deployment = format!("deployment/{}", workspace_spec::object(name));
    kubectl(&[
        "scale",
        "-n",
        NAMESPACE,
        &deployment,
        &format!("--replicas={replicas}"),
    ])
    .map_err(|_| err!("there's no workspace {name} on this cluster"))?;
    Ok(())
}

/// Start workspace `name`, on the kernel its nodes give it now
/// ([`workspace_spec::start_patch`]): one stopped from before they had
/// gVisor would be refused on runc where the namespace requires gVisor.
fn start(name: &str) -> Result<()> {
    let deployment = format!("deployment/{}", workspace_spec::object(name));
    let found = kubectl(&["get", "-n", NAMESPACE, &deployment, "-o", "json"])
        .map_err(|_| err!("there's no workspace {name} on this cluster"))?;
    let found: Value = serde_json::from_str(&found).ctx("read the workspace")?;
    let nodes: Value =
        serde_json::from_str(&kubectl(&["get", "nodes", "-o", "json"])?).ctx("read the nodes")?;
    let class = workspace_spec::runtime_class(&workspace_spec::nodes(&nodes));
    if let Some(patch) = workspace_spec::start_patch(&found, class.as_deref()) {
        let patch = patch.to_string();
        kubectl(&[
            "patch",
            "-n",
            NAMESPACE,
            &deployment,
            "--type",
            "merge",
            "-p",
            &patch,
        ])?;
    }
    scale(name, 1)
}

/// Whether `kind/name` is there in the workspaces' namespace.
fn exists(kind: &str, name: &str) -> Result<bool> {
    let found = kubectl(&[
        "get",
        kind,
        name,
        "-n",
        NAMESPACE,
        "--ignore-not-found",
        "-o",
        "name",
    ])?;
    Ok(!found.trim().is_empty())
}

/// The image the cluster's workspaces run, and whether they pull it with
/// the registry's login: the first one's, else `fallback`. So a
/// cluster `uz ws up` gave its own registry (`registry_host`) makes the
/// next one from there too.
fn image_of(deployments: &Value, fallback: &str) -> (String, bool) {
    let pod = deployments["items"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|d| &d["spec"]["template"]["spec"])
        .find(|pod| pod["containers"][0]["image"].is_string());
    match pod {
        Some(pod) => (
            pod["containers"][0]["image"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            pod["imagePullSecrets"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|s| s["name"] == workspace_spec::PULL_SECRET),
        ),
        None => (fallback.to_string(), false),
    }
}

/// Make workspace `name` with `user` in it, as `uz ws up` would: the
/// namespace and the NetworkPolicy first if the cluster has no workspaces
/// yet, the home (or the one a closed workspace of that name left), then
/// the workspace. No keys: the console's shells come through `kubectl
/// exec`; `uz ws up` adds yours for ssh.
fn make(name: &str, user: &str) -> Result<()> {
    if !workspace_spec::valid_user(user) {
        bail!(
            "{user:?} can't be the user in it: up to 32 lowercase letters, digits, _ and -, \
             starting with a letter, and not root"
        );
    }
    let obj = workspace_spec::object(name);
    if exists("deployment", &obj)? {
        bail!("there's a workspace {name} already");
    }
    let nodes: Value =
        serde_json::from_str(&kubectl(&["get", "nodes", "-o", "json"])?).ctx("read the nodes")?;
    let nodes = workspace_spec::nodes(&nodes);
    // The namespace and its policy before any pod starts in it. One `uz ws
    // up` or `uz kube sync` wrote stays: it knows the edge's git port.
    if !exists("networkpolicy", workspace_spec::POLICY)? {
        let policy = workspace_spec::network_policy(&nodes, &workspace_spec::edge_ports(None));
        let list = json!({"apiVersion": "v1", "kind": "List",
                          "items": [workspace_spec::namespace(
                              workspace_spec::runtime_class(&nodes).as_deref()), policy]});
        kubectl_stdin(&["apply", "-f", "-"], &list.to_string())?;
    }
    let others = kubectl(&[
        "get",
        "deployments",
        "-n",
        NAMESPACE,
        "-l",
        LABEL,
        "-o",
        "json",
    ])?;
    let (image, pull_secret) = image_of(
        &serde_json::from_str(&others).unwrap_or(Value::Null),
        &endpoints::Endpoints::from_env()?.image,
    );
    let spec = workspace_spec::Spec {
        name: name.to_string(),
        image,
        user: workspace_spec::User {
            name: user.to_string(),
            uid: workspace_spec::DEFAULT_UID,
        },
        pull_secret,
        size: workspace_spec::DEFAULT_SIZE.to_string(),
        class: None,
        cpu: None,
        memory: None,
        zoned: workspace_spec::zoned(&nodes),
        // On gVisor once every node it may run on has it, as `uz ws up`.
        runtime_class: workspace_spec::runtime_class(&nodes),
    };
    if spec.runtime_class.is_none() {
        eprintln!(
            "relay: workspace {name} runs on runc until these nodes have gVisor: {}",
            workspace_spec::without_gvisor(&nodes).join(", ")
        );
    }
    if !exists("persistentvolumeclaim", &obj)? {
        let claim = workspace_spec::claim(&spec).to_string();
        kubectl_stdin(&["create", "-f", "-"], &claim)?;
    }
    let list = json!({"apiVersion": "v1", "kind": "List",
                      "items": workspace_spec::manifests(&spec, "")});
    kubectl_stdin(&["apply", "-f", "-"], &list.to_string())?;
    Ok(())
}

/// The workspaces, as the API is told them.
fn listing() -> Result<Value> {
    let (cluster, list) = workspaces()?;
    Ok(message_of(&cluster, &list))
}

fn message_of(cluster: &str, list: &[Workspace]) -> Value {
    json!({"type": "workspaces", "cluster_id": cluster, "workspaces": list})
}

/// How long a workspace made or started is watched coming up, and how often.
const COMING_UP: Duration = Duration::from_secs(300);
const COMING_UP_EVERY: Duration = Duration::from_secs(5);

/// Do `act` to workspace `name` on a thread of its own, so the shells
/// carry on meanwhile; the list, once it's done, then [`Up::Done`]. One
/// coming up is listed again until it's up, so the console sees it run.
fn spawn_act(request: u32, act: Act, name: String, up: Sender<Up>) {
    std::thread::spawn(move || {
        let result = if valid_name(&name) {
            act.run(&name)
                .map_err(|e| format!("Couldn't {} {name}: {e}", act.verb()))
        } else {
            Err(format!("{name:?} isn't a workspace name"))
        };
        match &result {
            Ok(()) => {
                eprintln!("relay: {act:?} workspace {name}, as the console asked");
                if let Ok(list) = listing() {
                    let _ = up.send(Up::Workspaces(list));
                }
            }
            Err(e) => eprintln!("relay: {e}"),
        }
        let error = result.err();
        let watch = error.is_none() && act.starts();
        if up.send(Up::Done { request, error }).is_err() || !watch {
            return;
        }
        let until = Instant::now() + COMING_UP;
        while Instant::now() < until {
            std::thread::sleep(COMING_UP_EVERY);
            let Ok((cluster, list)) = workspaces() else {
                continue;
            };
            let starting = list.iter().any(|w| w.name == name && w.state == "starting");
            if up
                .send(Up::Workspaces(message_of(&cluster, &list)))
                .is_err()
                || !starting
            {
                return;
            }
        }
    });
}

/// One shell: kubectl exec, or an admin's login, on a terminal of its own.
struct Session {
    master: Arc<File>,
    input: Sender<Vec<u8>>,
    pid: libc::pid_t,
    /// Set once the command exited and was reaped, so its pid isn't signalled.
    done: Arc<AtomicBool>,
    /// An admin shell's recording.
    recorder: Option<Arc<Mutex<Recorder>>>,
    /// An admin shell's kubeconfig, with its token (#140): gone once the
    /// shell is.
    kubeconfig: Option<String>,
}

impl Session {
    /// A shell in workspace `name`.
    fn open(session: u32, name: &str, size: (u16, u16), up: Sender<Up>) -> Result<Session> {
        if !valid_name(name) {
            bail!("{name:?} isn't a workspace name");
        }
        let object = format!("ws-{name}");
        let deployment = kubectl(&["get", "deployment", &object, "-n", NAMESPACE, "-o", "json"])
            .map_err(|_| err!("there's no workspace {name} on this cluster"))?;
        let deployment: Value = serde_json::from_str(&deployment).ctx("read the workspace")?;
        let workspace = workspace_of(&deployment)
            .ok_or_else(|| err!("there's no workspace {name} on this cluster"))?;
        if workspace.state == "stopped" {
            bail!("{name} is stopped; start it first");
        }

        let pod = format!("deployment/{object}");
        let mut command = Command::new(K3S);
        command
            .args([
                "kubectl",
                "exec",
                "-i",
                "-t",
                "-n",
                NAMESPACE,
                &pod,
                "-c",
                "workspace",
            ])
            .args([
                "--",
                "env",
                "TERM=xterm-256color",
                "su",
                "-l",
                &workspace.user,
            ])
            .env("TERM", "xterm-256color");
        Session::spawn(session, command, size, up, None, None)
    }

    /// An admin shell on this host, a bastion, for `who` (the console
    /// account): a login as [`shell::USER`], recorded from the first byte.
    ///
    /// With `kube_token`, the ID token uzcode.ai minted for the session,
    /// kubectl there logs in to the cluster with it: a kubeconfig of the
    /// session's own, named by `KUBECONFIG`. Without one, or when the
    /// bastion doesn't know its cluster, the shell opens all the same.
    fn open_admin(
        session: u32,
        who: &str,
        size: (u16, u16),
        up: Sender<Up>,
        kube_token: Option<&str>,
    ) -> Result<Session> {
        if !shell::offered() {
            bail!("This host takes no admin shells; a bastion does.");
        }
        let recorder = Recorder::create(shell::LOG_DIR, session, who, size)
            .map_err(|e| err!("The session can't be recorded, so it doesn't open: {e}"))?;
        let kubeconfig = match kube_token.map(|t| shell::write_kubeconfig(None, t)) {
            Some(Ok(path)) => {
                if path.is_some() {
                    let token = kube_token.unwrap_or_default().to_string();
                    std::thread::spawn(move || shell::keep_kubectl(&token));
                }
                path
            }
            Some(Err(e)) => {
                eprintln!("relay: admin shell {session} opens without kubectl's login: {e}");
                None
            }
            None => None,
        };
        eprintln!(
            "relay: admin shell {session} for {who}, recorded in {}{}",
            recorder.path,
            if kubeconfig.is_some() {
                ", kubectl logged in for the session"
            } else {
                ""
            }
        );
        let mut command = Command::new(SU);
        command.env_clear().env("TERM", "xterm-256color");
        match &kubeconfig {
            Some(path) => {
                command
                    .env("KUBECONFIG", path)
                    .args(["-l", "-w", "KUBECONFIG", shell::USER]);
            }
            None => {
                command.args(["-l", shell::USER]);
            }
        }
        let opened = Session::spawn(
            session,
            command,
            size,
            up,
            Some(Arc::new(Mutex::new(recorder))),
            kubeconfig.clone(),
        );
        if opened.is_err()
            && let Some(path) = &kubeconfig
        {
            shell::remove_kubeconfig(path);
        }
        opened
    }

    /// A fresh token for an admin shell's kubectl, before the last runs
    /// out.
    fn refresh(&self, token: &str) {
        let Some(path) = &self.kubeconfig else {
            return;
        };
        if self.done.load(Ordering::SeqCst) {
            return;
        }
        if let Err(e) = shell::write_kubeconfig(Some(path), token) {
            eprintln!("relay: a fresh token for kubectl: {e}");
        }
    }

    /// Run `command` on a new pseudo-terminal of `cols` by `rows`, its
    /// output going up as `session`'s.
    fn spawn(
        session: u32,
        mut command: Command,
        (cols, rows): (u16, u16),
        up: Sender<Up>,
        recorder: Option<Arc<Mutex<Recorder>>>,
        kubeconfig: Option<String>,
    ) -> Result<Session> {
        let size = libc::winsize {
            ws_row: rows.max(1),
            ws_col: cols.max(1),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty writes the two descriptors it opens; the name and
        // termios pointers may be null.
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size,
            )
        };
        if opened != 0 {
            bail!(
                "open a pseudo-terminal: {}",
                std::io::Error::last_os_error()
            );
        }
        // SAFETY: both were just opened and nothing else owns them.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        // SAFETY: close-on-exec on a descriptor we own, so other shells'
        // commands don't hold this terminal open.
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };

        command
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        // SAFETY: only async-signal-safe calls between fork and exec. The
        // command leads a session of its own with the terminal as its
        // controlling one, so it sees resizes as on any terminal.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().ctx("start the shell")?;
        // Our ends of the terminal go with the command, so the master reads
        // EOF once it is gone.
        drop(command);

        let master = Arc::new(File::from(master));
        let pid = child.id() as libc::pid_t;
        let done = Arc::new(AtomicBool::new(false));

        // What can't be recorded isn't done: the shell is killed.
        let record = {
            let (recorder, done) = (recorder.clone(), done.clone());
            move |event: &dyn Fn(&mut Recorder) -> std::io::Result<()>| {
                let Some(recorder) = &recorder else { return };
                let mut r = recorder.lock().unwrap_or_else(|e| e.into_inner());
                if r.failed {
                    return;
                }
                if let Err(e) = event(&mut r) {
                    r.failed = true;
                    eprintln!(
                        "relay: recording session {session} in {}: {e}; ending it",
                        r.path
                    );
                    if !done.load(Ordering::SeqCst) {
                        // SAFETY: the shell leads its own process group.
                        unsafe { libc::kill(-pid, libc::SIGKILL) };
                    }
                }
            }
        };

        let (input, keys) = mpsc::channel::<Vec<u8>>();
        let writer = master.clone();
        let record_input = record.clone();
        std::thread::spawn(move || {
            for bytes in keys {
                record_input(&|r| r.input(&bytes));
                if (&*writer).write_all(&bytes).is_err() {
                    break;
                }
            }
        });

        let reader = master.clone();
        let reaped = done.clone();
        let login = kubeconfig.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match (&*reader).read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        record(&|r| r.output(&buf[..n]));
                        if up.send(Up::Output(session, buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                }
            }
            let code = child
                .wait()
                .ok()
                .and_then(|status| status.code())
                .unwrap_or(-1);
            reaped.store(true, Ordering::SeqCst);
            if let Some(path) = &login {
                shell::remove_kubeconfig(path);
            }
            record(&|r| r.end(code));
            let _ = up.send(Up::Closed { session, code });
        });

        Ok(Session {
            master,
            input,
            pid,
            done,
            recorder,
            kubeconfig,
        })
    }

    fn write(&self, bytes: Vec<u8>) {
        let _ = self.input.send(bytes);
    }

    fn resize(&self, cols: u16, rows: u16) {
        let size = libc::winsize {
            ws_row: rows.max(1),
            ws_col: cols.max(1),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: TIOCSWINSZ reads a winsize; the kernel tells the command
        // with SIGWINCH (kubectl tells the pod).
        unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &size) };
        if let Some(recorder) = &self.recorder {
            let mut r = recorder.lock().unwrap_or_else(|e| e.into_inner());
            if !r.failed {
                let _ = r.resize(size.ws_col, size.ws_row);
            }
        }
    }

    /// Hang up on the shell, and kill it if that doesn't end it.
    fn end(&self) {
        let (pid, done) = (self.pid, self.done.clone());
        let signal = move |sig| {
            if !done.load(Ordering::SeqCst) {
                // SAFETY: the shell leads its own process group (setsid above).
                unsafe { libc::kill(-pid, sig) };
            }
        };
        signal(libc::SIGHUP);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3));
            signal(libc::SIGKILL);
        });
    }
}

/// The console account an admin shell is for, as the API said it: one
/// line of plain text, cut short.
fn who_of(said: &str) -> String {
    let who: String = said.chars().filter(|c| !c.is_control()).take(200).collect();
    match who.trim() {
        "" => "someone unnamed".to_string(),
        who => who.to_string(),
    }
}

/// The most output one session's recording keeps; past it the output is
/// left out, with a note, and what is typed still goes in.
const RECORD_OUTPUT_MAX: u64 = 64 << 20;

/// One admin shell's recording: an asciicast (v2) file, readable by
/// `asciinema play`, with what was typed (`"i"`), what the terminal showed
/// (`"o"`), each resize (`"r"`) and how it ended (a marker, `"m"`).
struct Recorder {
    file: File,
    path: String,
    started: Instant,
    /// The output recorded so far.
    output: u64,
    /// The start of a UTF-8 character the last output ended in the
    /// middle of.
    carry: Vec<u8>,
    /// A write failed: the session is being ended.
    failed: bool,
}

impl Recorder {
    /// A new recording in `dir`, root's only, for `session` opened by
    /// `who` at `cols` by `rows`.
    fn create(dir: &str, session: u32, who: &str, (cols, rows): (u16, u16)) -> Result<Recorder> {
        use std::os::unix::fs::OpenOptionsExt;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let stamp = utc_stamp(now);
        let (mut file, mut path) = (None, String::new());
        for n in 1..=100 {
            path = match n {
                1 => format!("{dir}/{stamp}-{session}.cast"),
                n => format!("{dir}/{stamp}-{session}-{n}.cast"),
            };
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(f) => {
                    file = Some(f);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => bail!("open {path}: {e}"),
            }
        }
        let file = file.ok_or_else(|| err!("no free name for {path}"))?;
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|h| h.trim().to_string())
            .unwrap_or_default();
        let header = json!({
            "version": 2,
            "width": cols.max(1),
            "height": rows.max(1),
            "timestamp": now,
            "title": format!("admin shell on {host} for {who}"),
            "env": {"TERM": "xterm-256color"},
            "uzcode": {"who": who, "host": host, "user": shell::USER, "session": session},
        });
        let mut recorder = Recorder {
            file,
            path,
            started: Instant::now(),
            output: 0,
            carry: Vec::new(),
            failed: false,
        };
        recorder
            .line(&header)
            .with_ctx(|| format!("write {}", recorder.path))?;
        Ok(recorder)
    }

    fn line(&mut self, value: &Value) -> std::io::Result<()> {
        let mut line = value.to_string();
        line.push('\n');
        self.file.write_all(line.as_bytes())
    }

    fn event(&mut self, kind: &str, data: &str) -> std::io::Result<()> {
        let at = (self.started.elapsed().as_secs_f64() * 1e6).round() / 1e6;
        self.line(&json!([at, kind, data]))
    }

    fn input(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.event("i", &String::from_utf8_lossy(bytes))
    }

    fn output(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if self.output >= RECORD_OUTPUT_MAX {
            return Ok(());
        }
        self.output += bytes.len() as u64;
        let text = take_utf8(&mut self.carry, bytes);
        if !text.is_empty() {
            self.event("o", &text)?;
        }
        if self.output >= RECORD_OUTPUT_MAX {
            let note = format!(
                "output past {} MiB left out; input is still recorded",
                RECORD_OUTPUT_MAX >> 20
            );
            self.event("m", &note)?;
        }
        Ok(())
    }

    fn resize(&mut self, cols: u16, rows: u16) -> std::io::Result<()> {
        self.event("r", &format!("{cols}x{rows}"))
    }

    fn end(&mut self, code: i32) -> std::io::Result<()> {
        self.event("m", &format!("exited with status {code}"))?;
        self.file.sync_all()
    }
}

/// The text in `carry` and then `bytes`, as far as it is whole UTF-8 (a
/// byte that can't be is U+FFFD); a character cut off at the end stays in
/// `carry` for the next.
fn take_utf8(carry: &mut Vec<u8>, bytes: &[u8]) -> String {
    carry.extend_from_slice(bytes);
    let mut text = String::new();
    let mut at = 0;
    while at < carry.len() {
        match std::str::from_utf8(&carry[at..]) {
            Ok(s) => {
                text.push_str(s);
                at = carry.len();
            }
            Err(e) => {
                let good = at + e.valid_up_to();
                text.push_str(std::str::from_utf8(&carry[at..good]).unwrap_or_default());
                match e.error_len() {
                    Some(n) => {
                        text.push('\u{FFFD}');
                        at = good + n;
                    }
                    None => {
                        at = good;
                        break;
                    }
                }
            }
        }
    }
    carry.drain(..at);
    text
}

/// `secs` since the epoch as `20261221T094500Z`.
fn utc_stamp(secs: u64) -> String {
    let (days, rest) = (secs / 86400, secs % 86400);
    // Howard Hinnant's civil_from_days.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// How a connection ended.
pub enum Ended {
    /// Asked to stop.
    Stopped,
    /// The API turned the host's secret down.
    Refused(String),
}

type Socket = WebSocket<MaybeTlsStream<TcpStream>>;

/// The relay socket's address, from the API's.
fn socket_url(endpoint: &str) -> String {
    let endpoint = endpoint.trim_end_matches('/');
    let url = match endpoint.split_once("://") {
        Some(("http", rest)) => format!("ws://{rest}"),
        Some((_, rest)) => format!("wss://{rest}"),
        None => format!("wss://{endpoint}"),
    };
    format!("{url}/hosts/connect")
}

fn connect(state: &State) -> Result<std::result::Result<Socket, String>> {
    crate::tls::install();
    let url = socket_url(&state.endpoint);
    let mut request = url
        .as_str()
        .into_client_request()
        .with_ctx(|| format!("relay address {url}"))?;
    let headers = request.headers_mut();
    let auth = format!("Bearer {}", state.secret);
    headers.insert("authorization", auth.parse().ctx("host secret")?);
    headers.insert(
        "user-agent",
        concat!("uzcoded/", env!("UZCODE_VERSION"))
            .parse()
            .ctx("user agent")?,
    );
    let host = request
        .uri()
        .host()
        .ok_or_else(|| err!("no host in {url}"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = request
        .uri()
        .port_u16()
        .unwrap_or(if url.starts_with("wss:") { 443 } else { 80 });
    let addrs: Vec<_> = (host.as_str(), port)
        .to_socket_addrs()
        .with_ctx(|| format!("look {host} up"))?
        .collect();
    let mut last = None;
    let mut stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let stream = stream.ok_or_else(|| {
        err!(
            "reach {host}:{port}: {}",
            last.map(|e| e.to_string())
                .unwrap_or_else(|| "no address".into())
        )
    })?;
    stream.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    stream.set_nodelay(true)?;
    match tungstenite::client_tls(request, stream) {
        Ok((socket, _)) => Ok(Ok(socket)),
        Err(HandshakeError::Failure(tungstenite::Error::Http(answer)))
            if answer.status() == 401 =>
        {
            let body = answer.body().as_deref().unwrap_or_default();
            let detail: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            Ok(Err(detail["detail"].as_str().unwrap_or("401").to_string()))
        }
        Err(HandshakeError::Failure(e)) => bail!("{url}: {e}"),
        Err(HandshakeError::Interrupted(_)) => bail!("{url}: the handshake timed out"),
    }
}

fn tcp(socket: &Socket) -> Option<&TcpStream> {
    #[allow(unreachable_patterns)]
    match socket.get_ref() {
        MaybeTlsStream::Plain(s) => Some(s),
        MaybeTlsStream::Rustls(s) => Some(s.get_ref()),
        _ => None,
    }
}

fn timed_out(e: &tungstenite::Error) -> bool {
    matches!(e, tungstenite::Error::Io(e)
        if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
}

/// Connect, then carry the shells until the socket drops (an error), the
/// API turns the host down, or `stop` is set. `connected` is called once
/// the socket is open.
pub fn serve(state: &State, stop: &AtomicBool, connected: impl FnOnce()) -> Result<Ended> {
    let mut socket = match connect(state)? {
        Ok(socket) => socket,
        Err(detail) => return Ok(Ended::Refused(detail)),
    };
    eprintln!("relay: connected to {}", state.endpoint);
    connected();
    // No shell is open yet on this socket: what an earlier one's left
    // goes, if a daemon was stopped hard in the middle of one.
    if shell::offered() {
        shell::clear_kubeconfigs();
    }

    let (up, ups) = mpsc::channel::<Up>();
    let lister_stop = Arc::new(AtomicBool::new(false));
    // A bastion has no workspaces to list.
    if controller() {
        spawn_lister(up.clone(), lister_stop.clone());
        spawn_group_lister(up.clone(), lister_stop.clone());
    }
    let result = carry(&mut socket, stop, up, ups);
    lister_stop.store(true, Ordering::SeqCst);
    let _ = socket.close(None);
    let _ = socket.flush();
    result
}

/// Look at the workspaces every [`LIST_EVERY`] until told to stop.
fn spawn_lister(up: Sender<Up>, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut failing = false;
        while !stop.load(Ordering::SeqCst) {
            match listing() {
                Ok(message) => {
                    failing = false;
                    if up.send(Up::Workspaces(message)).is_err() {
                        return;
                    }
                }
                Err(e) if !failing => {
                    failing = true;
                    eprintln!("relay: listing the workspaces: {e}");
                }
                Err(_) => {}
            }
            let until = Instant::now() + LIST_EVERY;
            while Instant::now() < until && !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    });
}

/// Look at the groups' status every [`GROUPS_EVERY`] until told to stop.
fn spawn_group_lister(up: Sender<Up>, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut cluster: Option<String> = None;
        let mut failing = false;
        while !stop.load(Ordering::SeqCst) {
            let listed = match &cluster {
                Some(c) => Ok(c.clone()),
                None => cluster_id(),
            }
            .and_then(|c| {
                cluster = Some(c.clone());
                node_groups::listing(&c)
            });
            match listed {
                Ok(message) => {
                    failing = false;
                    if up.send(Up::Groups(message)).is_err() {
                        return;
                    }
                }
                Err(e) if !failing => {
                    failing = true;
                    eprintln!("relay: reading the node groups' status: {e}");
                }
                Err(_) => {}
            }
            let until = Instant::now() + GROUPS_EVERY;
            while Instant::now() < until && !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    });
}

/// Rotate `group` (or only `node` of it) on a thread of its own, then say
/// how it went as [`Up::Done`].
fn spawn_rotate(request: u32, group: String, node: Option<String>, up: Sender<Up>) {
    std::thread::spawn(move || {
        let error = node_groups::rotate(&group, node.as_deref())
            .map_err(|e| format!("Couldn't rotate {}: {e}", node.as_deref().unwrap_or(&group)))
            .err();
        if let Some(e) = &error {
            eprintln!("relay: {e}");
        }
        let _ = up.send(Up::Done { request, error });
    });
}

fn carry(
    socket: &mut Socket,
    stop: &AtomicBool,
    up: Sender<Up>,
    ups: Receiver<Up>,
) -> Result<Ended> {
    let mut sessions = HashMap::new();
    let result = carry_shells(socket, stop, &up, &ups, &mut sessions);
    for (_, shell) in sessions.drain() {
        shell.end();
    }
    result
}

fn carry_shells(
    socket: &mut Socket,
    stop: &AtomicBool,
    up: &Sender<Up>,
    ups: &Receiver<Up>,
    sessions: &mut HashMap<u32, Session>,
) -> Result<Ended> {
    let mut heard = Instant::now();
    let mut pinged = Instant::now();
    let mut listed: Option<Value> = None;
    let mut grouped: Option<Value> = None;
    let mut busy: Option<bool> = None;
    loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(Ended::Stopped);
        }
        let open = !sessions.is_empty();
        if busy != Some(open) {
            if let Some(tcp) = tcp(socket) {
                tcp.set_read_timeout(Some(if open { BUSY } else { IDLE }))?;
            }
            busy = Some(open);
        }

        match socket.read() {
            Ok(Message::Text(text)) => {
                heard = Instant::now();
                if let Some(answer) = from_api(sessions, up, text.as_str()) {
                    socket
                        .send(Message::Text(answer.to_string().into()))
                        .ctx("relay")?;
                }
            }
            Ok(Message::Close(_)) => bail!("the API closed the relay"),
            Ok(_) => heard = Instant::now(),
            Err(e) if timed_out(&e) => {}
            Err(e) => bail!("relay: {e}"),
        }

        while let Ok(next) = ups.try_recv() {
            let message = match next {
                Up::Output(session, bytes) => {
                    if !sessions.contains_key(&session) {
                        continue;
                    }
                    let mut frame = Vec::with_capacity(4 + bytes.len());
                    frame.extend_from_slice(&session.to_be_bytes());
                    frame.extend_from_slice(&bytes);
                    Message::Binary(frame.into())
                }
                Up::Closed { session, code } => {
                    if sessions.remove(&session).is_none() {
                        continue;
                    }
                    let closed = json!({"type": "closed", "session": session, "code": code});
                    Message::Text(closed.to_string().into())
                }
                Up::Workspaces(list) => {
                    if listed.as_ref() == Some(&list) {
                        continue;
                    }
                    let text = list.to_string();
                    listed = Some(list);
                    Message::Text(text.into())
                }
                Up::Groups(status) => {
                    if grouped.as_ref() == Some(&status) {
                        continue;
                    }
                    let text = status.to_string();
                    grouped = Some(status);
                    Message::Text(text.into())
                }
                Up::Done { request, error } => {
                    let mut done = json!({"type": "done", "request": request});
                    if let Some(error) = error {
                        done["error"] = json!(error);
                    }
                    Message::Text(done.to_string().into())
                }
                Up::Signed(done) => Message::Text(done.to_string().into()),
            };
            socket.send(message).ctx("relay")?;
        }

        if pinged.elapsed() >= PING {
            socket.send(Message::Ping(Vec::new().into())).ctx("relay")?;
            pinged = Instant::now();
        }
        if heard.elapsed() > PING * 3 {
            bail!("the API went quiet");
        }
    }
}

/// Do what a text frame from the API asks; the answer to send back, if any.
fn from_api(sessions: &mut HashMap<u32, Session>, up: &Sender<Up>, text: &str) -> Option<Value> {
    let message: Value = serde_json::from_str(text).ok()?;
    if message["type"] == "signer" {
        let request = message["request"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())?;
        let answer = move |message: &Value| match crate::signer::handle(message) {
            Ok(result) => json!({"type": "done", "request": request, "result": result}),
            Err(e) => json!({"type": "done", "request": request, "error": e.to_string()}),
        };
        // A machine's login may read IAM's keys first (#153): the shells
        // carry on meanwhile.
        if message["do"] == "login" {
            let up = up.clone();
            std::thread::spawn(move || up.send(Up::Signed(answer(&message))));
            return None;
        }
        return Some(answer(&message));
    }
    if message["type"] == "group" {
        let request = message["request"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())?;
        if message["do"] != "rotate" {
            let error = "This uzcode daemon can't do that; it is older than the console.";
            return Some(json!({"type": "done", "request": request, "error": error}));
        }
        let group = message["group"].as_str().unwrap_or_default().to_string();
        let node = message["node"]
            .as_str()
            .filter(|n| !n.is_empty())
            .map(str::to_string);
        spawn_rotate(request, group, node, up.clone());
        return None;
    }
    if message["type"] == "workspace" {
        let request = message["request"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())?;
        let name = message["workspace"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let user = message["user"].as_str().unwrap_or_default();
        let Some(act) = message["do"].as_str().and_then(|d| Act::parse(d, user)) else {
            let error = "This uzcode daemon can't do that; it is older than the console.";
            return Some(json!({"type": "done", "request": request, "error": error}));
        };
        spawn_act(request, act, name, up.clone());
        return None;
    }
    let session = message["session"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())?;
    let dim = |k: &str, default: u16| {
        message[k]
            .as_u64()
            .map(|n| n.clamp(1, 1000) as u16)
            .unwrap_or(default)
    };
    match message["type"].as_str()? {
        "open" => {
            let refuse =
                |reason: String| json!({"type": "closed", "session": session, "reason": reason});
            if sessions.contains_key(&session) {
                return None;
            }
            if sessions.len() >= MAX_SESSIONS {
                return Some(refuse(format!(
                    "This host carries {MAX_SESSIONS} shells already; close one first."
                )));
            }
            let size = (dim("cols", 80), dim("rows", 24));
            let opened = if message["host"] == true {
                let who = who_of(message["who"].as_str().unwrap_or_default());
                let token = message["kube_token"].as_str().filter(|t| !t.is_empty());
                Session::open_admin(session, &who, size, up.clone(), token)
            } else {
                let name = message["workspace"].as_str().unwrap_or_default();
                Session::open(session, name, size, up.clone())
            };
            match opened {
                Ok(shell) => {
                    sessions.insert(session, shell);
                    None
                }
                Err(e) => Some(refuse(e.to_string())),
            }
        }
        "input" => {
            let data = message["data"].as_str()?;
            sessions.get(&session)?.write(data.as_bytes().to_vec());
            None
        }
        "token" => {
            let token = message["kube_token"].as_str().filter(|t| !t.is_empty())?;
            sessions.get(&session)?.refresh(token);
            None
        }
        "resize" => {
            sessions
                .get(&session)?
                .resize(dim("cols", 80), dim("rows", 24));
            None
        }
        "close" => {
            if let Some(shell) = sessions.remove(&session) {
                shell.end();
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_is_next_to_the_api() {
        assert_eq!(
            socket_url("https://api.uzcode.ai/"),
            "wss://api.uzcode.ai/hosts/connect"
        );
        assert_eq!(
            socket_url("http://localhost:8000"),
            "ws://localhost:8000/hosts/connect"
        );
    }

    #[test]
    fn names_and_users_are_what_uz_ws_makes() {
        assert!(valid_name("dev"));
        assert!(!valid_name("../dev"));
        assert!(!valid_name("-x"));
        assert!(valid_user("ada"));
        assert!(valid_user("_svc-1"));
        assert!(!valid_user("root;rm"));
        assert!(!valid_user("-l"));
        assert!(!valid_user(""));
    }

    #[test]
    fn reads_the_workspaces_off_their_deployments() {
        let list = json!({"items": [
            {"metadata": {"labels": {LABEL: "web"}},
             "spec": {"replicas": 0, "template": {"spec": {"containers": [{"image": "i"}]}}},
             "status": {}},
            {"metadata": {"labels": {LABEL: "dev"}},
             "spec": {"replicas": 1, "template": {"spec": {"containers": [{"image": "base:1",
                "env": [{"name": "UZCODE_USER", "value": "ada"}]}]}}},
             "status": {"readyReplicas": 1}},
            {"metadata": {"labels": {LABEL: "odd"}},
             "spec": {"template": {"spec": {"containers": [{"image": "i",
                "env": [{"name": "UZCODE_USER", "value": "-oops"}]}]}}},
             "status": {}},
            {"metadata": {"labels": {}}, "spec": {}},
        ]});
        let w = |name: &str, state: &str, user: &str, image: &str| Workspace {
            name: name.into(),
            state: state.into(),
            user: user.into(),
            image: image.into(),
        };
        assert_eq!(
            parse_workspaces(&list),
            [
                w("dev", "running", "ada", "base:1"),
                w("odd", "starting", "dev", "i"),
                w("web", "stopped", "dev", "i"),
            ]
        );
    }

    /// Against a running uzcode API, when UZ_CALLHOME_TEST_API and
    /// UZ_CALLHOME_TEST_KEY (an API key there) are set; skipped otherwise.
    /// The page's side asks for a shell in a workspace this machine (no
    /// k3s) hasn't got, and hears so from the daemon, through the API.
    #[test]
    fn against_a_live_api() {
        use crate::callhome::{self, Answer, Facts, Settings};

        let (Ok(endpoint), Ok(key)) = (
            std::env::var("UZ_CALLHOME_TEST_API"),
            std::env::var("UZ_CALLHOME_TEST_KEY"),
        ) else {
            return;
        };
        let settings = Settings {
            token: callhome::enroll(&endpoint, &key).unwrap(),
            endpoint: endpoint.clone(),
            name: "relay-e2e".into(),
        };
        let facts = Facts {
            name: "relay-e2e".into(),
            machine_id: "relay-e2e".into(),
            version: env!("UZCODE_VERSION").into(),
            arch: std::env::consts::ARCH.into(),
            os: "test".into(),
        };
        let Answer::Ok(callhome::Registered { value: state, .. }) =
            callhome::register(&settings, &facts).unwrap()
        else {
            panic!("a fresh token was turned down");
        };
        let dev = Workspace {
            name: "dev".into(),
            state: "running".into(),
            user: "ada".into(),
            image: "base".into(),
        };
        callhome::heartbeat(&state, &[], Some(("relay-e2e".into(), vec![dev]))).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let relay = {
            let (state, stop) = (state.clone(), stop.clone());
            std::thread::spawn(move || serve(&state, &stop, || {}).map(|_| ()))
        };

        let client = callhome::client().unwrap();
        let url = |path: &str| format!("{}{path}", endpoint.trim_end_matches('/'));
        let ticket = (0..50)
            .find_map(|_| {
                let answer = client
                    .post(url(&format!("/workspaces/{}/dev/shell", state.id)))
                    .header("x-api-key", &key)
                    .send()
                    .unwrap();
                if answer.status().is_success() {
                    let body: Value = answer.json().unwrap();
                    return body["ticket"].as_str().map(str::to_string);
                }
                std::thread::sleep(Duration::from_millis(100));
                None
            })
            .expect("the host never connected");

        let page_url = socket_url(&endpoint).replace("/hosts/connect", "/workspaces/shell");
        let (mut page, _) = tungstenite::connect(format!("{page_url}?ticket={ticket}")).unwrap();
        let resize = json!({"type": "resize", "cols": 90, "rows": 20}).to_string();
        page.send(Message::Text(resize.into())).unwrap();
        let said = loop {
            match page.read().unwrap() {
                Message::Text(text) => break serde_json::from_str::<Value>(text.as_str()).unwrap(),
                Message::Close(_) => panic!("closed without a word"),
                _ => {}
            }
        };
        assert_eq!(said["type"], "error", "{said}");
        assert!(
            said["message"]
                .as_str()
                .unwrap()
                .contains("no workspace dev"),
            "{said}"
        );

        stop.store(true, Ordering::SeqCst);
        relay.join().unwrap().unwrap();
        let removed = client
            .delete(url(&format!("/hosts/{}", state.id)))
            .header("x-api-key", &key)
            .send()
            .unwrap();
        assert!(removed.status().is_success());
    }

    #[test]
    fn the_api_is_answered_for_what_cant_open() {
        let (up, _ups) = mpsc::channel();
        let mut sessions = HashMap::new();
        let open = json!({"type": "open", "session": 7, "workspace": "../etc"}).to_string();
        let answer = from_api(&mut sessions, &up, &open).unwrap();
        assert_eq!(answer["type"], "closed");
        assert_eq!(answer["session"], 7);
        assert!(
            answer["reason"]
                .as_str()
                .unwrap()
                .contains("workspace name")
        );
        let input = json!({"type": "input", "session": 7, "data": "x"}).to_string();
        assert!(from_api(&mut sessions, &up, &input).is_none());
        // An admin shell, on a host that isn't a bastion.
        if !shell::offered() {
            let open = json!({"type": "open", "session": 8, "host": true, "who": "ada"});
            let answer = from_api(&mut sessions, &up, &open.to_string()).unwrap();
            assert_eq!(answer["type"], "closed");
            assert!(
                answer["reason"]
                    .as_str()
                    .unwrap()
                    .contains("a bastion does")
            );
        }
    }

    #[test]
    fn an_admin_shell_is_recorded_as_asciicast() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().to_str().unwrap();
        let mut r = Recorder::create(dir, 7, "ada@example.com", (100, 30)).unwrap();
        r.input(b"kubectl get nodes\r").unwrap();
        // A character cut in two between reads comes out whole.
        let snow = "☃".as_bytes();
        r.output(&snow[..1]).unwrap();
        r.output(&snow[1..]).unwrap();
        r.resize(90, 20).unwrap();
        r.end(0).unwrap();
        let other = Recorder::create(dir, 7, "ada@example.com", (100, 30)).unwrap();
        assert_ne!(
            other.path, r.path,
            "a second one never takes the first's file"
        );

        let body = std::fs::read_to_string(&r.path).unwrap();
        let lines: Vec<Value> = body
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines[0]["version"], 2);
        assert_eq!(lines[0]["width"], 100);
        assert_eq!(lines[0]["uzcode"]["who"], "ada@example.com");
        assert_eq!(lines[0]["uzcode"]["user"], shell::USER);
        let events: Vec<(&str, &str)> = lines[1..]
            .iter()
            .map(|e| (e[1].as_str().unwrap(), e[2].as_str().unwrap()))
            .collect();
        assert_eq!(
            events,
            [
                ("i", "kubectl get nodes\r"),
                ("o", "☃"),
                ("r", "90x20"),
                ("m", "exited with status 0"),
            ]
        );
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&r.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn output_past_the_cap_is_left_out_with_a_note() {
        let dir = tempfile::tempdir().unwrap();
        let mut r = Recorder::create(dir.path().to_str().unwrap(), 1, "ada", (80, 24)).unwrap();
        r.output = RECORD_OUTPUT_MAX - 2;
        r.output(b"abcd").unwrap();
        r.output(b"never").unwrap();
        r.input(b"ls\r").unwrap();
        let body = std::fs::read_to_string(&r.path).unwrap();
        assert!(body.contains("\"abcd\""));
        assert!(body.contains("left out"));
        assert!(!body.contains("never"));
        assert!(body.contains("ls\\r"));
    }

    #[test]
    fn broken_utf8_is_replaced_and_a_cut_character_waits() {
        let mut carry = Vec::new();
        assert_eq!(take_utf8(&mut carry, b"a\xffb\xe2\x98"), "a\u{FFFD}b");
        assert_eq!(carry, b"\xe2\x98");
        assert_eq!(take_utf8(&mut carry, b"\x83!"), "☃!");
        assert!(carry.is_empty());
    }

    #[test]
    fn stamps_are_utc() {
        assert_eq!(utc_stamp(0), "19700101T000000Z");
        assert_eq!(utc_stamp(1_766_309_100), "20251221T092500Z");
        assert_eq!(utc_stamp(951_782_400), "20000229T000000Z");
    }

    #[test]
    fn who_is_one_line() {
        assert_eq!(who_of("ada@example.com"), "ada@example.com");
        assert_eq!(who_of("ada\n\u{1b}[2Jx"), "ada[2Jx");
        assert_eq!(who_of("  "), "someone unnamed");
        assert_eq!(who_of(&"a".repeat(500)).len(), 200);
    }

    #[test]
    fn closing_a_workspace_is_uz_ws_down() {
        assert_eq!(
            delete_args("dev", false).join(" "),
            "delete -n workspace deployment,service,configmap ws-dev --ignore-not-found --wait --timeout=40s"
        );
        assert!(
            delete_args("dev", true)
                .join(" ")
                .contains("configmap,persistentvolumeclaim ws-dev")
        );
        assert_eq!(Act::parse("purge", ""), Some(Act::Purge));
        assert_eq!(Act::parse("rm -rf", ""), None);
        assert_eq!(
            Act::parse("make", "ada"),
            Some(Act::Make { user: "ada".into() })
        );
        assert!(Act::parse("start", "").unwrap().starts());
        assert!(!Act::parse("stop", "").unwrap().starts());
    }

    #[test]
    fn a_new_workspace_takes_the_image_the_others_run() {
        let others = json!({"items": [{"spec": {"template": {"spec": {
            "containers": [{"image": "registry.example.com/uzcode-base:latest"}],
            "imagePullSecrets": [{"name": "registry"}],
        }}}}]});
        assert_eq!(
            image_of(&others, endpoints::IMAGE),
            ("registry.example.com/uzcode-base:latest".into(), true)
        );
        assert_eq!(
            image_of(&json!({"items": []}), endpoints::IMAGE),
            (endpoints::IMAGE.into(), false)
        );
    }

    #[test]
    fn a_workspace_isnt_made_for_root() {
        let error = make("dev", "root").unwrap_err().to_string();
        assert!(error.contains("not root"), "{error}");
    }

    #[test]
    fn a_bad_act_is_answered_and_a_bad_name_never_reaches_kubectl() {
        let (up, ups) = mpsc::channel();
        let mut sessions = HashMap::new();
        let odd = json!({"type": "workspace", "request": 3, "workspace": "dev", "do": "explode"});
        let answer = from_api(&mut sessions, &up, &odd.to_string()).unwrap();
        assert_eq!(answer["type"], "done");
        assert_eq!(answer["request"], 3);
        assert!(answer["error"].is_string());

        let bad = json!({"type": "workspace", "request": 4, "workspace": "../etc", "do": "close"});
        assert!(from_api(&mut sessions, &up, &bad.to_string()).is_none());
        match ups.recv_timeout(Duration::from_secs(5)).unwrap() {
            Up::Done { request, error } => {
                assert_eq!(request, 4);
                assert!(error.unwrap().contains("workspace name"));
            }
            _ => panic!("wanted the act's answer"),
        }
    }
}
