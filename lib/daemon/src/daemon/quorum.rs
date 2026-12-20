// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Quorum recovery, part of the kube module (#104, ADR-0002): a controller
//! that sees no etcd quorum for [`LOST_FOR`], and is the only one left,
//! resets the cluster on its own data (`k3s server --cluster-reset`); if
//! its data is gone, from the newest snapshot (its own on disk, else the
//! newest in the bucket outside the cluster, #103). Once the API is back
//! this controller says when on its Node ([`RESET_ANNOTATION`]), the
//! autoscaler drops the dead controllers and brings new ones (#124),
//! and moves the API's Floating IP to this controller (#112): its pods on
//! the dead controllers are deleted here ([`revive`]), so it starts on
//! this one at once instead of when the dead ones' pods time out.
//!
//! When a majority of controllers is gone the API is gone with them, so
//! nothing in the cluster can be asked then. While the API answers, a
//! controller keeps what it'll need in [`STATE_PATH`]: the other nodes and
//! their addresses, the bucket's settings and the newest snapshot in it.
//!
//! "The only one left" is told from the network, never guessed: every
//! other controller has to be silent on etcd's peer port (a refused
//! connection is a host that's up, so it counts as there), and some other
//! node has to answer on its kubelet's port, so a controller that's only
//! cut off from the rest never makes a cluster of its own.

use std::collections::BTreeMap;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::host;
use super::kube::{K3S_BIN, kubectl};
use crate::callhome;
use crate::error::{Context, Result};
use crate::kube;

/// On a controller's Node: its uzcoded watches etcd's quorum and recovers
/// it (any value; `on`). The heal test (#98, `uz kube group verify`)
/// only takes two controllers down when every controller says so. The
/// same name as `uz::kube::heal::QUORUM_RECOVERY_ANNOTATION`.
pub const ANNOTATION: &str = "uzcode.ai/quorum-recovery";

/// On the controller that reset etcd's quorum: when (seconds since the
/// epoch). The autoscaler takes every controller made before, but this
/// one, to be no etcd member any more, and drops the dead ones without
/// asking k3s (#124). The same name as the autoscaler's
/// `decide::ETCD_RESET_ANNOTATION`.
pub const RESET_ANNOTATION: &str = "uzcode.ai/etcd-reset";

/// What a controller keeps for a recovery, readable by root alone: it
/// holds the bucket's keys.
const STATE_PATH: &str = "/var/lib/uzcode/quorum.json";

/// How long etcd goes without quorum before the only controller left
/// resets it.
const LOST_FOR: Duration = Duration::from_secs(10 * 60);

/// How often what a recovery needs is kept again while the API answers:
/// often enough that the newest snapshot kept is the newest in the bucket
/// give or take this, as snapshots come every hour.
const KEEP_EVERY: Duration = Duration::from_secs(5 * 60);

/// k3s's etcd: its data and its snapshots on this disk.
const ETCD_DIR: &str = "/var/lib/rancher/k3s/server/db/etcd";
const SNAPSHOT_DIR: &str = "/var/lib/rancher/k3s/server/db/snapshots";
/// etcd's health on this node (its metrics address, which k3s keeps on
/// loopback): healthy only with a leader, which takes a quorum.
const ETCD_HEALTH: &str = "http://127.0.0.1:2381/health";
/// etcd's peer port, which every controller's etcd listens on.
const PEER_PORT: u16 = 2380;
/// How long an address gets to answer.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// How long a reset gets before it's given up on, and tried again later.
const RESET_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// What a controller keeps for a recovery ([`STATE_PATH`]).
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Kept {
    /// Every other node, as the API last said.
    pub peers: Vec<Peer>,
    /// The bucket's settings, k3s's flags without their dashes
    /// (`etcd-s3-bucket`: `core-etcd`), from [`kube::ETCD_S3_SECRET`].
    #[serde(default)]
    pub s3: BTreeMap<String, String>,
    /// The newest snapshot in the bucket, by k3s's name for it.
    #[serde(default)]
    pub newest: String,
}

/// Another node, as a recovery looks for it.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Peer {
    pub name: String,
    pub controller: bool,
    /// Its InternalIPs: the address the cluster reaches it on, which no
    /// other server takes over once it's gone.
    pub addresses: Vec<String>,
}

/// The nodes in `kubectl get nodes -o json` but the one called `own`.
pub fn peers(nodes: &Value, own: &str) -> Vec<Peer> {
    nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| {
            let name = n["metadata"]["name"].as_str()?;
            if name == own {
                return None;
            }
            let addresses = n["status"]["addresses"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|a| a["type"] == "InternalIP")
                .filter_map(|a| a["address"].as_str())
                .filter(|a| a.parse::<std::net::IpAddr>().is_ok())
                .map(str::to_string)
                .collect();
            Some(Peer {
                name: name.to_string(),
                controller: n["metadata"]["labels"][kube::CONTROL_PLANE_LABEL] == "true",
                addresses,
            })
        })
        .collect()
}

/// The bucket's settings in [`kube::ETCD_S3_SECRET`] (`-o json`).
pub fn s3_settings(secret: &Value) -> BTreeMap<String, String> {
    use base64::Engine as _;
    let decode = |v: &Value| {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(v.as_str()?)
            .ok()?;
        String::from_utf8(bytes).ok()
    };
    secret["data"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| k.starts_with("etcd-s3-"))
        .filter_map(|(k, v)| Some((k.clone(), decode(v)?)))
        .collect()
}

/// The newest snapshot in the bucket among k3s's ETCDSnapshotFiles
/// (`kubectl get etcdsnapshotfiles -o json`), by its name there.
pub fn newest_snapshot(files: &Value) -> Option<String> {
    files["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| f["spec"]["s3"].is_object())
        .filter(|f| f["status"]["readyToUse"] != false)
        .filter_map(|f| {
            let name = f["spec"]["snapshotName"].as_str()?;
            let at = f["status"]["creationTime"].as_str().unwrap_or_default();
            Some((at, name))
        })
        .max()
        .map(|(_, name)| name.to_string())
}

/// Why this controller isn't the only one left, if it isn't: another
/// controller answers on `answers`, or no other node does, which is a
/// controller cut off rather than the others gone.
pub fn not_alone(peers: &[Peer], answers: impl Fn(&str, u16) -> bool) -> Option<String> {
    let (controllers, others): (Vec<&Peer>, Vec<&Peer>) = peers.iter().partition(|p| p.controller);
    if controllers.is_empty() {
        return Some("it knows of no other controller".into());
    }
    let up: Vec<&str> = controllers
        .iter()
        .filter(|p| p.addresses.iter().any(|a| answers(a, PEER_PORT)))
        .map(|p| p.name.as_str())
        .collect();
    if !up.is_empty() {
        return Some(format!(
            "{} still {} on etcd's peer port, so {} down rather than gone",
            up.join(", "),
            if up.len() == 1 { "answers" } else { "answer" },
            if up.len() == 1 { "it's" } else { "they're" },
        ));
    }
    let port = kube::KUBELET_PORT;
    if !others
        .iter()
        .any(|p| p.addresses.iter().any(|a| answers(a, port)))
    {
        return Some(format!(
            "no other node answers on its kubelet's port either, so this one may be cut \
             off rather than the only one left ({} known)",
            others.len()
        ));
    }
    None
}

/// Where a reset takes etcd's data from.
#[derive(Debug, PartialEq)]
pub enum Restore {
    /// This controller's own data.
    Own,
    /// A snapshot on this disk, by its path.
    File(String),
    /// The newest snapshot in the bucket, by its name there.
    Bucket(String),
}

/// Where a reset takes etcd's data from: this controller's own while it
/// has them, else its newest snapshot on disk, else the newest in the
/// bucket; `None` when there's nothing to reset from.
pub fn restore_from(own_data: bool, on_disk: Option<String>, kept: &Kept) -> Option<Restore> {
    if own_data {
        return Some(Restore::Own);
    }
    if let Some(path) = on_disk {
        return Some(Restore::File(path));
    }
    if !kept.newest.is_empty() && kept.s3.contains_key("etcd-s3-bucket") {
        return Some(Restore::Bucket(kept.newest.clone()));
    }
    None
}

/// `k3s`'s arguments for a reset from `from`. It reads the rest from its
/// config, the cluster's token among it. The bucket's settings go as
/// flags, since the Secret k3s reads them from is in the cluster that's
/// down.
pub fn reset_args(from: &Restore, kept: &Kept) -> Vec<String> {
    let mut args = vec!["server".to_string(), "--cluster-reset".into()];
    match from {
        Restore::Own => {}
        Restore::File(path) => args.push(format!("--cluster-reset-restore-path={path}")),
        Restore::Bucket(name) => {
            args.push("--etcd-s3".into());
            args.extend(kept.s3.iter().map(|(k, v)| format!("--{k}={v}")));
            args.push(format!("--cluster-reset-restore-path={name}"));
        }
    }
    args
}

impl Restore {
    fn text(&self) -> String {
        match self {
            Restore::Own => "on its own data".into(),
            Restore::File(path) => format!("from its snapshot {path}"),
            Restore::Bucket(name) => format!("from {name} in the bucket"),
        }
    }
}

/// The watch on one controller's quorum.
#[derive(Default)]
pub struct Watch {
    /// Since when etcd has had no quorum here.
    lost_since: Option<Instant>,
    /// What waiting last said, to say it once.
    said: Option<String>,
    /// When what a recovery needs was last kept.
    kept: Option<Instant>,
    /// A reset under way.
    reset: Option<JoinHandle<Result<()>>>,
    /// A reset done (when, in seconds since the epoch), and the autoscaler
    /// not brought back to this controller yet ([`revive`]).
    revive: Option<u64>,
}

impl Watch {
    /// Whether a reset is under way, saying how it went once it's done.
    /// k3s is left alone meanwhile.
    pub fn resetting(&mut self) -> bool {
        match self.reset.take() {
            Some(job) if !job.is_finished() => {
                self.reset = Some(job);
                true
            }
            Some(job) => {
                match job.join() {
                    Ok(Ok(())) => {
                        eprintln!(
                            "kube: etcd reset, k3s starting as the only member; the autoscaler \
                             brings the other controllers back once the API answers"
                        );
                        self.revive = Some(
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_or(0, |d| d.as_secs()),
                        );
                    }
                    Ok(Err(e)) => eprintln!("kube: the reset failed ({e}); trying again later"),
                    Err(_) => eprintln!("kube: the reset panicked; trying again later"),
                }
                self.lost_since = None;
                self.said = None;
                false
            }
            None => false,
        }
    }

    /// One look at the quorum on controller `node`: keep what a recovery
    /// needs while there is one; reset the cluster when it's been lost
    /// long enough and this controller is the only one left.
    pub fn look(&mut self, node: &str) {
        if healthy() {
            if self.lost_since.take().is_some() {
                eprintln!("kube: etcd has its quorum again");
            }
            self.said = None;
            if let Some(at) = self.revive {
                match revive(node, at) {
                    Ok(()) => self.revive = None,
                    Err(e) => self.say(format!("can't bring the autoscaler back here yet ({e})")),
                }
            }
            if self.kept.is_none_or(|at| at.elapsed() > KEEP_EVERY) {
                match keep(node) {
                    Ok(()) => self.kept = Some(Instant::now()),
                    Err(e) => self.say(format!("can't keep what a quorum recovery needs ({e})")),
                }
            }
            return;
        }
        let since = *self.lost_since.get_or_insert_with(|| {
            eprintln!(
                "kube: etcd has no quorum here; resetting it in {} min if this is the only \
                 controller left",
                LOST_FOR.as_secs() / 60
            );
            Instant::now()
        });
        if since.elapsed() < LOST_FOR {
            return;
        }
        let kept = match read_kept() {
            Ok(k) => k,
            Err(e) => {
                return self.say(format!(
                    "etcd has no quorum, and this controller can't tell whether it's the only \
                     one left ({e})"
                ));
            }
        };
        if let Some(why) = not_alone(&kept.peers, answers) {
            return self.say(format!("etcd has no quorum, but it isn't reset: {why}"));
        }
        let Some(from) = restore_from(Path::new(ETCD_DIR).exists(), on_disk(), &kept) else {
            return self.say(
                "etcd has no quorum and this is the only controller left, but it has no data, \
                 no snapshot on disk and none in the bucket to reset from"
                    .into(),
            );
        };
        eprintln!(
            "kube: etcd has had no quorum for {} min and this is the only controller left; \
             resetting the cluster {}",
            since.elapsed().as_secs() / 60,
            from.text()
        );
        let args = reset_args(&from, &kept);
        self.said = None;
        self.reset = Some(std::thread::spawn(move || reset(&args)));
    }

    fn say(&mut self, what: String) {
        if self.said.as_ref() != Some(&what) {
            eprintln!("kube: {what}");
        }
        self.said = Some(what);
    }
}

/// Whether this node's etcd has a leader, which takes a quorum. k3s
/// serves etcd's health on its metrics address, plain HTTP on loopback.
fn healthy() -> bool {
    crate::tls::install();
    let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    else {
        return false;
    };
    client
        .get(ETCD_HEALTH)
        .send()
        .and_then(|r| r.json::<Value>())
        .is_ok_and(|body| body["health"] == "true")
}

/// Whether a host answers on `addr:port`: it took the connection or
/// refused it. Silence is a host that's gone, or one this node can't reach.
fn answers(addr: &str, port: u16) -> bool {
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
        return false;
    };
    match TcpStream::connect_timeout(&SocketAddr::new(ip, port), PROBE_TIMEOUT) {
        Ok(_) => true,
        Err(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
    }
}

/// The autoscaler's namespace, its pods' label and its Lease
/// (`uz::kube::groups::{NAMESPACE, LEASE}`, the `autoscaler` role's labels).
const AUTOSCALER_NAMESPACE: &str = crate::kube_groups::NAMESPACE;
const AUTOSCALER_PODS: &str = "app.kubernetes.io/name=uz-autoscaler";
const AUTOSCALER_LEASE: &str = "uz-autoscaler";

/// After a reset at `at`, once the API answers: say so on this Node
/// ([`RESET_ANNOTATION`]), and delete the autoscaler's pods on the dead
/// controllers, and the Lease one of them held, so it starts again on
/// this controller now and moves the API's Floating IP here (#112). Left
/// alone, its pods there would wait out the Node's tolerations, minutes
/// with `kubectl` through the IP down.
fn revive(node: &str, at: u64) -> Result<()> {
    let admin = |args: &[&str]| kubectl(kube::KUBECONFIG_PATH, args);
    admin(&[
        "annotate",
        "--overwrite",
        "node",
        node,
        &format!("{RESET_ANNOTATION}={at}"),
    ])?;
    let elsewhere = format!("spec.nodeName!={node}");
    admin(&[
        "-n",
        AUTOSCALER_NAMESPACE,
        "delete",
        "pod",
        "-l",
        AUTOSCALER_PODS,
        "--field-selector",
        &elsewhere,
        "--force",
        "--grace-period=0",
        "--ignore-not-found",
        "--wait=false",
    ])?;
    let lease = admin(&[
        "-n",
        AUTOSCALER_NAMESPACE,
        "get",
        "lease",
        AUTOSCALER_LEASE,
        "--ignore-not-found",
        "-o",
        "json",
    ])?;
    // Only a Lease held from another node goes: a copy here holds it now.
    if let Ok(lease) = serde_json::from_str::<Value>(&lease)
        && let Some(holder) = lease["spec"]["holderIdentity"].as_str()
        && !pod_on(&admin, holder, node)
    {
        admin(&[
            "-n",
            AUTOSCALER_NAMESPACE,
            "delete",
            "lease",
            AUTOSCALER_LEASE,
            "--ignore-not-found",
        ])?;
    }
    eprintln!(
        "kube: the autoscaler starts again on {node}, the only controller, and moves the API's \
         Floating IP here"
    );
    Ok(())
}

/// Whether the autoscaler's pod `pod` runs on `node`.
fn pod_on(admin: &impl Fn(&[&str]) -> Result<String>, pod: &str, node: &str) -> bool {
    admin(&[
        "-n",
        AUTOSCALER_NAMESPACE,
        "get",
        "pod",
        pod,
        "--ignore-not-found",
        "-o",
        "jsonpath={.spec.nodeName}",
    ])
    .is_ok_and(|on| on.trim() == node)
}

/// Keep what a recovery needs ([`Kept`]), read with the admin's
/// kubeconfig.
fn keep(node: &str) -> Result<()> {
    let admin = |args: &[&str]| kubectl(kube::KUBECONFIG_PATH, args);
    let parse = |text: String, what: &str| -> Result<Value> {
        serde_json::from_str(&text).with_ctx(|| format!("parse {what}"))
    };
    let nodes = parse(admin(&["get", "nodes", "-o", "json"])?, "the nodes")?;
    let mut kept = Kept {
        peers: peers(&nodes, node),
        ..Kept::default()
    };
    let secret = admin(&[
        "-n",
        "kube-system",
        "get",
        "secret",
        kube::ETCD_S3_SECRET,
        "--ignore-not-found",
        "-o",
        "json",
    ])?;
    if !secret.trim().is_empty() {
        kept.s3 = s3_settings(&parse(secret, "the bucket's settings")?);
        // Without the bucket, no ETCDSnapshotFile is one of it.
        if let Ok(files) = admin(&["get", "etcdsnapshotfiles", "-o", "json"]) {
            kept.newest = newest_snapshot(&parse(files, "the snapshots")?).unwrap_or_default();
        }
    }
    let body = serde_json::to_vec_pretty(&kept).ctx("encode the quorum state")?;
    host::ensure_dir(callhome::STATE_DIR, 0o700)?;
    if host::put(STATE_PATH, &body, 0o600)? {
        // Said once per change: the first time, and when nodes come and go.
        eprintln!(
            "kube: keeping what a quorum recovery needs ({} other controllers, {} other \
             nodes, newest snapshot {})",
            kept.peers.iter().filter(|p| p.controller).count(),
            kept.peers.iter().filter(|p| !p.controller).count(),
            if kept.newest.is_empty() {
                "none"
            } else {
                &kept.newest
            }
        );
    }
    Ok(())
}

fn read_kept() -> Result<Kept> {
    let text = fs::read_to_string(STATE_PATH).with_ctx(|| format!("read {STATE_PATH}"))?;
    serde_json::from_str(&text).with_ctx(|| format!("parse {STATE_PATH}"))
}

/// The newest snapshot on this disk, by its path.
fn on_disk() -> Option<String> {
    fs::read_dir(SNAPSHOT_DIR)
        .ok()?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .max()
        .map(|(_, path)| path.display().to_string())
}

/// Stop k3s, reset etcd with `args`, and start k3s again.
fn reset(args: &[String]) -> Result<()> {
    host::systemctl(&["stop", "k3s"])?;
    let result = forget_server().and_then(|()| run_reset(args));
    // Started again either way: after a failed reset k3s waits for its
    // peers as before, and the next try comes later.
    host::systemctl(&["--no-block", "start", "k3s"])?;
    result
}

/// k3s refuses a reset while it's told to join a server ("cannot perform
/// cluster-reset while server URL is set"), and a controller that joined
/// one is told so in its config for good, though that controller is gone
/// now. This one founds the cluster from here on: its settings and k3s's
/// config forget the server, before the reset and for every start after
/// it (#98).
fn forget_server() -> Result<()> {
    let mut settings = kube::Settings::load(kube::SETTINGS_PATH)?;
    let joined = without_server(&mut settings);
    if joined.is_empty() {
        return Ok(());
    }
    eprintln!(
        "kube: forgetting {joined}, the controller this one joined: it founds the cluster now"
    );
    kube::accept(&settings)?;
    let cfg = crate::config::Config::load(crate::config::DEFAULT_PATH)?;
    host::put(
        kube::K3S_CONFIG_PATH,
        kube::k3s_config(&settings, &cfg)?.as_bytes(),
        0o600,
    )?;
    Ok(())
}

/// `settings` founding the cluster instead of joining one: the server it
/// joined, empty when it joined none.
pub fn without_server(settings: &mut kube::Settings) -> String {
    std::mem::take(&mut settings.server)
}

fn run_reset(args: &[String]) -> Result<()> {
    let log = tempfile::NamedTempFile::new().ctx("create the reset's log")?;
    let mut child = Command::new(K3S_BIN)
        .args(args)
        .stdin(Stdio::null())
        .stdout(log.reopen().ctx("open the reset's log")?)
        .stderr(log.reopen().ctx("open the reset's log")?)
        .spawn()
        .ctx("run k3s server --cluster-reset")?;
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().ctx("wait for the reset")? {
            break status;
        }
        if start.elapsed() > RESET_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "k3s server --cluster-reset took over {} min",
                RESET_TIMEOUT.as_secs() / 60
            );
        }
        std::thread::sleep(Duration::from_secs(2));
    };
    let out = fs::read_to_string(log.path()).unwrap_or_default();
    // k3s says so, and exits, once the membership is reset.
    if status.success() || out.contains("has been reset") {
        return Ok(());
    }
    let tail: Vec<&str> = out.lines().rev().take(5).collect();
    bail!(
        "k3s server --cluster-reset failed ({status}): {}",
        tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(name: &str, controller: bool, ip: &str) -> Value {
        json!({
            "metadata": {"name": name, "labels": if controller {
                json!({kube::CONTROL_PLANE_LABEL: "true"})
            } else {
                json!({})
            }},
            "status": {"addresses": [
                {"type": "InternalIP", "address": ip},
                {"type": "ExternalIP", "address": "203.0.113.9"},
                {"type": "Hostname", "address": name},
            ]},
        })
    }

    fn cluster() -> Vec<Peer> {
        let nodes = json!({"items": [
            node("cp-1", true, "10.10.0.1"),
            node("cp-2", true, "10.10.0.2"),
            node("cp-3", true, "10.10.0.3"),
            node("w-1", false, "10.10.0.4"),
        ]});
        peers(&nodes, "cp-1")
    }

    #[test]
    fn peers_are_the_other_nodes_by_internal_address() {
        let p = cluster();
        assert_eq!(p.len(), 3);
        assert_eq!(p[0].name, "cp-2");
        assert!(p[0].controller && !p[2].controller);
        // Another server may take a public address over; not the cluster's.
        assert_eq!(p[0].addresses, ["10.10.0.2"]);
    }

    #[test]
    fn alone_only_when_the_controllers_are_silent_and_the_rest_answers() {
        let p = cluster();
        // The other controllers gone, a worker there: alone.
        let gone = |a: &str, _: u16| a == "10.10.0.4";
        assert_eq!(not_alone(&p, gone), None);
        // A controller that answers (or refuses) is there.
        let one_up = |a: &str, port: u16| a == "10.10.0.4" || (a == "10.10.0.3" && port == 2380);
        let why = not_alone(&p, one_up).unwrap();
        assert!(why.contains("cp-3 still answers"), "{why}");
        // Nobody answers: cut off, not alone.
        let why = not_alone(&p, |_, _| false).unwrap();
        assert!(why.contains("cut off"), "{why}");
        // A worker that answers only on etcd's port doesn't count.
        assert!(not_alone(&p, |a, port| a == "10.10.0.4" && port == 2380).is_some());
        // Not knowing the others is not being alone.
        assert!(
            not_alone(&[], |_, _| true)
                .unwrap()
                .contains("no other controller")
        );
    }

    #[test]
    fn a_reset_takes_its_own_data_then_a_snapshot_on_disk_then_the_bucket() {
        let mut kept = Kept {
            newest: "etcd-snapshot-cp-2-1720000000.zip".into(),
            ..Kept::default()
        };
        assert_eq!(
            restore_from(true, Some("/s/a".into()), &kept),
            Some(Restore::Own)
        );
        assert_eq!(
            restore_from(false, Some("/s/a".into()), &kept),
            Some(Restore::File("/s/a".into()))
        );
        // A name without the bucket to find it in is nothing.
        assert_eq!(restore_from(false, None, &kept), None);
        kept.s3.insert("etcd-s3-bucket".into(), "core-etcd".into());
        assert_eq!(
            restore_from(false, None, &kept),
            Some(Restore::Bucket(kept.newest.clone()))
        );
    }

    #[test]
    fn a_reset_controller_forgets_the_one_it_joined() {
        let mut settings = kube::Settings {
            enabled: true,
            server: "https://5.222.35.5:6443".into(),
            token: "secret".into(),
            ..kube::Settings::default()
        };
        assert_eq!(without_server(&mut settings), "https://5.222.35.5:6443");
        let yaml = kube::k3s_config(&settings, &crate::config::Config::default()).unwrap();
        assert!(!yaml.contains("server:"), "{yaml}");
        // The token stays: the cluster's own, which the snapshot is under.
        assert!(yaml.contains("token: secret"), "{yaml}");
        let back = kube::Settings::parse(&settings.encode().unwrap()).unwrap();
        assert!(back.server.is_empty());
        assert_eq!(without_server(&mut settings), "");
    }

    #[test]
    fn a_reset_from_the_bucket_says_where_it_is() {
        let mut kept = Kept::default();
        kept.s3.insert("etcd-s3-bucket".into(), "core-etcd".into());
        kept.s3
            .insert("etcd-s3-endpoint".into(), "bvuhe.upcloudobjects.com".into());
        assert_eq!(
            reset_args(&Restore::Own, &kept),
            ["server", "--cluster-reset"]
        );
        assert_eq!(
            reset_args(&Restore::File("/s/a".into()), &kept),
            [
                "server",
                "--cluster-reset",
                "--cluster-reset-restore-path=/s/a"
            ]
        );
        assert_eq!(
            reset_args(&Restore::Bucket("snap-1".into()), &kept),
            [
                "server",
                "--cluster-reset",
                "--etcd-s3",
                "--etcd-s3-bucket=core-etcd",
                "--etcd-s3-endpoint=bvuhe.upcloudobjects.com",
                "--cluster-reset-restore-path=snap-1"
            ]
        );
    }

    #[test]
    fn the_newest_snapshot_is_the_newest_ready_one_in_the_bucket() {
        let file = |name: &str, at: &str, s3: bool, ready: bool| {
            json!({
                "spec": {"snapshotName": name, "s3": if s3 { json!({"bucket": "b"}) } else { Value::Null }},
                "status": {"creationTime": at, "readyToUse": ready},
            })
        };
        let files = json!({"items": [
            file("a", "2026-01-01T01:00:00Z", true, true),
            file("b", "2026-01-01T03:00:00Z", false, true),
            file("c", "2026-01-01T02:00:00Z", true, true),
            file("d", "2026-01-01T04:00:00Z", true, false),
        ]});
        assert_eq!(newest_snapshot(&files).as_deref(), Some("c"));
        assert_eq!(newest_snapshot(&json!({"items": []})), None);
    }

    #[test]
    fn the_buckets_settings_come_from_the_secret() {
        let secret = json!({"data": {
            "etcd-s3-bucket": "Y29yZS1ldGNk",
            "etcd-s3-region": "ZXVyb3BlLTE=",
            "other": "eA==",
        }});
        let s3 = s3_settings(&secret);
        assert_eq!(s3.len(), 2);
        assert_eq!(s3["etcd-s3-bucket"], "core-etcd");
        assert_eq!(s3["etcd-s3-region"], "europe-1");
    }
}
