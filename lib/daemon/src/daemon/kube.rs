// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Kubernetes, as a daemon module: the host as a k3s server (controller)
//! or agent (worker).
//!
//! The module reads [`crate::kube::SETTINGS_PATH`] (written by `uz kube`,
//! or by the callhome module for a host enrolled to run a single-node
//! cluster)
//! and, while it says the host is a node, renders k3s's config,
//! downloads and installs k3s with its official installer when it isn't
//! there (or isn't the version asked for), and keeps `k3s.service` (or
//! `k3s-agent.service` on a worker) enabled and running - restarting it when its config changes. Turned
//! off, it stops k3s and leaves its data, or uninstalls it entirely when
//! asked to purge.
//!
//! k3s runs as its own unit, not as a child of the daemon: restarting or
//! upgrading the daemon never takes the cluster down, so stopping the
//! daemon leaves k3s alone.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use crate::callhome;
use crate::config::{self, Config};
use crate::daemon::{Module, host, quorum};
use crate::error::{Context, Result};
use crate::kube::{self, Settings};

/// Where the installer puts k3s and its helper scripts.
pub(super) const K3S_BIN: &str = "/usr/local/bin/k3s";
const KILLALL: &str = "/usr/local/bin/k3s-killall.sh";

/// The kubelet's kubeconfig, on a controller and a worker alike: it may
/// change the node's own Node object and nothing else's.
pub(super) const KUBELET_KUBECONFIG: &str = "/var/lib/rancher/k3s/agent/kubelet.kubeconfig";

/// kube-proxy's kubeconfig, on every node: it may read the Nodes and
/// Services and change nothing. The kubelet's may only read its own Node
/// (Kubernetes 1.33 and later), so the cluster's nodes are read with this.
pub(super) const KUBEPROXY_KUBECONFIG: &str = "/var/lib/rancher/k3s/agent/kubeproxy.kubeconfig";

/// How the installer sets k3s up for one role: its unit and the script
/// that removes it again.
struct Role {
    exec: &'static str,
    unit: &'static str,
    unit_path: &'static str,
    uninstall: &'static str,
}

const SERVER: Role = Role {
    exec: "server",
    unit: "k3s",
    unit_path: "/etc/systemd/system/k3s.service",
    uninstall: "/usr/local/bin/k3s-uninstall.sh",
};

const AGENT: Role = Role {
    exec: "agent",
    unit: "k3s-agent",
    unit_path: "/etc/systemd/system/k3s-agent.service",
    uninstall: "/usr/local/bin/k3s-agent-uninstall.sh",
};

impl Role {
    fn of(settings: &Settings) -> (&'static Role, &'static Role) {
        if settings.agent {
            (&AGENT, &SERVER)
        } else {
            (&SERVER, &AGENT)
        }
    }

    fn installed(&self) -> bool {
        Path::new(self.unit_path).exists()
    }

    fn active(&self) -> bool {
        systemctl_ok(&["is-active", "--quiet", self.unit])
    }

    fn enabled(&self) -> bool {
        systemctl_ok(&["is-enabled", "--quiet", self.unit])
    }
}

/// The official k3s installer.
const INSTALLER_URL: &str = "https://get.k3s.io";

#[derive(Default)]
pub struct Kube {
    /// The settings and mesh config as they were when the module last
    /// converged; `None` while it hasn't, so every tick tries again.
    converged: Option<Stamp>,
    /// What the node is still to say of itself, until k3s answers and it
    /// does: whether its SSH takes the internet
    /// ([`kube::SSH_FROM_ANNOTATION`]) and, on a controller, its API
    /// ([`kube::API_FROM_ANNOTATION`]).
    to_note: Vec<(&'static str, String)>,
    /// Whether waiting for k3s to note it was logged already.
    waiting: bool,
    /// The node's name, once its settings are read.
    node: String,
    /// Whether the host is a controller, which places the servers that
    /// joined ([`admit`]).
    controller: bool,
    /// The settings last read, for what a controller keeps for the next
    /// one ([`keep_join`]).
    settings: Settings,
    /// When a controller last kept what a new controller joins with;
    /// `None` until it has, or since its settings changed.
    kept: Option<Instant>,
    /// What keeping it last said went wrong, to say it once.
    keep_failed: Option<String>,
    /// The host secret a controller that calls home last kept for the
    /// nodes made after it ([`keep_callhome`]); `None` for none kept.
    kept_callhome: Option<Option<String>>,
    /// On a controller with etcd: the watch on its quorum, which resets
    /// the cluster when this is the only controller left (#104).
    quorum: quorum::Watch,
    /// When a controller last put the zones' policy on the cluster
    /// ([`guard_controllers`]); `None` until it has.
    zones_kept: Option<Instant>,
    /// When a controller last found its node tainted into the
    /// controllers' zone; `None` while it isn't.
    tainted: Option<Instant>,
    /// What tainting it last waited for, to say it once.
    taint_wait: Option<String>,
}

/// How often a controller writes again what a new controller joins with,
/// so a Secret deleted or a key gone comes back.
pub(super) const KEEP_EVERY: Duration = Duration::from_secs(600);

impl Module for Kube {
    fn name(&self) -> &'static str {
        "kube"
    }

    fn reconcile(&mut self, force: bool) -> Result<()> {
        // k3s is stopped and its data reset meanwhile: nothing starts it.
        if self.quorum.resetting() {
            return Ok(());
        }
        let stamp = Stamp::now();
        if force || self.converged.as_ref() != Some(&stamp) {
            self.converged = None;
            self.to_note.clear();

            let settings = Settings::load(kube::SETTINGS_PATH)?;
            self.node = node_name(&settings);
            self.controller = settings.enabled && !settings.agent;
            self.settings = settings.clone();
            self.kept = None;
            if settings.enabled {
                run(&settings)?;
                // A firewall that is off, or can't be read, locks
                // nothing: say open rather than claim what isn't so.
                let firewall = crate::firewall::Settings::load(crate::firewall::SETTINGS_PATH).ok();
                let firewall_on = firewall.as_ref().is_some_and(|f| f.enabled);
                self.to_note.push((
                    kube::SSH_FROM_ANNOTATION,
                    kube::ssh_state(firewall.as_ref()).into(),
                ));
                if !settings.agent {
                    self.to_note.push((
                        kube::API_FROM_ANNOTATION,
                        kube::api_state(&settings, firewall_on).into(),
                    ));
                }
                if settings.runs_etcd() {
                    self.to_note.push((quorum::ANNOTATION, "on".into()));
                }
                // What it answers on, so a Floating IP only goes where it's
                // heard (#112).
                let floating = crate::address::Settings::load(crate::address::SETTINGS_PATH)
                    .map(|a| a.floating_ips.join(","))
                    .unwrap_or_default();
                self.to_note.push((kube::FLOATING_IPS_ANNOTATION, floating));
                self.to_note
                    .push((kube::UZCODED_ANNOTATION, kube::uzcoded_running()));
                self.waiting = false;
            } else {
                off(&settings, force)?;
            }
            self.converged = Some(stamp);
        }
        if !self.to_note.is_empty() {
            let said = said(&self.to_note);
            match note(&self.node, &self.to_note) {
                Ok(node) => {
                    eprintln!("kube: node {node} says {said}");
                    self.to_note.clear();
                }
                Err(e) if !self.waiting => {
                    eprintln!("kube: noting {said} once k3s answers ({e})");
                    self.waiting = true;
                }
                Err(_) => {}
            }
        }
        if self.controller && self.settings.runs_etcd() {
            self.quorum.look(&self.node);
            if self.quorum.resetting() {
                return Ok(());
            }
        }
        if self.controller && SERVER.active() {
            admit()?;
            // A registration that came or went is kept right away.
            let calling = callhome::State::load(callhome::STATE_PATH)
                .ok()
                .flatten()
                .map(|s| s.secret);
            if self.kept_callhome.as_ref().is_some_and(|k| *k != calling) {
                self.kept = None;
            }
            if self.kept.is_none_or(|at| at.elapsed() > KEEP_EVERY) {
                match keep_join(&self.settings, &self.node) {
                    Ok(kept) => {
                        if kept && self.kept.is_none() {
                            eprintln!(
                                "kube: keeping how a new controller joins in {}/{}",
                                kube::AUTOSCALER_NAMESPACE,
                                kube::CONTROLLER_JOIN
                            );
                        }
                        self.kept = Some(Instant::now());
                        self.keep_failed = None;
                        if kept {
                            match keep_callhome(&self.node) {
                                Ok(secret) => {
                                    if secret.is_some()
                                        && self.kept_callhome.as_ref() != Some(&secret)
                                    {
                                        eprintln!(
                                            "kube: the nodes made from now on call home too \
                                             ({}/{})",
                                            kube::AUTOSCALER_NAMESPACE,
                                            kube::CALLHOME
                                        );
                                    }
                                    self.kept_callhome = Some(secret);
                                }
                                Err(e) => {
                                    self.kept = None;
                                    let e = format!("calling home: {e}");
                                    if self.keep_failed.as_ref() != Some(&e) {
                                        eprintln!(
                                            "kube: can't keep how a new node calls home yet ({e})"
                                        );
                                    }
                                    self.keep_failed = Some(e);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let e = e.to_string();
                        if self.keep_failed.as_ref() != Some(&e) {
                            eprintln!("kube: can't keep how a new controller joins yet ({e})");
                        }
                        self.keep_failed = Some(e);
                    }
                }
            }
            self.guard_controllers();
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        // k3s is its own unit and outlives the daemon on purpose.
        Ok(())
    }
}

impl Kube {
    /// On a controller (#151): keep the zones' admission policy on the
    /// cluster ([`kube::zones_policy`]; a hardened one has it from k3s's
    /// manifests), which lets only the namespaces labelled for it tolerate
    /// the controllers' taint, and taint this controller into its zone
    /// ([`kube::controller_taint_step`]) once that's safe, one controller
    /// at a time. Each wait is said once; nothing here fails the module.
    fn guard_controllers(&mut self) {
        let admin = |args: &[&str]| kubectl(kube::KUBECONFIG_PATH, args);
        if !self.settings.hardened && self.zones_kept.is_none_or(|at| at.elapsed() > KEEP_EVERY) {
            let policy = kube::zones_policy();
            match kubectl_input(kube::KUBECONFIG_PATH, &["apply", "-f", "-"], &policy) {
                Ok(_) => self.zones_kept = Some(Instant::now()),
                Err(e) => {
                    self.say_wait(format!("can't put the zones' policy on the cluster ({e})"))
                }
            }
        }
        if self.tainted.is_some_and(|at| at.elapsed() < KEEP_EVERY) {
            return;
        }
        let read = |args: &[&str]| -> Result<serde_json::Value> {
            serde_json::from_str(&admin(args)?).ctx("parse kubectl's answer")
        };
        let field = format!("spec.nodeName={}", self.node);
        let step = read(&["get", "nodes", "-o", "json"]).and_then(|nodes| {
            let pods = read(&[
                "get",
                "pods",
                "-A",
                "--field-selector",
                &field,
                "-o",
                "json",
            ])?;
            Ok(kube::controller_taint_step(
                &nodes,
                &pods,
                &self.node,
                now(),
            ))
        });
        match step {
            Ok(kube::ControllerTaint::Tainted) => {
                self.tainted = Some(Instant::now());
                self.taint_wait = None;
            }
            Ok(kube::ControllerTaint::Wait(why)) => {
                self.tainted = None;
                self.say_wait(format!("keeping {} untainted for now: {why}", self.node));
            }
            Ok(kube::ControllerTaint::Taint) => {
                self.tainted = None;
                let taint = kube::controller_zone_taint();
                let at = format!("{}={}", kube::TAINTED_AT_ANNOTATION, now());
                let done = admin(&["annotate", "--overwrite", "node", &self.node, &at])
                    .and_then(|_| admin(&["taint", "node", &self.node, &taint, "--overwrite"]));
                match done {
                    Ok(_) => {
                        eprintln!(
                            "kube: tainted {} {taint}: only the control plane and what reads \
                             every Secret runs here now",
                            self.node
                        );
                        self.tainted = Some(Instant::now());
                        self.taint_wait = None;
                    }
                    Err(e) => self.say_wait(format!("can't taint {} yet ({e})", self.node)),
                }
            }
            Err(e) => self.say_wait(format!(
                "can't read the cluster to taint {} ({e})",
                self.node
            )),
        }
    }

    fn say_wait(&mut self, why: String) {
        if self.taint_wait.as_ref() != Some(&why) {
            eprintln!("kube: {why}");
        }
        self.taint_wait = Some(why);
    }
}

/// Make the host the node `settings` describes.
fn run(settings: &Settings) -> Result<()> {
    let (role, other) = Role::of(settings);
    if other.installed() {
        bail!(
            "k3s is set up here as a {}, not a {}; `uz kube disable HOST --purge` first",
            other.exec,
            role.exec
        );
    }
    let cfg = Config::load(config::DEFAULT_PATH)?;
    let body = kube::k3s_config(settings, &cfg)?;
    host::ensure_dir("/etc/rancher/k3s", 0o755)?;
    let mut restart = false;
    if settings.hardened {
        restart |= harden(settings)?;
    }
    if !settings.agent {
        oidc(settings)?;
    }
    restart |= host::put(kube::K3S_CONFIG_PATH, body.as_bytes(), 0o600)?;
    restart |= memory(settings, role)?;

    if let Some(why) = needs_install(settings, role) {
        eprintln!("kube: {why}; installing k3s");
        install(settings, role)?;
        restart = true;
    }

    let action = if restart {
        "restart"
    } else if !role.active() {
        "start"
    } else {
        eprintln!("kube: k3s {} running", role.exec);
        return Ok(());
    };
    host::systemctl(&["enable", "--quiet", role.unit])?;
    // k3s only reports ready once it has its datastore, which for a
    // controller joining others can take a while: don't wait for it here,
    // or the daemon (and whoever asked it to reload) waits with it.
    host::systemctl(&["--no-block", action, role.unit])?;
    eprintln!(
        "kube: k3s {} {}{}",
        role.exec,
        if action == "restart" {
            "(re)starting"
        } else {
            "starting"
        },
        place(settings)
    );
    Ok(())
}

/// Put in place what a hardened node needs besides k3s's config (see
/// [`Settings::hardened`]): the kernel settings its kubelet insists on,
/// and on a controller the Pod Security and audit configs the API server
/// reads and the manifest k3s applies to the cluster. Reports whether k3s
/// has to restart for it.
fn harden(settings: &Settings) -> Result<bool> {
    let mut restart = false;
    if host::put(kube::SYSCTL_PATH, kube::SYSCTLS.as_bytes(), 0o644)? {
        let status = Command::new("sysctl")
            .args(["-q", "-p", kube::SYSCTL_PATH])
            .status()
            .ctx("run sysctl")?;
        if !status.success() {
            bail!("sysctl -p {} failed ({status})", kube::SYSCTL_PATH);
        }
        restart = true;
    }
    if settings.agent {
        return Ok(restart);
    }
    restart |= host::put(kube::PSA_PATH, kube::PSA.as_bytes(), 0o600)?;
    restart |= host::put(
        kube::AUDIT_POLICY_PATH,
        kube::AUDIT_POLICY.as_bytes(),
        0o600,
    )?;
    // k3s makes these itself, but the API server wants the log directory
    // before it starts, and the manifest goes in before k3s's first start.
    host::ensure_dir(kube::SERVER_DIR, 0o700)?;
    host::ensure_dir(kube::AUDIT_LOG_DIR, 0o700)?;
    host::ensure_dir(kube::MANIFESTS_DIR, 0o700)?;
    // k3s picks a changed manifest up by itself.
    host::put(
        kube::HARDENING_MANIFEST_PATH,
        kube::hardening_manifest().as_bytes(),
        0o600,
    )?;
    Ok(restart)
}

/// On a controller, put in place whose tokens the API server takes
/// ([`Settings::oidc`]): its authentication config, which it reads again
/// by itself when it changes (k3s's config only names it, so only turning
/// it on or off restarts k3s), and the admins' ClusterRoleBinding, which
/// k3s applies. Without oidc both go; the binding stays in the cluster,
/// naming users nothing authenticates any more.
fn oidc(settings: &Settings) -> Result<()> {
    let Some(oidc) = &settings.oidc else {
        for path in [kube::AUTHN_CONFIG_PATH, kube::ADMINS_MANIFEST_PATH] {
            match fs::remove_file(path) {
                Ok(()) => eprintln!("kube: removed {path}; the API takes no OpenID Connect tokens"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => bail!("remove {path}: {e}"),
            }
        }
        return Ok(());
    };
    let signer = crate::signer::Local::load();
    let config = oidc.authentication_config(signer.as_ref());
    if host::put(kube::AUTHN_CONFIG_PATH, config.as_bytes(), 0o600)? {
        eprintln!(
            "kube: the API takes ID tokens from {} for {} (cluster-admin)",
            oidc.issuers(signer.as_ref()),
            oidc.admins.join(", ")
        );
    }
    host::ensure_dir(kube::SERVER_DIR, 0o700)?;
    host::ensure_dir(kube::MANIFESTS_DIR, 0o700)?;
    host::put(
        kube::ADMINS_MANIFEST_PATH,
        oidc.admins_manifest().as_bytes(),
        0o600,
    )?;
    Ok(())
}

/// Keep k3s's Go heap under the share of the host's memory the settings
/// say ([`kube::gomemlimit`], #252): a drop-in on its unit setting
/// `GOMEMLIMIT`, taken out when there's no limit. Reports whether k3s has
/// to restart for it.
fn memory(settings: &Settings, role: &Role) -> Result<bool> {
    let meminfo = fs::read_to_string("/proc/meminfo").ctx("read /proc/meminfo")?;
    let total = kube::mem_total(&meminfo).ok_or_else(|| err!("no MemTotal in /proc/meminfo"))?;
    let path = kube::memory_drop_in(role.unit_path);
    let changed = match kube::gomemlimit(settings, total)? {
        Some(limit) => {
            host::ensure_dir(&format!("{}.d", role.unit_path), 0o755)?;
            let changed = host::put(&path, kube::memory_drop_in_body(&limit).as_bytes(), 0o644)?;
            if changed {
                eprintln!(
                    "kube: k3s {} keeps its Go heap under GOMEMLIMIT={limit} (of {} MiB)",
                    role.exec,
                    total >> 20
                );
            }
            changed
        }
        None => match fs::remove_file(&path) {
            Ok(()) => {
                eprintln!("kube: k3s {} runs without a memory limit", role.exec);
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => bail!("remove {path}: {e}"),
        },
    };
    if changed {
        host::systemctl(&["daemon-reload"])?;
    }
    Ok(changed)
}

/// Put the annotations `notes` on this host's node; its name, as k3s
/// names it, on success. With the kubelet's own credentials, which a
/// worker has too and which may change its own Node and no other.
pub(super) fn note(node: &str, notes: &[(&str, String)]) -> Result<String> {
    let mut args = vec!["annotate".to_string(), "--overwrite".into(), "node".into()];
    args.push(node.to_string());
    args.extend(notes.iter().map(|(key, state)| format!("{key}={state}")));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    kubectl(KUBELET_KUBECONFIG, &args)?;
    Ok(node.to_string())
}

/// The name this host's node has: the one its settings give it, else
/// the hostname, as k3s names it.
pub(super) fn node_name(settings: &Settings) -> String {
    if !settings.node_name.is_empty() {
        return settings.node_name.clone();
    }
    fs::read_to_string("/proc/sys/kernel/hostname")
        .unwrap_or_default()
        .trim()
        .to_lowercase()
}

/// `k3s kubectl` with `kubeconfig`: its output, or what it said went
/// wrong.
pub(super) fn kubectl(kubeconfig: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(K3S_BIN)
        .args([
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--request-timeout=15s",
        ])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .ctx("run k3s kubectl")?;
    if !out.status.success() {
        bail!(
            "k3s kubectl {}: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `k3s kubectl` with `kubeconfig`, `input` on its stdin.
pub(super) fn kubectl_input(kubeconfig: &str, args: &[&str], input: &str) -> Result<String> {
    use std::io::Write;
    let mut child = Command::new(K3S_BIN)
        .args([
            "kubectl",
            "--kubeconfig",
            kubeconfig,
            "--request-timeout=15s",
        ])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ctx("run k3s kubectl")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .ctx("write to k3s kubectl")?;
    }
    let out = child.wait_with_output().ctx("run k3s kubectl")?;
    if !out.status.success() {
        bail!(
            "k3s kubectl {}: {}",
            args.first().copied().unwrap_or_default(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// On a controller of a cluster with the autoscaler: keep what a new
/// controller joins with (#101) under this node's name in
/// [`kube::CONTROLLER_JOIN`] (server-side apply, each controller owning its
/// own key), and drop the keys of nodes that are no controllers any more.
/// Whether there was an autoscaler to keep it for.
fn keep_join(settings: &Settings, node: &str) -> Result<bool> {
    use base64::Engine as _;
    let admin = |args: &[&str]| kubectl(kube::KUBECONFIG_PATH, args);
    let ns = kube::AUTOSCALER_NAMESPACE;
    let there = admin(&["get", "namespace", ns, "--ignore-not-found", "-o", "name"])?;
    if there.trim().is_empty() {
        return Ok(false);
    }
    let token = fs::read_to_string(kube::TOKEN_PATH)
        .ok()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| settings.token.clone());
    if token.trim().is_empty() {
        bail!("no server token in {} yet", kube::TOKEN_PATH);
    }
    let nodes: serde_json::Value =
        serde_json::from_str(&admin(&["get", "nodes", "-o", "json"])?).ctx("parse the nodes")?;
    let join = kube::ControllerJoin::of(settings, &token, &nodes);
    let value = serde_json::to_vec(&join).ctx("encode the join settings")?;
    let secret = serde_json::json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": {"name": kube::CONTROLLER_JOIN, "namespace": ns},
        "data": {node: base64::engine::general_purpose::STANDARD.encode(value)},
    });
    let manager = format!("--field-manager=uzcoded-{node}");
    kubectl_input(
        kube::KUBECONFIG_PATH,
        &[
            "apply",
            "--server-side",
            "--force-conflicts",
            &manager,
            "-f",
            "-",
        ],
        &secret.to_string(),
    )?;
    let controllers: Vec<&str> = nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|n| n["metadata"]["labels"][kube::CONTROL_PLANE_LABEL] == "true")
        .filter_map(|n| n["metadata"]["name"].as_str())
        .collect();
    let have: serde_json::Value = serde_json::from_str(&admin(&[
        "-n",
        ns,
        "get",
        "secret",
        kube::CONTROLLER_JOIN,
        "-o",
        "json",
    ])?)
    .ctx("parse the join settings")?;
    for key in have["data"]
        .as_object()
        .into_iter()
        .flat_map(|d| d.keys())
        .filter(|k| !controllers.contains(&k.as_str()))
    {
        let patch = serde_json::json!([{"op": "remove", "path": format!("/data/{key}")}]);
        admin(&[
            "-n",
            ns,
            "patch",
            "secret",
            kube::CONTROLLER_JOIN,
            "--type=json",
            "-p",
            &patch.to_string(),
        ])?;
        eprintln!("kube: {key} is no controller any more; its join settings dropped");
    }
    Ok(true)
}

/// On a controller of a cluster with the autoscaler: keep where this host
/// calls home and its secret under its node's name in [`kube::CALLHOME`],
/// so a node made from now on is enrolled with uzcode.ai too (#139); take
/// its key out once it doesn't call home, and drop those of nodes that
/// are no controllers any more. The secret kept, if any.
fn keep_callhome(node: &str) -> Result<Option<String>> {
    use base64::Engine as _;
    let admin = |args: &[&str]| kubectl(kube::KUBECONFIG_PATH, args);
    let ns = kube::AUTOSCALER_NAMESPACE;
    let state = callhome::State::load(callhome::STATE_PATH)?;
    if let Some(state) = &state {
        let enroller = kube::Enroller {
            endpoint: state.endpoint.clone(),
            secret: state.secret.clone(),
        };
        let value = serde_json::to_vec(&enroller).ctx("encode the enroller")?;
        let secret = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "type": "Opaque",
            "metadata": {"name": kube::CALLHOME, "namespace": ns},
            "data": {node: base64::engine::general_purpose::STANDARD.encode(value)},
        });
        let manager = format!("--field-manager=uzcoded-{node}");
        kubectl_input(
            kube::KUBECONFIG_PATH,
            &[
                "apply",
                "--server-side",
                "--force-conflicts",
                &manager,
                "-f",
                "-",
            ],
            &secret.to_string(),
        )?;
    }
    let have = admin(&[
        "-n",
        ns,
        "get",
        "secret",
        kube::CALLHOME,
        "--ignore-not-found",
        "-o",
        "json",
    ])?;
    if have.trim().is_empty() {
        return Ok(None);
    }
    let have: serde_json::Value = serde_json::from_str(&have).ctx("parse the enrollers")?;
    let nodes: serde_json::Value =
        serde_json::from_str(&admin(&["get", "nodes", "-o", "json"])?).ctx("parse the nodes")?;
    let controllers: Vec<&str> = nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|n| n["metadata"]["labels"][kube::CONTROL_PLANE_LABEL] == "true")
        .filter_map(|n| n["metadata"]["name"].as_str())
        .collect();
    for key in have["data"].as_object().into_iter().flat_map(|d| d.keys()) {
        let mine = key == node;
        if (mine && state.is_some()) || (!mine && controllers.contains(&key.as_str())) {
            continue;
        }
        let patch = serde_json::json!([{"op": "remove", "path": format!("/data/{key}")}]);
        admin(&[
            "-n",
            ns,
            "patch",
            "secret",
            kube::CALLHOME,
            "--type=json",
            "-p",
            &patch.to_string(),
        ])?;
        eprintln!(
            "kube: {key} {}; nodes aren't enrolled with its secret any more",
            if mine {
                "doesn't call home"
            } else {
                "is no controller any more"
            }
        );
    }
    Ok(state.map(|s| s.secret))
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// The join records on a controller (the admin's kubeconfig reads
/// kube-system's Secrets); none elsewhere.
fn join_records() -> Result<Vec<kube::JoinRecord>> {
    if !Path::new(kube::KUBECONFIG_PATH).exists() {
        return Ok(Vec::new());
    }
    let label = kube::JOIN_LABEL;
    let out = kubectl(
        kube::KUBECONFIG_PATH,
        &[
            "-n",
            "kube-system",
            "get",
            "secrets",
            "-l",
            label,
            "-o",
            "json",
        ],
    )?;
    let secrets = serde_json::from_str(&out).ctx("parse the join records")?;
    Ok(kube::join_records(&secrets))
}

/// The cluster's nodes as this node sees them (#92), read with
/// kube-proxy's credentials, which may list the Nodes; on a controller, with
/// the servers on their way in ([`kube::JoinRecord`]) too. `None` while
/// the host is no node, or k3s doesn't answer.
pub fn live_members(settings: &Settings) -> Option<kube::Members> {
    if !settings.enabled || !Path::new(KUBEPROXY_KUBECONFIG).exists() {
        return None;
    }
    let out = kubectl(KUBEPROXY_KUBECONFIG, &["get", "nodes", "-o", "json"]).ok()?;
    let nodes = serde_json::from_str(&out).ok()?;
    let joins = if settings.agent {
        Vec::new()
    } else {
        join_records().unwrap_or_default()
    };
    Some(kube::members(&nodes, &joins, &node_name(settings), now()))
}

/// The ports the cluster publishes ([`kube::published_ports`]) and the
/// edge's staff port ([`kube::staff_of`]), read with kube-proxy's
/// credentials, which may list Services; `None` when this is no node or
/// k3s doesn't answer.
pub fn live_published(settings: &Settings) -> Option<(Vec<String>, Option<kube::Staff>)> {
    if !settings.enabled || !Path::new(KUBEPROXY_KUBECONFIG).exists() {
        return None;
    }
    let out = kubectl(
        KUBEPROXY_KUBECONFIG,
        &["get", "services", "-A", "-o", "json"],
    )
    .ok()?;
    let services = serde_json::from_str(&out).ok()?;
    Some((kube::published_ports(&services), kube::staff_of(&services)))
}

/// On a controller: put each server that joined in its zone, as `uz kube
/// enable --zone` does (the zone label is the admin's, ServiceLB answers
/// on the ingress nodes alone), then delete its join record, which is
/// its token, so nobody joins with it again. Records nobody used in time
/// go too. Every controller does it; whichever is first wins, the rest
/// find nothing to do.
fn admit() -> Result<()> {
    let records = join_records()?;
    if records.is_empty() {
        return Ok(());
    }
    let out = kubectl(kube::KUBECONFIG_PATH, &["get", "nodes", "-o", "json"])?;
    let nodes = serde_json::from_str(&out).ctx("parse the nodes")?;
    let admin = |args: &[&str]| kubectl(kube::KUBECONFIG_PATH, args);
    for step in kube::admissions(&records, &nodes, now()) {
        match step {
            kube::Admit::Place { node, zone, secret } => {
                if !zone.is_empty() {
                    let label = format!("{}={zone}", kube::ZONE_LABEL);
                    admin(&["label", "node", &node, &label, "--overwrite"])?;
                }
                if zone == kube::ZONE_INGRESS {
                    let lb = format!("{}=true", kube::ENABLE_LB_LABEL);
                    admin(&["label", "node", &node, &lb, "--overwrite"])?;
                }
                admin(&[
                    "-n",
                    "kube-system",
                    "delete",
                    "secret",
                    &secret,
                    "--ignore-not-found",
                ])?;
                let zone = if zone.is_empty() {
                    "no zone".into()
                } else {
                    format!("zone {zone}")
                };
                eprintln!("kube: node {node} joined; in {zone}, its join token deleted");
            }
            kube::Admit::Expire { node, secret } => {
                admin(&[
                    "-n",
                    "kube-system",
                    "delete",
                    "secret",
                    &secret,
                    "--ignore-not-found",
                ])?;
                eprintln!("kube: {node} didn't join in time; its join token deleted");
            }
        }
    }
    Ok(())
}

/// What `notes` say, for the log: "its SSH is locked, its API is open".
fn said(notes: &[(&str, String)]) -> String {
    notes
        .iter()
        .map(|(key, state)| {
            let what = match *key {
                kube::API_FROM_ANNOTATION => "API",
                quorum::ANNOTATION => "quorum recovery",
                kube::FLOATING_IPS_ANNOTATION if state.is_empty() => {
                    return "it answers on no Floating IP".to_string();
                }
                kube::FLOATING_IPS_ANNOTATION => {
                    return format!("it answers on {}", state.replace(',', ", "));
                }
                kube::UZCODED_ANNOTATION => return format!("it runs uzcoded {state}"),
                _ => "SSH",
            };
            format!("its {what} is {state}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// How the node fits in its cluster, for the log.
fn place(settings: &Settings) -> String {
    if settings.cluster_init {
        " (first of an HA control plane)".into()
    } else if !settings.server.is_empty() {
        format!(" (joining {})", settings.server)
    } else {
        String::new()
    }
}

/// Stop k3s, and remove it entirely when the settings say purge. Nothing
/// to do on a host that never had it.
fn off(settings: &Settings, force: bool) -> Result<()> {
    // Whichever role k3s was installed as: purging wipes the settings'
    // role along with everything else.
    let Some(role) = [&SERVER, &AGENT].into_iter().find(|r| r.installed()) else {
        if force && Path::new(kube::SETTINGS_PATH).exists() {
            eprintln!("kube: off");
        }
        return Ok(());
    };
    if settings.purge {
        if Path::new(role.uninstall).exists() {
            sh(role.uninstall, &[])?;
        }
        let _ = fs::remove_file(kube::K3S_CONFIG_PATH);
        for unit in [SERVER.unit_path, AGENT.unit_path] {
            let _ = fs::remove_file(kube::memory_drop_in(unit));
            let _ = fs::remove_dir(format!("{unit}.d"));
        }
        eprintln!("kube: k3s uninstalled");
        return Ok(());
    }
    if role.active() || role.enabled() {
        host::systemctl(&["disable", "--now", role.unit])?;
        // Stopping the unit leaves the pods' containers running; this is
        // what takes them down too.
        if Path::new(KILLALL).exists() {
            sh(KILLALL, &[])?;
        }
        eprintln!("kube: k3s stopped (its data is kept; `uz kube enable` brings it back)");
    }
    Ok(())
}

/// Why k3s has to be (re)installed, if it does.
fn needs_install(settings: &Settings, role: &Role) -> Option<String> {
    if !Path::new(K3S_BIN).exists() || !role.installed() {
        return Some("k3s is not installed".into());
    }
    if settings.version.is_empty() {
        return None;
    }
    match installed_version() {
        Some(v) if v == settings.version => None,
        Some(v) => Some(format!("k3s {v} is installed, {} wanted", settings.version)),
        None => Some("can't tell which k3s is installed".into()),
    }
}

/// The installed k3s version, from `k3s --version` ("k3s version
/// v1.31.4+k3s1 (a1b2c3d4)").
fn installed_version() -> Option<String> {
    let out = Command::new(K3S_BIN).arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .skip_while(|w| *w != "version")
        .nth(1)
        .map(str::to_string)
}

/// Download the official installer and run it as a server or agent
/// install. It puts the binary, kubectl/crictl links and the unit in
/// place; the config it reads is already written.
fn install(settings: &Settings, role: &Role) -> Result<()> {
    host::ensure_tools(&[("curl", "curl")])?;
    let dir = tempfile::Builder::new()
        .prefix("uzcoded-k3s-")
        .tempdir()
        .ctx("create a download directory")?;
    let script = dir.path().join("install.sh");

    let status = Command::new("curl")
        .args(["-sfL", "--retry", "3", "-o"])
        .arg(&script)
        .arg(INSTALLER_URL)
        .status()
        .ctx("run curl")?;
    if !status.success() {
        bail!("download {INSTALLER_URL} failed ({status})");
    }

    let mut cmd = Command::new("sh");
    cmd.arg(&script)
        .env("INSTALL_K3S_EXEC", role.exec)
        .env("INSTALL_K3S_SKIP_START", "true")
        .stdout(Stdio::null());
    if settings.version.is_empty() {
        cmd.env("INSTALL_K3S_CHANNEL", "stable");
    } else {
        cmd.env("INSTALL_K3S_VERSION", &settings.version);
    }
    let status = cmd.status().ctx("run the k3s installer")?;
    if !status.success() {
        bail!("the k3s installer failed ({status})");
    }
    eprintln!(
        "kube: installed k3s {}",
        installed_version().unwrap_or_default()
    );
    Ok(())
}

fn sh(script: &str, args: &[&str]) -> Result<()> {
    let status = Command::new("sh")
        .arg(script)
        .args(args)
        .stdout(Stdio::null())
        .status()
        .with_ctx(|| format!("run {script}"))?;
    if !status.success() {
        bail!("{script} failed ({status})");
    }
    Ok(())
}

fn systemctl_ok(args: &[&str]) -> bool {
    Command::new("systemctl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// When the files the module depends on last changed, plus whether k3s
/// is running - so a k3s someone stopped by hand is started again on the
/// next tick. The firewall's settings decide whether SSH and the API are
/// locked, which the node says.
#[derive(PartialEq, Eq)]
struct Stamp([Option<SystemTime>; 5], bool);

impl Stamp {
    fn now() -> Stamp {
        let mtime = |p: &str| fs::metadata(p).and_then(|m| m.modified()).ok();
        Stamp(
            [
                mtime(kube::SETTINGS_PATH),
                mtime(config::DEFAULT_PATH),
                mtime(crate::firewall::SETTINGS_PATH),
                mtime(crate::address::SETTINGS_PATH),
                // The signer up, or proven: whose tokens the API takes.
                mtime(crate::signer::LOCAL_PATH),
            ],
            SERVER.active() || AGENT.active(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_module_is_called_kube() {
        assert_eq!(Kube::default().name(), "kube");
    }

    #[test]
    fn a_founder_and_a_joiner_say_so_in_the_log() {
        let founder = Settings {
            cluster_init: true,
            ..Settings::default()
        };
        assert!(place(&founder).contains("first"));
        let joiner = Settings {
            server: "https://10.10.0.2:6443".into(),
            ..Settings::default()
        };
        assert!(place(&joiner).contains("joining https://10.10.0.2:6443"));
        assert_eq!(place(&Settings::default()), "");
    }

    #[test]
    fn the_log_says_what_the_node_notes() {
        let notes = [
            (kube::SSH_FROM_ANNOTATION, kube::API_LOCKED.to_string()),
            (kube::API_FROM_ANNOTATION, kube::API_OPEN.to_string()),
            (quorum::ANNOTATION, "on".to_string()),
            (
                kube::FLOATING_IPS_ANNOTATION,
                "203.0.113.9,203.0.113.10".to_string(),
            ),
        ];
        assert_eq!(
            said(&notes),
            "its SSH is locked, its API is open, its quorum recovery is on, it answers on \
             203.0.113.9, 203.0.113.10"
        );
        assert_eq!(
            said(&[(kube::FLOATING_IPS_ANNOTATION, String::new())]),
            "it answers on no Floating IP"
        );
        assert_eq!(
            said(&[(kube::UZCODED_ANNOTATION, "0.4.13 7af3e8127911".to_string())]),
            "it runs uzcoded 0.4.13 7af3e8127911"
        );
    }
}
