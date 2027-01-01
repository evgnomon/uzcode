// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The gVisor sandbox, as a daemon module (#30): `runsc` on every
//! Kubernetes node, as a containerd runtime of k3s's, so the pods that
//! take connections straight from the internet (Envoy, Stalwart, the DNS
//! server) run on a kernel of their own, and a bug in them lands there,
//! not in the host's.
//!
//! On a host where k3s runs, the module:
//!
//! * installs gVisor's release [`VERSION`], downloaded from Google's
//!   bucket and checked against the SHA-512 built in here ([`ARCHIVES`]),
//!   into a directory of its own ([`DIR`]`/<VERSION>`): `runsc`, its
//!   containerd shim and the helpers it runs from `gvisor-bin`. A new
//!   gVisor comes with a new uzcoded. An older release's directory goes
//!   once no shim runs from it any more;
//! * links the shim onto k3s's PATH ([`SHIM_LINK`]), the one thing that
//!   goes there. When k3s restarts, containerd takes the running pods back
//!   from their shims, and for a pod's containers (as opposed to its
//!   sandbox) it looks the shim up by its name on PATH, not at the
//!   `runtime_path` of the drop-in. Without it, it drops them ("binary not
//!   installed"), the kubelet sees them as exited (255, Unknown) and starts
//!   them again in the same sandbox, where the old ones still run (#232);
//! * stops the gVisor sandboxes containerd lost that way, whose pod is
//!   long gone, once they've been orphans for [`ORPHAN_GRACE`]
//!   ([`Sandbox::reap`]);
//! * writes the shim's configs ([`RUNSC_CONFIG`], [`HOSTNET_CONFIG`]):
//!   that `runsc`, its state under k3s's, and systemd's cgroups, as the
//!   kubelet uses;
//! * adds two runtimes to k3s's containerd with a drop-in ([`DROP_IN`], in
//!   the directory k3s's own config imports), and restarts k3s when it
//!   changes, which leaves the running pods alone (with the shim on PATH,
//!   those on gVisor too): [`HANDLER`], whose pods'
//!   network runs on gVisor's own stack (netstack), and [`HOSTNET_HANDLER`],
//!   whose pods' sockets are the host kernel's, in the pod's own network
//!   namespace. The second is for the pods `uz` reaches with `kubectl
//!   port-forward` (PowerDNS's API, Stalwart's JMAP, on the pod's
//!   loopback): containerd forwards into the pod's network namespace,
//!   which a netstack sandbox doesn't listen in. Their programs still run
//!   on gVisor's kernel. A third, [`WORKSPACE_HANDLER`], is for the
//!   workspaces (#234): netstack, and setuid binaries such as `sudo` take
//!   effect;
//! * once containerd has a runtime, labels its node with that runtime's
//!   label ([`RUNTIMES`]) `=true`, with the kubelet's credentials. The
//!   RuntimeClasses `uz kube sync` makes only schedule onto nodes with
//!   theirs, so a pod asking for one never lands where it isn't;
//! * on a controller, makes the workspaces' RuntimeClass
//!   ([`workspace_spec::RUNTIME_CLASS`]) where it's missing, before its node
//!   gets the labels: those have the relay put the workspaces on it, and a
//!   cluster set up from uzcode.ai never runs `uz kube sync` (#323). One
//!   that's there stays as it is.
//!
//! The platform is systrap: no `/dev/kvm` on cloud servers. Falco on the
//! host sees a sandbox's calls to the host's kernel, not those of the
//! programs inside it.
//!
//! When k3s no longer runs here, the drop-in goes; the files stay.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha512};

use crate::daemon::kube::{K3S_BIN, KEEP_EVERY, kubectl, kubectl_input, node_name};
use crate::daemon::{Module, host, runtime};
use crate::error::{Context, Result};
use crate::kube::{self, Settings};

/// The gVisor release installed on every node.
pub const VERSION: &str = "20261214.0";

/// Where its releases are, `<VERSION>/<arch>/gvisor.tar.zstd` under it.
const RELEASE_URL: &str = "https://storage.googleapis.com/gvisor/releases/release";

/// Each architecture's archive of [`VERSION`] and its SHA-512, from the
/// `.sha512` beside it.
const ARCHIVES: [(&str, &str); 2] = [
    (
        "x86_64",
        "0017f87e94d855d103158a2d506933ba9ea047010d3edeaba5c8e93a6813a18c5fdb0e9e6c98b9605d8e8377244a121a9937eb0aec4154b4fa6d3c3bef6c51fb",
    ),
    (
        "aarch64",
        "f0432ea1927fa0a5bddb76678280c3d442cd52df64d22d6f5d5c19ba7945ac9d94e79d3047c349949e1e9d5bbf445006f0e7706cde395f3998b37e6d483becf3",
    ),
];

/// Where each release goes, in a directory named after it.
pub const DIR: &str = "/usr/local/lib/uzcode/gvisor";
const CONFIG_DIR: &str = "/etc/uzcode/gvisor";
/// The shim's own config: which `runsc`, and its flags.
pub const RUNSC_CONFIG: &str = "/etc/uzcode/gvisor/runsc.toml";
/// The same for [`HOSTNET_HANDLER`], with the host's network.
pub const HOSTNET_CONFIG: &str = "/etc/uzcode/gvisor/runsc-hostnet.toml";
/// The same for [`WORKSPACE_HANDLER`].
pub const WORKSPACE_CONFIG: &str = "/etc/uzcode/gvisor/runsc-workspace.toml";
/// The shim's name, which containerd looks up on PATH when it takes a
/// pod's containers back after a restart.
const SHIM: &str = "containerd-shim-runsc-v1";
/// The shim of [`VERSION`], on k3s's PATH under [`SHIM`] (#232).
pub const SHIM_LINK: &str = "/usr/local/bin/containerd-shim-runsc-v1";
/// Where `runsc` keeps its containers' state (the shim config's `root`).
const RUNSC_ROOT: &str = "/run/k3s/containerd/runsc";
/// The containerd namespace of the CRI's containers, under [`RUNSC_ROOT`].
const CRI_NAMESPACE: &str = "k8s.io";
/// How long a shim whose pod sandbox containerd doesn't know has to stay
/// that way before it goes: a new pod's shim starts before the CRI lists
/// its sandbox.
const ORPHAN_GRACE: Duration = Duration::from_secs(600);
/// k3s's containerd config imports every file here.
const DROP_IN_DIR: &str = "/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d";
pub const DROP_IN: &str =
    "/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/uzcode-gvisor.toml";

/// The runtime's name in containerd, which a RuntimeClass names as its
/// handler: gVisor with its own network stack.
pub const HANDLER: &str = "runsc";
/// gVisor with the host kernel's network stack, in the pod's namespace.
pub const HOSTNET_HANDLER: &str = "runsc-hostnet";
/// gVisor for the workspaces (#234): its own network stack, as
/// [`HANDLER`], and a setuid binary takes effect on exec (`allow-suid`),
/// so `sudo` works in there. gVisor ignores the bit by default. Raising
/// a process's ids changes the credentials gVisor's kernel keeps for it,
/// not the Sentry's on the host; a container with no_new_privs
/// (`allowPrivilegeEscalation: false`) still can't. A runtime of its own,
/// not a flag on [`HANDLER`], so a node only gets the workspaces once its
/// uzcoded gives them sudo: the label says so.
pub const WORKSPACE_HANDLER: &str = "runsc-workspace";
/// Each runtime, its shim config, and the label of a node whose
/// containerd has it. The same names as `uz::kube::roles::sandbox`.
pub const RUNTIMES: [(&str, &str, &str); 3] = [
    (HANDLER, RUNSC_CONFIG, "uzcode.ai/gvisor"),
    (HOSTNET_HANDLER, HOSTNET_CONFIG, "uzcode.ai/gvisor-hostnet"),
    (
        WORKSPACE_HANDLER,
        WORKSPACE_CONFIG,
        "uzcode.ai/gvisor-workspace",
    ),
];

/// How long a failed download waits before the next: the archive is
/// about 65M.
const RETRY: Duration = Duration::from_secs(600);

#[derive(Default)]
pub struct Sandbox {
    /// Whether gVisor was in place as of the last reconcile.
    ready: bool,
    /// Whether its node carries the labels of [`RUNTIMES`], since the daemon started or
    /// k3s last restarted for the drop-in.
    labelled: bool,
    /// When a controller last saw the workspaces' RuntimeClass on the
    /// cluster ([`keep_class`]); `None` until it has.
    class_kept: Option<Instant>,
    /// Whether it made sure, since the daemon started, that the drop-in
    /// isn't left while k3s doesn't run.
    swept: bool,
    /// No download before this, after one failed.
    next_download: Option<Instant>,
    /// The shims whose pod sandbox containerd didn't know, by PID, with
    /// their sandbox and when that was first seen.
    orphans: HashMap<u32, (String, Instant)>,
}

impl Module for Sandbox {
    fn name(&self) -> &'static str {
        "sandbox"
    }

    fn reconcile(&mut self, _force: bool) -> Result<()> {
        let settings = Settings::load(kube::SETTINGS_PATH)?;
        if settings.enabled {
            self.keep(&settings)
        } else {
            self.retire()
        }
    }

    fn on(&self) -> bool {
        self.ready
    }

    fn stop(&mut self) -> Result<()> {
        // The runtime is containerd's; the pods on it keep running.
        Ok(())
    }
}

impl Sandbox {
    fn keep(&mut self, settings: &Settings) -> Result<()> {
        self.install()?;
        host::ensure_dir(CONFIG_DIR, 0o755)?;
        // The shim reads them for each new sandbox: no restart for them.
        for (handler, config, _) in RUNTIMES {
            host::put(config, runsc_config(handler).as_bytes(), 0o644)?;
        }
        // Before the drop-in: a restart of k3s without it on PATH loses
        // the containers of every pod on gVisor.
        link_shim()?;
        host::ensure_dir(DROP_IN_DIR, 0o755)?;
        if host::put(DROP_IN, drop_in().as_bytes(), 0o644)? {
            self.labelled = false;
            // Before k3s's first start the drop-in is simply there; after,
            // containerd reads it when k3s starts again. The pods keep
            // running meanwhile: their shims aren't k3s's children.
            if let Some(unit) = active_unit() {
                host::systemctl(&["--no-block", "restart", unit])?;
                eprintln!("sandbox: k3s restarting ({unit}) so containerd has gVisor");
            }
        }
        sweep();
        self.reap();
        if !self.ready {
            eprintln!("sandbox: gVisor {VERSION} is in place ({DIR}/{VERSION})");
        }
        self.ready = true;
        self.swept = true;
        let class_due =
            !settings.agent && self.class_kept.is_none_or(|at| at.elapsed() > KEEP_EVERY);
        if (class_due || !self.labelled) && active_unit().is_some() && containerd_has_runtimes() {
            // The class first: the label has the workspaces ask for it.
            if class_due {
                keep_class()?;
                self.class_kept = Some(Instant::now());
            }
            if !self.labelled {
                label(settings)?;
                self.labelled = true;
            }
        }
        Ok(())
    }

    /// Install [`VERSION`] unless it is.
    fn install(&mut self) -> Result<()> {
        let dir = format!("{DIR}/{VERSION}");
        if Path::new(&dir).join("runsc").is_file() {
            return Ok(());
        }
        if let Some(at) = self.next_download
            && Instant::now() < at
        {
            bail!(
                "gVisor {VERSION} isn't installed; the next download is in {}s",
                at.saturating_duration_since(Instant::now()).as_secs()
            );
        }
        let arch = std::env::consts::ARCH;
        let Some((_, sum)) = ARCHIVES.iter().find(|(a, _)| *a == arch) else {
            bail!("there is no gVisor release for {arch}");
        };
        let url = format!("{RELEASE_URL}/{VERSION}/{arch}/gvisor.tar.zstd");
        eprintln!("sandbox: downloading gVisor {VERSION}");
        let body = match runtime::download(&url) {
            Ok(b) if sha512(&b) == *sum => b,
            Ok(_) => {
                self.next_download = Some(Instant::now() + RETRY);
                bail!("{url} doesn't match its SHA-512 ({sum})");
            }
            Err(e) => {
                self.next_download = Some(Instant::now() + RETRY);
                return Err(e);
            }
        };
        host::ensure_dir(DIR, 0o755)?;
        // Unpacked beside it, then moved in whole: the directory is there
        // complete or not at all.
        let tmp = format!("{dir}.uz-tmp");
        let _ = fs::remove_dir_all(&tmp);
        unpack(&body, &tmp).inspect_err(|_| {
            let _ = fs::remove_dir_all(&tmp);
        })?;
        fs::rename(&tmp, &dir).with_ctx(|| format!("move {tmp} to {dir}"))?;
        self.next_download = None;
        eprintln!("sandbox: installed gVisor {VERSION} in {dir}");
        Ok(())
    }

    /// Stop the gVisor sandboxes whose pod containerd no longer knows, once
    /// they've been that way for [`ORPHAN_GRACE`]: a restart of k3s
    /// before the shim was on PATH lost their containers, so deleting the
    /// pod left them running (#232). Each of the sandbox's containers is
    /// deleted with `runsc delete --force`, then its shim is killed.
    /// Nothing happens while the CRI can't be asked.
    fn reap(&mut self) {
        let shims = shims();
        if shims.is_empty() {
            self.orphans.clear();
            return;
        }
        let Some(known) = pod_sandboxes() else {
            return;
        };
        let now = Instant::now();
        let mut orphans = HashMap::new();
        for shim in shims {
            if known.contains(&shim.id) {
                continue;
            }
            let since = match self.orphans.get(&shim.pid) {
                Some((id, since)) if *id == shim.id => *since,
                _ => now,
            };
            if now.duration_since(since) < ORPHAN_GRACE {
                orphans.insert(shim.pid, (shim.id, since));
                continue;
            }
            stop_orphan(&shim);
        }
        self.orphans = orphans;
    }

    /// Take the drop-in away, if it's there; the files stay.
    fn retire(&mut self) -> Result<()> {
        if self.swept && !self.ready {
            return Ok(());
        }
        if Path::new(DROP_IN).exists() {
            fs::remove_file(DROP_IN).with_ctx(|| format!("remove {DROP_IN}"))?;
            eprintln!("sandbox: k3s doesn't run here, so containerd's gVisor runtime went");
        }
        self.ready = false;
        self.labelled = false;
        self.class_kept = None;
        self.swept = true;
        Ok(())
    }
}

fn sha512(bytes: &[u8]) -> String {
    Sha512::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Unpack the release's zstd tarball into `dir`, keeping the modes.
fn unpack(archive: &[u8], dir: &str) -> Result<()> {
    let decoder = zstd::stream::read::Decoder::new(archive).ctx("read the gVisor archive")?;
    let mut tar = tar::Archive::new(decoder);
    tar.set_preserve_permissions(true);
    tar.set_overwrite(true);
    fs::create_dir_all(dir).with_ctx(|| format!("create {dir}"))?;
    tar.unpack(dir)
        .with_ctx(|| format!("unpack gVisor into {dir}"))?;
    for file in ["runsc", "containerd-shim-runsc-v1"] {
        if !Path::new(dir).join(file).is_file() {
            bail!("the gVisor archive has no {file}");
        }
    }
    Ok(())
}

/// Remove the releases other than [`VERSION`] that no process runs from:
/// a pod started on one keeps its shim, and its `runsc`, until it ends.
fn sweep() {
    let Ok(entries) = fs::read_dir(DIR) else {
        return;
    };
    let running = executables();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == VERSION || !path.is_dir() {
            continue;
        }
        if running.iter().any(|exe| exe.starts_with(&path)) {
            continue;
        }
        match fs::remove_dir_all(&path) {
            Ok(()) => eprintln!("sandbox: removed {}, which nothing runs", path.display()),
            Err(e) => eprintln!("sandbox: remove {}: {e}", path.display()),
        }
    }
}

/// What every process runs, from `/proc/<pid>/exe`.
fn executables() -> Vec<std::path::PathBuf> {
    let Ok(procs) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    procs
        .flatten()
        .filter(|p| {
            p.file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
        })
        .filter_map(|p| fs::read_link(p.path().join("exe")).ok())
        .collect()
}

/// Point [`SHIM_LINK`] at the shim of [`VERSION`] unless it does: whether
/// it changed. Swapped in with a rename, so it's never missing.
fn link_shim() -> Result<bool> {
    let target = format!("{DIR}/{VERSION}/{SHIM}");
    if fs::read_link(SHIM_LINK).is_ok_and(|t| t == Path::new(&target)) {
        return Ok(false);
    }
    let tmp = format!("{SHIM_LINK}.uz-tmp");
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(&target, &tmp)
        .and_then(|_| fs::rename(&tmp, SHIM_LINK))
        .with_ctx(|| format!("link {SHIM_LINK} to {target}"))?;
    eprintln!("sandbox: {SHIM_LINK} is gVisor {VERSION}'s shim, for containerd's restarts");
    Ok(true)
}

/// A running gVisor shim: one per pod, named after its sandbox.
struct Shim {
    pid: u32,
    /// The pod sandbox it serves (its `-id`).
    id: String,
    /// The `runsc` of its release, beside it.
    runsc: std::path::PathBuf,
}

/// The gVisor shims running here, of any release under [`DIR`].
fn shims() -> Vec<Shim> {
    let Ok(procs) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    procs
        .flatten()
        .filter_map(|p| {
            let pid: u32 = p.file_name().to_str()?.parse().ok()?;
            let exe = fs::read_link(p.path().join("exe")).ok()?;
            if !exe.starts_with(DIR) || exe.file_name()? != SHIM {
                return None;
            }
            let cmdline = fs::read(p.path().join("cmdline")).ok()?;
            Some(Shim {
                pid,
                id: shim_id(&cmdline)?,
                runsc: exe.with_file_name("runsc"),
            })
        })
        .collect()
}

/// The `-id` of a shim's NUL-separated command line.
fn shim_id(cmdline: &[u8]) -> Option<String> {
    let mut args = cmdline
        .split(|b| *b == 0)
        .map(|a| String::from_utf8_lossy(a).into_owned());
    while let Some(arg) = args.next() {
        if arg == "-id" || arg == "--id" {
            return args.next().filter(|id| !id.is_empty());
        }
    }
    None
}

/// The full IDs of every pod sandbox the CRI knows, ready or not; `None`
/// when it can't be asked.
fn pod_sandboxes() -> Option<Vec<String>> {
    let out = Command::new(K3S_BIN)
        .args(["crictl", "pods", "--no-trunc", "--quiet"])
        .output()
        .ok()?;
    out.status.success().then(|| {
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    })
}

/// The containers `runsc` keeps state for in `sandbox`, the sandbox's own
/// one among them, from the names of its state files in `dir`
/// (`<container>_sandbox:<sandbox>.state`).
fn containers_of(dir: &Path, sandbox: &str) -> Vec<String> {
    let suffix = format!("_sandbox:{sandbox}.state");
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            name.strip_suffix(&suffix).map(str::to_owned)
        })
        .filter(|id| !id.is_empty())
        .collect();
    // The sandbox's own container last: the others run in it.
    ids.sort_by_key(|id| id == sandbox);
    ids
}

/// Delete the containers of an orphaned shim's sandbox, then kill it.
fn stop_orphan(shim: &Shim) {
    let dir = Path::new(RUNSC_ROOT).join(CRI_NAMESPACE);
    for id in containers_of(&dir, &shim.id) {
        let out = Command::new(&shim.runsc)
            .arg(format!("--root={}", dir.display()))
            .args(["delete", "--force", &id])
            .output();
        match out {
            Ok(o) if o.status.success() => {}
            Ok(o) => eprintln!(
                "sandbox: runsc delete {id}: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => eprintln!("sandbox: runsc delete {id}: {e}"),
        }
    }
    // SAFETY: kill(2) with a PID and a signal touches no memory of ours.
    let killed = unsafe { libc::kill(shim.pid as libc::pid_t, libc::SIGKILL) } == 0;
    if killed {
        eprintln!(
            "sandbox: stopped the gVisor sandbox {} (shim {}), whose pod containerd no longer knows",
            shim.id, shim.pid
        );
    } else {
        eprintln!(
            "sandbox: kill shim {} of {}: {}",
            shim.pid,
            shim.id,
            std::io::Error::last_os_error()
        );
    }
}

/// The k3s unit that runs here, if one does.
fn active_unit() -> Option<&'static str> {
    ["k3s", "k3s-agent"].into_iter().find(|unit| {
        Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Make the workspaces' RuntimeClass on the cluster unless it has one,
/// with the controller's admin credentials: the kubelet's may not.
fn keep_class() -> Result<()> {
    let class = workspace_spec::RUNTIME_CLASS;
    let get = [
        "get",
        "runtimeclass",
        class,
        "--ignore-not-found",
        "-o",
        "name",
    ];
    if !kubectl(kube::KUBECONFIG_PATH, &get)?.trim().is_empty() {
        return Ok(());
    }
    let manifest = workspace_spec::class_manifest().to_string();
    kubectl_input(kube::KUBECONFIG_PATH, &["apply", "-f", "-"], &manifest)?;
    eprintln!("sandbox: made the RuntimeClass {class}, which the workspaces run on");
    Ok(())
}

/// Label this host's node with each runtime's label, once its containerd
/// has every one ([`RUNTIMES`]).
fn label(settings: &Settings) -> Result<()> {
    let node = node_name(settings);
    let labels: Vec<String> = RUNTIMES
        .iter()
        .map(|(_, _, l)| format!("{l}=true"))
        .collect();
    let mut args = vec!["label", "--overwrite", "node", node.as_str()];
    args.extend(labels.iter().map(String::as_str));
    kubectl(crate::daemon::kube::KUBELET_KUBECONFIG, &args)?;
    eprintln!("sandbox: node {node} runs gVisor ({})", labels.join(", "));
    Ok(())
}

/// Whether k3s's containerd has every runtime of [`RUNTIMES`], as the CRI
/// says.
fn containerd_has_runtimes() -> bool {
    let Ok(out) = Command::new(K3S_BIN).args(["crictl", "info"]).output() else {
        return false;
    };
    serde_json::from_slice::<serde_json::Value>(&out.stdout).is_ok_and(|info| {
        RUNTIMES
            .iter()
            .all(|(handler, _, _)| info["config"]["containerd"]["runtimes"][handler].is_object())
    })
}

/// The shim config of runtime `handler`: the `runsc` of [`VERSION`], its
/// state beside containerd's, systemd's cgroups, which the kubelet uses,
/// and for [`HOSTNET_HANDLER`] the host kernel's network stack, for
/// [`WORKSPACE_HANDLER`] setuid binaries.
///
/// Every runtime has directfs off (#242, #247). Their pods run with
/// `hostUsers: true`, since runsc can't join a pod's user namespace yet
/// (gvisor#13303). With directfs on, the Sentry opens the pod's files
/// itself, so it runs as host uid 0 with CHOWN, DAC_OVERRIDE,
/// DAC_READ_SEARCH, FOWNER, FSETID and SYS_PTRACE (seen on a node), and
/// holds descriptors of the host's directories: past an exploit of the
/// Sentry, that is what a workspace, a CI job or a mail server holds,
/// under the seccomp filter. With it off the gofer does the opening, and
/// the Sentry's seccomp filter has no call that opens a file.
///
/// For [`HANDLER`] and [`WORKSPACE_HANDLER`] the Sentry then runs as
/// nobody, without capabilities, in a user namespace of its own (65534,
/// the one uid it maps). It costs: on core, a release build of ripgrep in
/// a workspace took 65-68 s against 58-60 s, and metadata-heavy work (cp,
/// find, rm, stat over a tree) about three times as long.
///
/// [`HOSTNET_HANDLER`]'s Sentry stays in the pod's user namespace, which
/// runsc does for the host's network whatever directfs is, so with
/// `hostUsers: true` it is still host uid 0; directfs off takes its file
/// capabilities: CapEff `0x8141f` became `0x81400` (NET_BIND_SERVICE,
/// NET_ADMIN, SYS_PTRACE), seen on both workers. Its pods are all storage;
/// on core's workers (2 vCPU, busy), directfs on against off: Stalwart's
/// sending, delivery and IMAP (LIST, CREATE, FETCH) and PowerDNS's queries
/// the same within the noise, pdnsutil's writes about 20% slower; Forgejo's
/// clone the same, a push of uzcode into an empty repo 41-43 s against
/// 44-50 s, its API's commit list about 25% slower and the repo page
/// through the edge 1.7 s against 2.0 s; RustFS's 4 KiB PUTs half as many
/// a second (19-24 against 12), 4 KiB GETs 30% fewer, 16 MiB PUTs 10-17
/// against 9-10 MiB/s, 16 MiB GETs the same (about 140 MiB/s).
fn runsc_config(handler: &str) -> String {
    let flags = match handler {
        HOSTNET_HANDLER => "network = \"host\"\ndirectfs = \"false\"\n",
        WORKSPACE_HANDLER => "allow-suid = \"true\"\ndirectfs = \"false\"\n",
        _ => "directfs = \"false\"\n",
    };
    format!(
        "# Written by uzcoded's sandbox module (#30). Rewritten as needed.\n\
         binary_name = \"{DIR}/{VERSION}/runsc\"\n\
         root = \"/run/k3s/containerd/runsc\"\n\
         \n\
         [runsc_config]\n\
         systemd-cgroup = \"true\"\n\
         {flags}"
    )
}

/// The drop-in that gives k3s's containerd the runtimes of [`RUNTIMES`].
fn drop_in() -> String {
    let mut text = String::from(
        "# Written by uzcoded's sandbox module (#30): gVisor's runtimes.\n\
         # Rewritten as needed.\n\
         version = 3\n",
    );
    for (handler, config, _) in RUNTIMES {
        text.push_str(&format!(
            "\n\
             [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.{handler}]\n\
             \x20 runtime_type = \"io.containerd.runsc.v1\"\n\
             \x20 runtime_path = \"{DIR}/{VERSION}/containerd-shim-runsc-v1\"\n\
             \n\
             [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.{handler}.options]\n\
             \x20 TypeUrl = \"io.containerd.runsc.v1.options\"\n\
             \x20 ConfigPath = \"{config}\"\n"
        ));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_module_is_called_sandbox() {
        assert_eq!(Sandbox::default().name(), "sandbox");
    }

    #[test]
    fn the_workspaces_class_is_their_runtime_on_the_nodes_it_labels() {
        let class = workspace_spec::class_manifest();
        let (handler, _, label) = RUNTIMES
            .into_iter()
            .find(|(h, _, _)| *h == WORKSPACE_HANDLER)
            .unwrap();
        assert_eq!(class["handler"], handler);
        assert_eq!(class["scheduling"]["nodeSelector"][label], "true");
    }

    #[test]
    fn every_architecture_has_an_archive_sum() {
        for (arch, sum) in ARCHIVES {
            assert!(["x86_64", "aarch64"].contains(&arch));
            assert_eq!(sum.len(), 128, "{arch}");
            assert!(sum.chars().all(|c| c.is_ascii_hexdigit()), "{arch}");
        }
    }

    #[test]
    fn the_drop_in_gives_containerd_both_runtimes() {
        let toml: toml::Value = toml::from_str(&drop_in()).unwrap();
        assert_eq!(toml["version"].as_integer(), Some(3));
        let runtimes = &toml["plugins"]["io.containerd.cri.v1.runtime"]["containerd"]["runtimes"];
        for (handler, config) in [
            ("runsc", RUNSC_CONFIG),
            ("runsc-hostnet", HOSTNET_CONFIG),
            ("runsc-workspace", WORKSPACE_CONFIG),
        ] {
            let runtime = &runtimes[handler];
            assert_eq!(
                runtime["runtime_type"].as_str(),
                Some("io.containerd.runsc.v1")
            );
            assert_eq!(
                runtime["runtime_path"].as_str(),
                Some(format!("{DIR}/{VERSION}/containerd-shim-runsc-v1").as_str())
            );
            assert_eq!(runtime["options"]["ConfigPath"].as_str(), Some(config));
        }
    }

    #[test]
    fn the_shim_runs_this_releases_runsc_in_systemds_cgroups() {
        for (handler, _, _) in RUNTIMES {
            let toml: toml::Value = toml::from_str(&runsc_config(handler)).unwrap();
            assert_eq!(
                toml["binary_name"].as_str(),
                Some(format!("{DIR}/{VERSION}/runsc").as_str())
            );
            let flags = &toml["runsc_config"];
            assert_eq!(flags["systemd-cgroup"].as_str(), Some("true"));
            assert_eq!(
                flags.get("network").and_then(|n| n.as_str()),
                (handler == HOSTNET_HANDLER).then_some("host")
            );
            // sudo works in the workspaces, and only there.
            assert_eq!(
                flags.get("allow-suid").and_then(|n| n.as_str()),
                (handler == WORKSPACE_HANDLER).then_some("true")
            );
            // Every pod on gVisor runs with hostUsers: true, so none
            // gives its Sentry the host's files (#242, #247).
            assert_eq!(
                flags.get("directfs").and_then(|n| n.as_str()),
                Some("false")
            );
        }
    }

    #[test]
    fn the_shim_link_has_the_name_containerd_looks_up() {
        assert_eq!(Path::new(SHIM_LINK).file_name().unwrap(), SHIM);
        // On the PATH k3s gives its containerd.
        assert_eq!(
            Path::new(SHIM_LINK).parent().unwrap(),
            Path::new("/usr/local/bin")
        );
        assert!(drop_in().contains(&format!("{DIR}/{VERSION}/{SHIM}")));
    }

    #[test]
    fn a_shims_id_is_read_off_its_command_line() {
        let cmdline = b"/usr/local/lib/uzcode/gvisor/20261214.0/containerd-shim-runsc-v1\0\
            -namespace\0k8s.io\0-address\0/run/k3s/containerd/containerd.sock\0\
            -id\0abc831ff\0start\0";
        assert_eq!(shim_id(cmdline).as_deref(), Some("abc831ff"));
        assert_eq!(
            shim_id(b"containerd-shim-runsc-v1\0-namespace\0k8s.io\0"),
            None
        );
        assert_eq!(shim_id(b"containerd-shim-runsc-v1\0-id\0"), None);
    }

    #[test]
    fn a_sandboxs_containers_come_from_runscs_state_files_its_own_last() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "aaa_sandbox:sbx.state",
            "aaa_sandbox:sbx.lock",
            "sbx_sandbox:sbx.state",
            "bbb_sandbox:sbx.state",
            "ccc_sandbox:other.state",
            "_sandbox:sbx.state",
        ] {
            fs::write(dir.path().join(name), b"").unwrap();
        }
        let mut ids = containers_of(dir.path(), "sbx");
        assert_eq!(ids.pop().as_deref(), Some("sbx"));
        ids.sort();
        assert_eq!(ids, ["aaa", "bbb"]);
        assert!(containers_of(&dir.path().join("none"), "sbx").is_empty());
    }

    #[test]
    fn unpacking_keeps_the_modes_and_wants_runsc() {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, mode) in [
            ("runsc", 0o755),
            ("containerd-shim-runsc-v1", 0o755),
            ("gvisor-bin/x", 0o755),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(2);
            header.set_mode(mode);
            header.set_cksum();
            tar.append_data(&mut header, name, &b"#!"[..]).unwrap();
        }
        let archive = zstd::encode_all(&tar.into_inner().unwrap()[..], 3).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("v");
        unpack(&archive, out.to_str().unwrap()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(out.join("runsc"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        assert!(out.join("gvisor-bin/x").is_file());

        let empty =
            zstd::encode_all(&tar::Builder::new(Vec::new()).into_inner().unwrap()[..], 3).unwrap();
        let none = dir.path().join("none");
        assert!(unpack(&empty, none.to_str().unwrap()).is_err());
    }
}
