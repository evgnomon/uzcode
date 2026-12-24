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
//!   containerd shim and the helpers it runs from `gvisor-bin`. Nothing
//!   goes on PATH, and a new gVisor comes with a new uzcoded. An older
//!   release's directory goes once no shim runs from it any more;
//! * writes the shim's configs ([`RUNSC_CONFIG`], [`HOSTNET_CONFIG`]):
//!   that `runsc`, its state under k3s's, and systemd's cgroups, as the
//!   kubelet uses;
//! * adds two runtimes to k3s's containerd with a drop-in ([`DROP_IN`], in
//!   the directory k3s's own config imports), and restarts k3s when it
//!   changes, which leaves the running pods alone: [`HANDLER`], whose pods'
//!   network runs on gVisor's own stack (netstack), and [`HOSTNET_HANDLER`],
//!   whose pods' sockets are the host kernel's, in the pod's own network
//!   namespace. The second is for the pods `uz` reaches with `kubectl
//!   port-forward` (PowerDNS's API, Stalwart's JMAP, on the pod's
//!   loopback): containerd forwards into the pod's network namespace,
//!   which a netstack sandbox doesn't listen in. Their programs still run
//!   on gVisor's kernel;
//! * once containerd has a runtime, labels its node with that runtime's
//!   label ([`RUNTIMES`]) `=true`, with the kubelet's credentials. The
//!   RuntimeClasses `uz kube sync` makes only schedule onto nodes with
//!   theirs, so a pod asking for one never lands where it isn't.
//!
//! The platform is systrap: no `/dev/kvm` on cloud servers. Falco on the
//! host sees a sandbox's calls to the host's kernel, not those of the
//! programs inside it.
//!
//! When k3s no longer runs here, the drop-in goes; the files stay.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha512};

use crate::daemon::kube::{K3S_BIN, kubectl, node_name};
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
/// k3s's containerd config imports every file here.
const DROP_IN_DIR: &str = "/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d";
pub const DROP_IN: &str =
    "/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/uzcode-gvisor.toml";

/// The runtime's name in containerd, which a RuntimeClass names as its
/// handler: gVisor with its own network stack.
pub const HANDLER: &str = "runsc";
/// gVisor with the host kernel's network stack, in the pod's namespace.
pub const HOSTNET_HANDLER: &str = "runsc-hostnet";
/// Each runtime, its shim config, and the label of a node whose
/// containerd has it. The same names as `uz::kube::roles::sandbox`.
pub const RUNTIMES: [(&str, &str, &str); 2] = [
    (HANDLER, RUNSC_CONFIG, "uzcode.ai/gvisor"),
    (HOSTNET_HANDLER, HOSTNET_CONFIG, "uzcode.ai/gvisor-hostnet"),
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
    /// Whether it made sure, since the daemon started, that the drop-in
    /// isn't left while k3s doesn't run.
    swept: bool,
    /// No download before this, after one failed.
    next_download: Option<Instant>,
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
        host::put(RUNSC_CONFIG, runsc_config(false).as_bytes(), 0o644)?;
        host::put(HOSTNET_CONFIG, runsc_config(true).as_bytes(), 0o644)?;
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
        if !self.ready {
            eprintln!("sandbox: gVisor {VERSION} is in place ({DIR}/{VERSION})");
        }
        self.ready = true;
        self.swept = true;
        if !self.labelled {
            self.labelled = label(settings)?;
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

/// The k3s unit that runs here, if one does.
fn active_unit() -> Option<&'static str> {
    ["k3s", "k3s-agent"].into_iter().find(|unit| {
        Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Label this host's node with each runtime's label once its containerd
/// has every one ([`RUNTIMES`]): whether it is.
fn label(settings: &Settings) -> Result<bool> {
    if active_unit().is_none() || !containerd_has_runtimes() {
        return Ok(false);
    }
    let node = node_name(settings);
    let labels: Vec<String> = RUNTIMES
        .iter()
        .map(|(_, _, l)| format!("{l}=true"))
        .collect();
    let mut args = vec!["label", "--overwrite", "node", node.as_str()];
    args.extend(labels.iter().map(String::as_str));
    kubectl(crate::daemon::kube::KUBELET_KUBECONFIG, &args)?;
    eprintln!("sandbox: node {node} runs gVisor ({})", labels.join(", "));
    Ok(true)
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

/// A shim config: the `runsc` of [`VERSION`], its state beside
/// containerd's, systemd's cgroups, which the kubelet uses, and with
/// `hostnet` the host kernel's network stack.
fn runsc_config(hostnet: bool) -> String {
    let network = if hostnet { "network = \"host\"\n" } else { "" };
    format!(
        "# Written by uzcoded's sandbox module (#30). Rewritten as needed.\n\
         binary_name = \"{DIR}/{VERSION}/runsc\"\n\
         root = \"/run/k3s/containerd/runsc\"\n\
         \n\
         [runsc_config]\n\
         systemd-cgroup = \"true\"\n\
         {network}"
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
        for (handler, config) in [("runsc", RUNSC_CONFIG), ("runsc-hostnet", HOSTNET_CONFIG)] {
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
        for hostnet in [false, true] {
            let toml: toml::Value = toml::from_str(&runsc_config(hostnet)).unwrap();
            assert_eq!(
                toml["binary_name"].as_str(),
                Some(format!("{DIR}/{VERSION}/runsc").as_str())
            );
            let flags = &toml["runsc_config"];
            assert_eq!(flags["systemd-cgroup"].as_str(), Some("true"));
            assert_eq!(
                flags.get("network").and_then(|n| n.as_str()),
                hostnet.then_some("host")
            );
        }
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
