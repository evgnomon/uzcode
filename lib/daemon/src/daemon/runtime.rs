// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Runtime detection, as a daemon module (#31): Falco on the host of every
//! Kubernetes node, so a shell in a container, an unexpected binary or a
//! write to a host path is seen, on the edge too, where no privileged pod
//! may run (#25, #26).
//!
//! On a host where k3s runs, the module:
//!
//! * installs Falco's own Debian package, [`VERSION`], downloaded from
//!   download.falco.org and checked against the SHA-256 built in here
//!   ([`PACKAGES`]): no apt source of theirs, so nothing else of theirs
//!   ever installs, and a new Falco comes with a new uzcoded. The package
//!   starts nothing by itself (`FALCO_DRIVER_CHOICE=none`), and falcoctl's
//!   rule updates are masked: the rules are the ones shipped here;
//! * writes Falco's whole configuration ([`CONFIG`]) and uzcode's rules
//!   ([`RULES`]), and a drop-in ([`DROP_IN`]) that runs the package's
//!   modern-eBPF unit with them, its output in the journal (one JSON
//!   object a line, identifier `falco`), at most [`MEMORY_MAX`] of memory,
//!   and starting again whatever made it stop;
//! * keeps the unit running: a package upgrade's script stops and disables
//!   every Falco unit, so it's enabled and started again on the next pass.
//!
//! Falco needs no API token: the pod, namespace and image of an event come
//! from k3s's containerd. Nothing listens (the package's web server is
//! off). The events reach VictoriaLogs through the logs module, and the
//! `obs` role's `vmalert-logs` turns them into alerts.
//!
//! When k3s no longer runs here, Falco stops and the drop-in goes; the
//! package stays. When the daemon stops, Falco keeps running.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::daemon::{Module, host};
use crate::error::{Context, Result};
use crate::kube;

/// The Falco release installed on every node.
pub const VERSION: &str = "0.45.2";

/// Where its packages are, `falco-<VERSION>-<arch>.deb` under it.
const PACKAGE_URL: &str = "https://download.falco.org/packages/deb/stable";

/// Each architecture's package of [`VERSION`] and its SHA-256, from the
/// repository's signed index.
const PACKAGES: [(&str, &str); 2] = [
    (
        "x86_64",
        "cc237bf34e0886e1735bb4eb576b0a20a880f3afe158412522118f49fd260eb1",
    ),
    (
        "aarch64",
        "c4a8f03388522d7c630a76b68690aa297833442202e2e4960c9efbae637b40c9",
    ),
];

/// The package's unit for the modern eBPF probe.
pub const UNIT: &str = "falco-modern-bpf.service";
/// falcoctl's rule updates, which the unit wants: masked.
const FOLLOWER: &str = "falcoctl-artifact-follow.service";
const FOLLOWER_LINK: &str = "/etc/systemd/system/falcoctl-artifact-follow.service";

const DIR: &str = "/etc/uzcode/falco";
pub const CONFIG: &str = "/etc/uzcode/falco/falco.yaml";
pub const RULES: &str = "/etc/uzcode/falco/rules.yaml";
const DROP_IN_DIR: &str = "/etc/systemd/system/falco-modern-bpf.service.d";
pub const DROP_IN: &str = "/etc/systemd/system/falco-modern-bpf.service.d/uzcode.conf";
/// Where the package is downloaded to, and removed from once installed.
const CACHE_DIR: &str = "/var/cache/uzcode";

/// What Falco may use. It takes about 120M on a busy 2-CPU worker.
pub const MEMORY_MAX: &str = "512M";

/// The modern eBPF probe needs the kernel's type information.
const BTF: &str = "/sys/kernel/btf/vmlinux";

/// How long a failed download waits before the next: the package is
/// about 50M.
const RETRY: Duration = Duration::from_secs(600);

const CONFIG_TEXT: &str = include_str!("runtime/falco.yaml");
const RULES_TEXT: &str = include_str!("runtime/rules.yaml");

#[derive(Default)]
pub struct Runtime {
    /// Whether Falco ran as of the last reconcile.
    running: bool,
    /// Whether it made sure, since the daemon started, that nothing of
    /// its own is left while k3s doesn't run.
    swept: bool,
    /// No download before this, after one failed.
    next_download: Option<Instant>,
}

impl Module for Runtime {
    fn name(&self) -> &'static str {
        "runtime"
    }

    fn reconcile(&mut self, _force: bool) -> Result<()> {
        let settings = kube::Settings::load(kube::SETTINGS_PATH)?;
        if settings.enabled {
            self.watch()
        } else {
            self.retire()
        }
    }

    fn on(&self) -> bool {
        self.running
    }

    fn stop(&mut self) -> Result<()> {
        // Falco is a unit of its own and keeps watching.
        Ok(())
    }
}

impl Runtime {
    fn watch(&mut self) -> Result<()> {
        if !Path::new(BTF).exists() {
            bail!("this kernel has no {BTF}, which Falco's modern eBPF probe needs");
        }
        let mut changed = self.install()?;
        if !masked() {
            host::systemctl(&["mask", FOLLOWER])?;
        }
        host::ensure_dir(DIR, 0o755)?;
        changed |= host::put(CONFIG, CONFIG_TEXT.as_bytes(), 0o644)?;
        changed |= host::put(RULES, RULES_TEXT.as_bytes(), 0o644)?;
        host::ensure_dir(DROP_IN_DIR, 0o755)?;
        let unit_changed = host::put(DROP_IN, drop_in().as_bytes(), 0o644)?;
        if unit_changed || changed {
            host::systemctl(&["daemon-reload"])?;
        }
        if !enabled() {
            host::systemctl(&["enable", UNIT])?;
        }
        if unit_changed || changed || !active() {
            host::systemctl(&["restart", UNIT])?;
        }
        if !self.running {
            eprintln!("runtime: Falco {VERSION} watches this node ({UNIT})");
        }
        self.running = true;
        self.swept = true;
        Ok(())
    }

    /// Install [`VERSION`] unless it is: whether it did.
    fn install(&mut self) -> Result<bool> {
        if installed().as_deref() == Some(VERSION) {
            return Ok(false);
        }
        if let Some(at) = self.next_download
            && Instant::now() < at
        {
            bail!(
                "Falco {VERSION} isn't installed; the next download is in {}s",
                at.saturating_duration_since(Instant::now()).as_secs()
            );
        }
        let arch = std::env::consts::ARCH;
        let Some((_, sum)) = PACKAGES.iter().find(|(a, _)| *a == arch) else {
            bail!("there is no Falco package for {arch} here");
        };
        let name = format!("falco-{VERSION}-{arch}.deb");
        let path = format!("{CACHE_DIR}/{name}");
        if !fs::read(&path).is_ok_and(|b| crate::publish::sha256(&b) == *sum) {
            let got = download(&format!("{PACKAGE_URL}/{name}"));
            let body = match got {
                Ok(b) if crate::publish::sha256(&b) == *sum => b,
                Ok(_) => {
                    self.next_download = Some(Instant::now() + RETRY);
                    bail!("{PACKAGE_URL}/{name} doesn't match its SHA-256 ({sum})");
                }
                Err(e) => {
                    self.next_download = Some(Instant::now() + RETRY);
                    return Err(e);
                }
            };
            host::ensure_dir(CACHE_DIR, 0o755)?;
            host::put(&path, &body, 0o644)?;
        }
        eprintln!("runtime: installing Falco {VERSION}");
        let status = Command::new("dpkg")
            .args(["-i", &path])
            // Nothing started by the package, no dialog: the unit is ours.
            .env("FALCO_DRIVER_CHOICE", "none")
            .env("FALCO_FRONTEND", "noninteractive")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .status()
            .ctx("run dpkg")?;
        if !status.success() {
            bail!("dpkg -i {path} failed ({status})");
        }
        let _ = fs::remove_file(&path);
        self.next_download = None;
        Ok(true)
    }

    /// Stop Falco and take the drop-in away, if anything is there; the
    /// package stays.
    fn retire(&mut self) -> Result<()> {
        let ours = Path::new(DROP_IN).exists();
        if !ours && !self.running && self.swept {
            return Ok(());
        }
        if ours {
            let _ = host::systemctl(&["disable", "--now", UNIT]);
            fs::remove_file(DROP_IN).with_ctx(|| format!("remove {DROP_IN}"))?;
            host::systemctl(&["daemon-reload"])?;
            eprintln!("runtime: k3s doesn't run here, so Falco stopped");
        }
        self.running = false;
        self.swept = true;
        Ok(())
    }
}

/// The version of Falco's package installed, if it is.
fn installed() -> Option<String> {
    installed_version("falco")
}

/// The version of `package` installed, if it is.
pub(super) fn installed_version(package: &str) -> Option<String> {
    let out = Command::new("dpkg-query")
        .args(["-W", "-f=${Status} ${Version}", package])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let version = text.strip_prefix("install ok installed ")?;
    Some(version.trim().to_string())
}

pub(super) fn download(url: &str) -> Result<Vec<u8>> {
    crate::tls::install();
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(600))
        .user_agent(concat!("uzcoded/", env!("UZCODE_VERSION")))
        .build()
        .ctx("make an HTTP client")?;
    let response = client
        .get(url)
        .send()
        .and_then(|r| r.error_for_status())
        .with_ctx(|| format!("download {url}"))?;
    Ok(response
        .bytes()
        .with_ctx(|| format!("download {url}"))?
        .to_vec())
}

fn masked() -> bool {
    fs::read_link(FOLLOWER_LINK).is_ok_and(|t| t == Path::new("/dev/null"))
}

fn enabled() -> bool {
    Command::new("systemctl")
        .args(["is-enabled", "--quiet", UNIT])
        .status()
        .is_ok_and(|s| s.success())
}

fn active() -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", UNIT])
        .status()
        .is_ok_and(|s| s.success())
}

/// The drop-in that runs the package's unit with uzcode's configuration,
/// its events in the journal, and keeps it running.
fn drop_in() -> String {
    format!(
        "# Written by uzcoded's runtime module (#31): Falco with uzcode's\n\
         # configuration and rules, its events in the journal. Rewritten as needed.\n\
         [Unit]\n\
         StartLimitIntervalSec=0\n\
         \n\
         [Service]\n\
         ExecStart=\n\
         ExecStart=/usr/bin/falco -c {CONFIG}\n\
         StandardOutput=journal\n\
         StandardError=journal\n\
         SyslogIdentifier=falco\n\
         Restart=always\n\
         RestartSec=15\n\
         MemoryMax={MEMORY_MAX}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_module_is_called_runtime() {
        assert_eq!(Runtime::default().name(), "runtime");
    }

    #[test]
    fn every_architecture_has_a_package_sum() {
        for (arch, sum) in PACKAGES {
            assert!(["x86_64", "aarch64"].contains(&arch));
            assert_eq!(sum.len(), 64, "{arch}");
            assert!(sum.chars().all(|c| c.is_ascii_hexdigit()), "{arch}");
        }
    }

    #[test]
    fn the_unit_runs_uzcodes_configuration_into_the_journal() {
        let unit = drop_in();
        assert!(
            unit.contains(
                "\nExecStart=\nExecStart=/usr/bin/falco -c /etc/uzcode/falco/falco.yaml\n"
            )
        );
        assert!(unit.contains("StandardOutput=journal\n"));
        assert!(unit.contains("SyslogIdentifier=falco\n"));
        assert!(unit.contains("Restart=always\n"));
        assert!(unit.contains("MemoryMax=512M\n"));
    }

    #[test]
    fn falco_writes_json_to_stdout_and_listens_nowhere() {
        let config: serde_yaml::Value = serde_yaml::from_str(CONFIG_TEXT).unwrap();
        assert_eq!(config["engine"]["kind"], "modern_ebpf");
        assert_eq!(config["json_output"], true);
        assert_eq!(config["stdout_output"]["enabled"], true);
        assert_eq!(config["syslog_output"]["enabled"], false);
        assert_eq!(config["webserver"]["enabled"], false);
        assert_eq!(config["metrics"]["output_rule"], true);
        let rules: Vec<&str> = config["rules_files"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|r| r.as_str())
            .collect();
        assert_eq!(rules, ["/etc/falco/falco_rules.yaml", RULES]);
        let cri = &config["plugins"][0]["init_config"]["engines"]["cri"];
        assert_eq!(cri["sockets"][0], "/run/k3s/containerd/containerd.sock");
    }

    #[test]
    fn the_rules_are_yaml_falco_reads() {
        let rules: serde_yaml::Value = serde_yaml::from_str(RULES_TEXT).unwrap();
        let names: Vec<&str> = rules
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|r| r["rule"].as_str())
            .collect();
        assert!(names.contains(&"Shell exec'd into a container"));
    }
}
