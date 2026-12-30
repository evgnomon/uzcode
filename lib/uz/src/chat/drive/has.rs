// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What this uz has, so the board gives it only packages it can do
//! (ADR-0005).
//!
//! A capability is `kind:name`, see [`crate::work::capability`]. uz tests
//! each, rather than being told:
//!
//! - `os:` and `arch:`, what it runs on;
//! - `tool:`, a command on its PATH: the [`TOOLS`], and whichever the
//!   packages on the board name;
//! - `kube:`, a context of its kubeconfig whose cluster lets it in now;
//! - `secret:`, what `uz secret keyring check` finds with nobody there.
//!
//! Only `hw:`, a device on the machine, is declared, with `--drive-has`
//! (`UZ_DRIVE_HAS`, `drive_has:` under `uz:`): `hw:yubikey,hw:printer`.
//!
//! The tests that ask a cluster or open a store run again every
//! [`AGAIN`], and when a turn says the package needs something.

use anyhow::{Result, bail};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::Command;

use crate::work::capability;

/// The tools worth a word on the board even while no package names them.
const TOOLS: [&str; 24] = [
    "ansible", "cargo", "chromium", "docker", "ffmpeg", "fj", "gcc", "git", "go", "helm", "hugo",
    "kubectl", "make", "mise", "node", "npm", "pdflatex", "pnpm", "podman", "psql", "python3",
    "qemu-img", "skopeo", "virsh",
];
/// How long a test of a cluster or the stores holds.
const AGAIN: Duration = Duration::from_secs(5 * 60);
/// How long a cluster gets to answer.
const KUBE_WAIT: Duration = Duration::from_secs(10);
/// How long the stores get to open.
const SECRETS_WAIT: Duration = Duration::from_secs(60);
/// The most contexts tried.
const CONTEXTS: usize = 10;

/// The clusters and secrets of the last test, and when that was.
static REACHED: tokio::sync::Mutex<Option<(Instant, BTreeSet<String>)>> =
    tokio::sync::Mutex::const_new(None);

/// What this uz has, sorted: `named` are capabilities packages name, whose
/// tools are looked for too.
pub(super) async fn now(named: &[String]) -> Vec<String> {
    list(named, AGAIN).await
}

/// The same, with every test run again.
pub(super) async fn again(named: &[String]) -> Vec<String> {
    list(named, Duration::ZERO).await
}

async fn list(named: &[String], hold: Duration) -> Vec<String> {
    let mut has = here(named);
    let mut reached = REACHED.lock().await;
    let held = reached
        .as_ref()
        .filter(|(at, _)| at.elapsed() < hold)
        .map(|(_, found)| found.clone());
    let found = match held {
        Some(found) => found,
        None => {
            let (kube, secrets) = tokio::join!(clusters(), secrets());
            let found: BTreeSet<String> = kube.into_iter().chain(secrets).collect();
            *reached = Some((Instant::now(), found.clone()));
            found
        }
    };
    has.extend(found);
    has.into_iter().collect()
}

/// What needs no asking: the machine, its tools, and its devices as
/// declared.
fn here(named: &[String]) -> BTreeSet<String> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let on_path = |tool: &str| std::env::split_paths(&path).any(|dir| runs(&dir.join(tool)));
    let named = named.iter().filter_map(|n| n.strip_prefix("tool:"));
    let tools = TOOLS
        .into_iter()
        .chain(named)
        .filter(|tool| on_path(tool))
        .filter_map(|tool| capability(&format!("tool:{tool}")));
    let machine = [
        format!("os:{}", std::env::consts::OS),
        format!("arch:{}", std::env::consts::ARCH),
    ];
    machine
        .iter()
        .filter_map(|c| capability(c))
        .chain(tools)
        .chain(declared().unwrap_or_default())
        .collect()
}

/// Whether `file` is there to be run.
fn runs(file: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(file).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The devices `--drive-has` names; an error for anything uz tests itself.
pub(super) fn declared() -> Result<Vec<String>> {
    devices(&crate::flag::value(None, "--drive-has").unwrap_or_default())
}

fn devices(given: &str) -> Result<Vec<String>> {
    given
        .split([',', ' '])
        .filter(|word| !word.is_empty())
        .map(|word| match capability(word) {
            Some(device) if device.starts_with("hw:") => Ok(device),
            Some(_) => {
                bail!("--drive-has takes devices, like hw:yubikey: uz tests for {word} itself")
            }
            None => bail!("--drive-has takes devices, like hw:yubikey, not {word:?}"),
        })
        .collect()
}

/// What `command` prints, when it succeeds or `any` way it ends, within
/// `wait`.
async fn output(command: &mut Command, wait: Duration, any: bool) -> Option<String> {
    let run = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(wait, run).await.ok()?.ok()?;
    (any || out.status.success()).then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The contexts of the kubeconfig whose cluster lets uz in: it answers
/// `/api`, which takes a login.
async fn clusters() -> Vec<String> {
    let mut list = Command::new("kubectl");
    list.args(["config", "get-contexts", "-o", "name"]);
    let contexts = output(&mut list, KUBE_WAIT, false)
        .await
        .unwrap_or_default();
    let tries = contexts.lines().take(CONTEXTS).map(|context| async move {
        let mut ask = Command::new("kubectl");
        ask.args([
            "--context",
            context,
            "--request-timeout=8s",
            "get",
            "--raw",
            "/api",
        ]);
        output(&mut ask, KUBE_WAIT, false).await?;
        capability(&format!("kube:{context}"))
    });
    futures_util::future::join_all(tries)
        .await
        .into_iter()
        .flatten()
        .collect()
}

/// The secrets uz's commands can read with nobody there. In a process of
/// its own, so a store that hangs is left behind.
async fn secrets() -> Vec<String> {
    let mut check = Command::new("uz");
    check.args(["secret", "keyring", "check"]);
    found(
        &output(&mut check, SECRETS_WAIT, true)
            .await
            .unwrap_or_default(),
    )
}

/// The secrets a report of `uz secret keyring check` found: `ok  mail ada:
/// ...` is `secret:mail-ada`, `ok  s3 (etcd snapshots): ...` is
/// `secret:s3`.
fn found(report: &str) -> Vec<String> {
    report
        .lines()
        .filter_map(|line| line.strip_prefix("ok ")?.split_once(':'))
        .filter_map(|(name, _)| {
            let name = name.split('(').next()?.trim().replace(' ', "-");
            capability(&format!("secret:{name}"))
        })
        .collect()
}

/// What `package` needs.
pub(super) fn needs(package: &Value) -> Vec<String> {
    package["needs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| n.as_str().map(String::from))
        .collect()
}

/// What of `needs` isn't in `has`.
pub(super) fn lacks(needs: &[String], has: &[String]) -> Vec<String> {
    needs.iter().filter(|n| !has.contains(n)).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_devices_are_declared() {
        assert_eq!(
            devices("hw:yubikey, HW:printer").unwrap(),
            ["hw:yubikey", "hw:printer"]
        );
        assert!(devices("").unwrap().is_empty());
        let err = devices("kube:core").unwrap_err().to_string();
        assert!(err.contains("uz tests for kube:core itself"), "{err}");
        assert!(devices("yubikey").is_err());
    }

    #[test]
    fn tests_the_machine_and_its_tools() {
        let named = ["tool:sh".to_string(), "tool:uz-no-such-tool".to_string()];
        let has = here(&named);
        assert!(has.contains(&format!("os:{}", std::env::consts::OS)));
        assert!(has.iter().any(|h| h.starts_with("arch:")));
        // sh is no tool uz looks for unless a package names it.
        assert!(has.contains("tool:sh") && !here(&[]).contains("tool:sh"));
        assert!(!has.contains("tool:uz-no-such-tool"));
    }

    #[test]
    fn reads_the_secrets_a_check_found() {
        let report = "ok       mail ada: mail.ada in the default store\n\
                      ok       s3 (etcd snapshots): etcd_snapshots in the default store\n\
                      missing  cloudflare (CLOUDFLARE_API_TOKEN), for uz kube (DNS): no: x\n";
        assert_eq!(found(report), ["secret:mail-ada", "secret:s3"]);
    }

    #[test]
    fn a_package_lacks_what_uz_doesnt_have() {
        let has = ["kube:core".to_string(), "os:linux".to_string()];
        let p = json!({"needs": ["kube:core", "tool:podman"]});
        assert_eq!(lacks(&needs(&p), &has), ["tool:podman"]);
        // A board from before needs.
        assert!(lacks(&needs(&json!({})), &has).is_empty());
    }
}
