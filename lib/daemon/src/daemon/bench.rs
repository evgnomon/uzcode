// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! kube-bench on a schedule, as a daemon module (#32): every Kubernetes
//! node checks itself against the CIS benchmark of k3s now and then, so
//! hardening that stops holding is seen, on the edge too, where no
//! privileged pod may run (kube-bench's own Job needs the host's PID
//! namespace and its files).
//!
//! On a host where k3s runs, the module:
//!
//! * installs kube-bench's own Debian package, [`VERSION`], downloaded from
//!   its GitHub release and checked against the SHA-256 built in here
//!   ([`PACKAGES`]), as the runtime module does Falco's: a new kube-bench
//!   comes with a new uzcoded. It is a binary and its checks
//!   (`/etc/kube-bench/cfg`), and runs nothing by itself;
//! * every [`INTERVAL`] (and when the benchmark, kube-bench or the node's
//!   role changed since the last run), once k3s has run for
//!   [`SETTLE`], runs it with the k3s profile ([`BENCHMARK`]) in a thread
//!   of its own, at the lowest CPU and I/O priority: on a controller the
//!   control plane, etcd and policy checks too, on a worker the node's
//!   alone ([`targets`]);
//! * writes each check's result to the journal, one entry each under the
//!   identifier [`IDENTIFIER`], its line `FAIL 1.2.1 Ensure that ...` and
//!   its fields `BENCH_ID`, `BENCH_STATUS`, ..., and one summary entry
//!   (`BENCH_SUMMARY=true`) with the counts. The logs module sends them
//!   to VictoriaLogs from every node as `bench.*` fields, and the `obs`
//!   role's `vmalert-logs` alerts on `bench.regressed`.
//!
//! A check is regressed when it fails now and passed on this node before:
//! the checks that ever passed are kept in [`STATE_PATH`], with when the
//! last run was. One that never passed (something the cluster doesn't do,
//! or one of [`KNOWN`], where kube-bench is wrong) fails every run without
//! alerting.
//!
//! The k3s profile reads the components' flags from k3s's own log line
//! (`Running kube-apiserver ...`), which the journal drops in time. A run
//! without those lines ([`blind`]) is still made and written, but none of
//! its failures count as regressed: they are kube-bench not finding what
//! to check.
//!
//! kube-bench needs no API token for the node's checks; a controller's
//! policy checks use k3s's admin kubeconfig, which is root's there anyway.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::daemon::{Module, host, runtime};
use crate::error::{Context, Result};
use crate::kube;

/// The kube-bench release installed on every node.
pub const VERSION: &str = "0.17.0";

/// Where its packages are: `v<VERSION>/kube-bench_<VERSION>_linux_<arch>.deb`.
const PACKAGE_URL: &str = "https://github.com/aquasecurity/kube-bench/releases/download";

/// Each architecture's package of [`VERSION`] (as Rust and Debian name it)
/// and its SHA-256, from the release.
const PACKAGES: [(&str, &str, &str); 2] = [
    (
        "x86_64",
        "amd64",
        "b27cf4a73bcb411dfa17da14ae219c52b4be2825d623677c62c46fcd7fdc609a",
    ),
    (
        "aarch64",
        "arm64",
        "16f18a04bc37f834582843aab2295f442e3c86cbd1a779bfdde33d7e0e3ffbb5",
    ),
];

/// What the package installs.
const BINARY: &str = "/usr/bin/kube-bench";
const CONFIG_DIR: &str = "/etc/kube-bench/cfg";

/// The newest k3s profile of [`VERSION`].
pub const BENCHMARK: &str = "k3s-cis-1.11";

/// The journal identifier of its results.
pub const IDENTIFIER: &str = "kube-bench";

/// How often it runs. `vmalert-logs` looks this far back, and a little
/// more, for regressions, and `obs/verify` for each node's summary.
pub const INTERVAL: Duration = Duration::from_secs(6 * 3600);

/// How long k3s runs before its first check: its log lines are written
/// by then.
const SETTLE: Duration = Duration::from_secs(600);

/// How long a run may take: about 2 minutes on a controller, a second on
/// a worker.
const TIMEOUT: Duration = Duration::from_secs(900);

/// How long a failed run or download waits before the next.
const RETRY: Duration = Duration::from_secs(1800);

/// Where the last run and the checks that ever passed are kept.
pub const STATE_PATH: &str = "/var/lib/uzcode/bench.json";
const STATE_DIR: &str = "/var/lib/uzcode";
/// Where the package is downloaded to, and removed from once installed.
const CACHE_DIR: &str = "/var/cache/uzcode";

const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

/// The longest a field of a result goes to the journal with.
const FIELD_MAX: usize = 2048;

/// Checks kube-bench fails where the node does what they ask, and why:
/// their failures are marked `BENCH_KNOWN` and aren't counted as failures
/// in the summary. Checked by hand on core (#32).
pub const KNOWN: &[(&str, &str)] = &[(
    "4.2.4",
    "kube-bench reads the kubelet's flags from k3s's log line, whose closing \
     quote it takes into the last value: --read-only-port=0\" isn't 0 to it, \
     though the kubelet runs with --read-only-port=0",
)];

/// Which of the benchmark's targets a node checks: a controller its
/// control plane, etcd (when it runs it), node and policies; a worker its
/// node.
pub fn targets(settings: &kube::Settings) -> Vec<&'static str> {
    if settings.agent {
        return vec!["node"];
    }
    let mut t = vec!["master"];
    if settings.runs_etcd() {
        t.push("etcd");
    }
    t.extend(["controlplane", "node", "policies"]);
    t
}

#[derive(Default)]
pub struct Bench {
    /// Whether k3s ran here as of the last reconcile.
    on: bool,
    /// The run going on, if one is.
    run: Option<JoinHandle<Result<String>>>,
    /// No download, or run, before this, after one failed.
    next_download: Option<Instant>,
    next_run: Option<Instant>,
    /// Whether it said it waits for k3s to settle.
    said_waiting: bool,
}

impl Module for Bench {
    fn name(&self) -> &'static str {
        "bench"
    }

    fn reconcile(&mut self, _force: bool) -> Result<()> {
        if let Some(run) = self.run.take_if(|r| r.is_finished()) {
            match run.join() {
                Ok(Ok(summary)) => eprintln!("bench: {summary}"),
                Ok(Err(e)) => {
                    self.next_run = Some(Instant::now() + RETRY);
                    bail!("kube-bench: {e}");
                }
                Err(_) => {
                    self.next_run = Some(Instant::now() + RETRY);
                    bail!("the kube-bench run panicked");
                }
            }
        }
        let settings = kube::Settings::load(kube::SETTINGS_PATH)?;
        self.on = settings.enabled;
        if !settings.enabled || self.run.is_some() {
            return Ok(());
        }
        self.install()?;
        let plan = Plan {
            targets: targets(&settings).iter().map(|t| t.to_string()).collect(),
            unit: if settings.agent { "k3s-agent" } else { "k3s" },
            controller: !settings.agent,
        };
        let state = State::load(STATE_PATH);
        if !state.due(&plan, unix_now()) {
            return Ok(());
        }
        if let Some(at) = self.next_run
            && Instant::now() < at
        {
            return Ok(());
        }
        match up_for(plan.unit) {
            Some(up) if up >= SETTLE => self.said_waiting = false,
            _ => {
                if !std::mem::replace(&mut self.said_waiting, true) {
                    eprintln!(
                        "bench: k3s hasn't run for {}m yet, kube-bench waits for it",
                        SETTLE.as_secs() / 60
                    );
                }
                return Ok(());
            }
        }
        self.next_run = None;
        let run = std::thread::Builder::new()
            .name("bench".into())
            .spawn(move || run(&plan, state))
            .ctx("start a kube-bench run")?;
        self.run = Some(run);
        Ok(())
    }

    fn on(&self) -> bool {
        self.on
    }

    fn stop(&mut self) -> Result<()> {
        // A run going on is a child of ours and ends with the daemon.
        Ok(())
    }
}

impl Bench {
    /// Install [`VERSION`] unless it is.
    fn install(&mut self) -> Result<()> {
        if runtime::installed_version("kube-bench").as_deref() == Some(VERSION)
            && Path::new(BINARY).exists()
        {
            return Ok(());
        }
        if let Some(at) = self.next_download
            && Instant::now() < at
        {
            bail!(
                "kube-bench {VERSION} isn't installed; the next download is in {}s",
                at.saturating_duration_since(Instant::now()).as_secs()
            );
        }
        let arch = std::env::consts::ARCH;
        let Some((_, deb_arch, sum)) = PACKAGES.iter().find(|(a, _, _)| *a == arch) else {
            bail!("there is no kube-bench package for {arch} here");
        };
        let name = format!("kube-bench_{VERSION}_linux_{deb_arch}.deb");
        let url = format!("{PACKAGE_URL}/v{VERSION}/{name}");
        let path = format!("{CACHE_DIR}/{name}");
        if !fs::read(&path).is_ok_and(|b| crate::publish::sha256(&b) == *sum) {
            let body = match runtime::download(&url) {
                Ok(b) if crate::publish::sha256(&b) == *sum => b,
                Ok(_) => {
                    self.next_download = Some(Instant::now() + RETRY);
                    bail!("{url} doesn't match its SHA-256 ({sum})");
                }
                Err(e) => {
                    self.next_download = Some(Instant::now() + RETRY);
                    return Err(e);
                }
            };
            host::ensure_dir(CACHE_DIR, 0o755)?;
            host::put(&path, &body, 0o644)?;
        }
        eprintln!("bench: installing kube-bench {VERSION}");
        let status = Command::new("dpkg")
            .args(["-i", &path])
            .env("DEBIAN_FRONTEND", "noninteractive")
            .status()
            .ctx("run dpkg")?;
        if !status.success() {
            bail!("dpkg -i {path} failed ({status})");
        }
        let _ = fs::remove_file(&path);
        self.next_download = None;
        Ok(())
    }
}

/// What one run checks.
struct Plan {
    targets: Vec<String>,
    /// k3s's unit on this node.
    unit: &'static str,
    controller: bool,
}

/// What [`STATE_PATH`] keeps.
#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    /// When the last run started, in seconds since the epoch.
    #[serde(default)]
    last_run: u64,
    #[serde(default)]
    version: String,
    #[serde(default)]
    benchmark: String,
    #[serde(default)]
    targets: Vec<String>,
    /// Every check that passed on this node so far.
    #[serde(default)]
    passed: BTreeSet<String>,
}

impl State {
    fn load(path: &str) -> State {
        fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, path: &str) -> Result<()> {
        host::ensure_dir(STATE_DIR, 0o755)?;
        let body = serde_json::to_vec_pretty(self).ctx("encode the bench state")?;
        host::put(path, &body, 0o644).map(|_| ())
    }

    /// Whether a run is due at `now`: [`INTERVAL`] after the last, or
    /// what it would check changed since.
    fn due(&self, plan: &Plan, now: u64) -> bool {
        self.version != VERSION
            || self.benchmark != BENCHMARK
            || self.targets != plan.targets
            || now.saturating_sub(self.last_run) >= INTERVAL.as_secs()
    }
}

/// kube-bench's `--json` report, the parts used here.
#[derive(Debug, Deserialize)]
struct Report {
    #[serde(rename = "Controls", default)]
    controls: Vec<Control>,
}

#[derive(Debug, Deserialize)]
struct Control {
    #[serde(default)]
    node_type: String,
    #[serde(default)]
    tests: Vec<Group>,
}

#[derive(Debug, Deserialize)]
struct Group {
    #[serde(default)]
    results: Vec<Check>,
}

#[derive(Debug, Deserialize)]
struct Check {
    test_number: String,
    #[serde(default)]
    test_desc: String,
    status: String,
    #[serde(default)]
    scored: bool,
    #[serde(default)]
    actual_value: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    remediation: String,
}

/// One run: kube-bench, its results in the journal, the state saved. Its
/// summary line, for the daemon's log.
fn run(plan: &Plan, mut state: State) -> Result<String> {
    let started = unix_now();
    let clock = Instant::now();
    let blind = blind(plan);
    let report = kube_bench(plan)?;
    let entries = entries(&report, &state.passed, blind, started);
    for fields in &entries {
        journal_send(fields)?;
    }
    let counts = Counts::of(&entries);
    let summary = summary(plan, &counts, blind, clock.elapsed(), started);
    journal_send(&summary)?;
    for check in report
        .controls
        .iter()
        .flat_map(|c| &c.tests)
        .flat_map(|g| &g.results)
    {
        if check.status == "PASS" {
            state.passed.insert(check.test_number.clone());
        }
    }
    state.last_run = started;
    state.version = VERSION.into();
    state.benchmark = BENCHMARK.into();
    state.targets = plan.targets.clone();
    state.save(STATE_PATH)?;
    Ok(summary
        .iter()
        .find(|(k, _)| *k == "MESSAGE")
        .map(|(_, v)| v.clone())
        .unwrap_or_default())
}

/// Run kube-bench at the lowest priority, at most [`TIMEOUT`]: its report.
fn kube_bench(plan: &Plan) -> Result<Report> {
    let mut cmd = Command::new("nice");
    cmd.args(["-n", "19", "ionice", "-c", "3", BINARY, "run"])
        .args(["--config-dir", CONFIG_DIR, "--benchmark", BENCHMARK])
        .args(["--targets", &plan.targets.join(","), "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if plan.controller {
        // The policy checks ask the cluster with kubectl, as its admin.
        cmd.env("KUBECONFIG", "/etc/rancher/k3s/k3s.yaml");
    }
    let mut child = cmd.spawn().ctx("run kube-bench")?;
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        })
    };
    let out = drain(child.stdout.take().map(|p| Box::new(p) as _));
    let err = drain(child.stderr.take().map(|p| Box::new(p) as _));
    let deadline = Instant::now() + TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().ctx("wait for kube-bench")? {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "kube-bench took over {}s and was stopped",
                TIMEOUT.as_secs()
            );
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    let out = out.join().unwrap_or_default();
    let err = err.join().unwrap_or_default();
    serde_json::from_slice::<Report>(&out).map_err(|e| {
        let said = String::from_utf8_lossy(&err);
        let last = said
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        err!("kube-bench ({status}) gave no report ({e}): {last}")
    })
}

/// Whether the journal no longer has the lines of k3s the profile reads
/// the components' flags from: the API server's and the kubelet's on a
/// controller, the kubelet's on a worker.
fn blind(plan: &Plan) -> bool {
    let mut wanted = vec!["Running kubelet "];
    if plan.controller {
        wanted.push("Running kube-apiserver ");
    }
    let Ok(mut child) = Command::new("journalctl")
        .args([
            "-m",
            "-u",
            "k3s",
            "-u",
            "k3s-agent",
            "-o",
            "cat",
            "--no-pager",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let Some(out) = child.stdout.take() else {
        return false;
    };
    for line in BufReader::new(out).lines().map_while(std::io::Result::ok) {
        wanted.retain(|w| !line.contains(w));
        if wanted.is_empty() {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    !wanted.is_empty()
}

/// Each check's journal entry: its fields, `MESSAGE` and `PRIORITY` among
/// them.
fn entries(
    report: &Report,
    passed: &BTreeSet<String>,
    blind: bool,
    run: u64,
) -> Vec<Vec<(&'static str, String)>> {
    let mut entries = Vec::new();
    for control in &report.controls {
        for check in control.tests.iter().flat_map(|g| &g.results) {
            let id = &check.test_number;
            let known = KNOWN.iter().find(|(k, _)| k == id).map(|(_, why)| *why);
            let failed = check.status == "FAIL";
            let regressed = failed && !blind && known.is_none() && passed.contains(id);
            let priority = match (failed, regressed, known) {
                (true, true, _) => "3",
                (true, false, None) => "4",
                (true, false, Some(_)) => "5",
                _ => "6",
            };
            let mut fields = vec![
                (
                    "MESSAGE",
                    format!("{} {id} {}", check.status, check.test_desc),
                ),
                ("PRIORITY", priority.to_string()),
                ("BENCH_BENCHMARK", BENCHMARK.to_string()),
                ("BENCH_RUN", run.to_string()),
                ("BENCH_TARGET", control.node_type.clone()),
                ("BENCH_ID", id.clone()),
                ("BENCH_STATUS", check.status.clone()),
                ("BENCH_SCORED", check.scored.to_string()),
                ("BENCH_TEXT", check.test_desc.clone()),
            ];
            if regressed {
                fields.push(("BENCH_REGRESSED", "true".into()));
            }
            if let Some(why) = known {
                fields.push(("BENCH_KNOWN", why.into()));
            }
            if failed {
                for (name, value) in [
                    ("BENCH_ACTUAL", &check.actual_value),
                    ("BENCH_REASON", &check.reason),
                    ("BENCH_REMEDIATION", &check.remediation),
                ] {
                    if !value.trim().is_empty() {
                        fields.push((name, cut(value.trim(), FIELD_MAX)));
                    }
                }
            }
            entries.push(fields);
        }
    }
    entries
}

/// How a run's checks came out.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    pass: usize,
    /// Failures but the known ones.
    fail: usize,
    known: usize,
    warn: usize,
    info: usize,
    regressed: usize,
}

impl Counts {
    fn of(entries: &[Vec<(&'static str, String)>]) -> Counts {
        let mut c = Counts::default();
        for fields in entries {
            let has = |name: &str| fields.iter().any(|(k, _)| *k == name);
            let status = fields
                .iter()
                .find(|(k, _)| *k == "BENCH_STATUS")
                .map(|(_, v)| v.as_str());
            match status {
                Some("PASS") => c.pass += 1,
                Some("FAIL") if has("BENCH_KNOWN") => c.known += 1,
                Some("FAIL") => c.fail += 1,
                Some("WARN") => c.warn += 1,
                _ => c.info += 1,
            }
            if has("BENCH_REGRESSED") {
                c.regressed += 1;
            }
        }
        c
    }
}

/// The run's summary entry.
fn summary(
    plan: &Plan,
    c: &Counts,
    blind: bool,
    took: Duration,
    run: u64,
) -> Vec<(&'static str, String)> {
    let mut message = format!(
        "kube-bench {BENCHMARK} ({}): {} pass, {} fail, {} known, {} warn, {} info, {} regressed",
        plan.targets.join(", "),
        c.pass,
        c.fail,
        c.known,
        c.warn,
        c.info,
        c.regressed
    );
    if blind {
        message.push_str(
            "; the journal no longer has k3s's start, so the checks of its flags \
             can't tell and none counts as regressed",
        );
    }
    vec![
        ("MESSAGE", message),
        (
            "PRIORITY",
            if c.regressed > 0 { "3" } else { "6" }.to_string(),
        ),
        ("BENCH_SUMMARY", "true".into()),
        ("BENCH_BENCHMARK", BENCHMARK.into()),
        ("BENCH_VERSION", VERSION.into()),
        ("BENCH_RUN", run.to_string()),
        ("BENCH_TARGETS", plan.targets.join(",")),
        ("BENCH_PASS", c.pass.to_string()),
        ("BENCH_FAIL", c.fail.to_string()),
        // Not BENCH_KNOWN and BENCH_REGRESSED: a check's say why and true.
        ("BENCH_KNOWN_FAIL", c.known.to_string()),
        ("BENCH_WARN", c.warn.to_string()),
        ("BENCH_INFO", c.info.to_string()),
        ("BENCH_REGRESSIONS", c.regressed.to_string()),
        ("BENCH_BLIND", blind.to_string()),
        ("BENCH_SECONDS", took.as_secs().to_string()),
    ]
}

/// One journal entry with `fields` and [`IDENTIFIER`], in journald's
/// native protocol, every value with its length so any byte may be in it.
fn journal_send(fields: &[(&str, String)]) -> Result<()> {
    let sock = UnixDatagram::unbound().ctx("make a socket for the journal")?;
    sock.send_to(&encode(fields), JOURNAL_SOCKET)
        .with_ctx(|| format!("write to the journal ({JOURNAL_SOCKET})"))?;
    Ok(())
}

fn encode(fields: &[(&str, String)]) -> Vec<u8> {
    let mut buf = Vec::new();
    let identifier = [("SYSLOG_IDENTIFIER", IDENTIFIER.to_string())];
    for (name, value) in identifier.iter().chain(fields) {
        buf.extend_from_slice(name.as_bytes());
        buf.push(b'\n');
        buf.extend_from_slice(&(value.len() as u64).to_le_bytes());
        buf.extend_from_slice(value.as_bytes());
        buf.push(b'\n');
    }
    buf
}

/// `s` cut to at most `max` bytes, on a character boundary.
fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// How long `unit` has been active, if it is.
fn up_for(unit: &str) -> Option<Duration> {
    let out = Command::new("systemctl")
        .args([
            "show",
            unit,
            "-p",
            "ActiveState",
            "-p",
            "ActiveEnterTimestampMonotonic",
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let value = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .map(str::trim)
    };
    if value("ActiveState")? != "active" {
        return None;
    }
    let since: u64 = value("ActiveEnterTimestampMonotonic")?.parse().ok()?;
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes into the timespec given.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return None;
    }
    let now = now.tv_sec as u64 * 1_000_000 + now.tv_nsec as u64 / 1000;
    Some(Duration::from_micros(now.saturating_sub(since)))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Report {
        serde_json::from_value(serde_json::json!({
            "Controls": [{
                "id": "1", "node_type": "master",
                "tests": [{"section": "1.2", "results": [
                    {"test_number": "1.2.1", "test_desc": "Ensure that the --anonymous-auth argument is set to false (Automated)",
                     "status": "FAIL", "scored": true, "actual_value": "", "reason": "failed to run",
                     "remediation": "By default, K3s sets the --anonymous-auth argument to false."},
                    {"test_number": "1.2.2", "test_desc": "Ensure that the --token-auth-file parameter is not set (Automated)",
                     "status": "PASS", "scored": true},
                    {"test_number": "1.2.3", "test_desc": "Ensure that the --DenyServiceExternalIPs is set (Manual)",
                     "status": "WARN", "scored": false},
                ]}],
            }, {
                "id": "4", "node_type": "node",
                "tests": [{"section": "4.2", "results": [
                    {"test_number": "4.2.4", "test_desc": "Verify that if defined, the --read-only-port argument is set to 0 (Automated)",
                     "status": "FAIL", "scored": true, "actual_value": "--read-only-port=0\""},
                    {"test_number": "4.2.7", "test_desc": "Ensure that the --hostname-override argument is not set (Automated)",
                     "status": "INFO", "scored": true},
                ]}],
            }],
            "Totals": {"total_pass": 1},
        }))
        .unwrap()
    }

    fn field<'a>(fields: &'a [(&str, String)], name: &str) -> Option<&'a str> {
        fields
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn the_module_is_called_bench() {
        assert_eq!(Bench::default().name(), "bench");
    }

    #[test]
    fn every_architecture_has_a_package_sum() {
        for (arch, deb, sum) in PACKAGES {
            assert!(["x86_64", "aarch64"].contains(&arch));
            assert!(["amd64", "arm64"].contains(&deb));
            assert_eq!(sum.len(), 64, "{arch}");
            assert!(sum.chars().all(|c| c.is_ascii_hexdigit()), "{arch}");
        }
    }

    #[test]
    fn a_controller_checks_its_control_plane_a_worker_its_node() {
        let controller = kube::Settings {
            enabled: true,
            cluster_init: true,
            ..Default::default()
        };
        assert_eq!(
            targets(&controller),
            ["master", "etcd", "controlplane", "node", "policies"]
        );
        let worker = kube::Settings {
            enabled: true,
            agent: true,
            ..Default::default()
        };
        assert_eq!(targets(&worker), ["node"]);
    }

    #[test]
    fn a_check_that_passed_before_and_fails_now_is_regressed() {
        let passed: BTreeSet<String> = ["1.2.1".to_string(), "4.2.4".to_string()].into();
        let entries = entries(&report(), &passed, false, 42);
        assert_eq!(entries.len(), 5);
        let anon = &entries[0];
        assert_eq!(
            field(anon, "MESSAGE"),
            Some(
                "FAIL 1.2.1 Ensure that the --anonymous-auth argument is set to false (Automated)"
            )
        );
        assert_eq!(field(anon, "BENCH_ID"), Some("1.2.1"));
        assert_eq!(field(anon, "BENCH_TARGET"), Some("master"));
        assert_eq!(field(anon, "BENCH_STATUS"), Some("FAIL"));
        assert_eq!(field(anon, "BENCH_REGRESSED"), Some("true"));
        assert_eq!(field(anon, "BENCH_RUN"), Some("42"));
        assert_eq!(field(anon, "PRIORITY"), Some("3"));
        assert_eq!(field(anon, "BENCH_REASON"), Some("failed to run"));
        assert!(field(anon, "BENCH_ACTUAL").is_none());
        // A pass carries no remediation.
        assert!(field(&entries[1], "BENCH_REMEDIATION").is_none());
        assert!(field(&entries[1], "BENCH_REGRESSED").is_none());
        // A known one never regresses, whatever passed.
        let known = &entries[3];
        assert!(field(known, "BENCH_KNOWN").is_some());
        assert!(field(known, "BENCH_REGRESSED").is_none());
        assert_eq!(field(known, "PRIORITY"), Some("5"));
        assert_eq!(
            Counts::of(&entries),
            Counts {
                pass: 1,
                fail: 1,
                known: 1,
                warn: 1,
                info: 1,
                regressed: 1
            }
        );
    }

    #[test]
    fn a_failure_that_never_passed_or_a_blind_run_isnt_regressed() {
        let none = entries(&report(), &BTreeSet::new(), false, 0);
        assert!(field(&none[0], "BENCH_REGRESSED").is_none());
        assert_eq!(field(&none[0], "PRIORITY"), Some("4"));
        let passed: BTreeSet<String> = ["1.2.1".to_string()].into();
        let blind = entries(&report(), &passed, true, 0);
        assert!(field(&blind[0], "BENCH_REGRESSED").is_none());
    }

    #[test]
    fn a_run_is_due_after_the_interval_or_a_change() {
        let plan = Plan {
            targets: vec!["node".into()],
            unit: "k3s-agent",
            controller: false,
        };
        let state = State {
            last_run: 1000,
            version: VERSION.into(),
            benchmark: BENCHMARK.into(),
            targets: vec!["node".into()],
            passed: BTreeSet::new(),
        };
        assert!(!state.due(&plan, 1000 + INTERVAL.as_secs() - 1));
        assert!(state.due(&plan, 1000 + INTERVAL.as_secs()));
        let older = State {
            version: "0.16.0".into(),
            ..state
        };
        assert!(older.due(&plan, 1001));
        assert!(State::default().due(&plan, 0));
    }

    #[test]
    fn the_summary_counts_the_run() {
        let plan = Plan {
            targets: vec!["master".into(), "node".into()],
            unit: "k3s",
            controller: true,
        };
        let c = Counts {
            pass: 64,
            fail: 2,
            known: 1,
            warn: 50,
            info: 14,
            regressed: 0,
        };
        let s = summary(&plan, &c, false, Duration::from_secs(130), 7);
        assert_eq!(
            field(&s, "MESSAGE"),
            Some(
                "kube-bench k3s-cis-1.11 (master, node): 64 pass, 2 fail, 1 known, 50 warn, 14 info, 0 regressed"
            )
        );
        assert_eq!(field(&s, "BENCH_SUMMARY"), Some("true"));
        assert_eq!(field(&s, "BENCH_TARGETS"), Some("master,node"));
        assert_eq!(field(&s, "PRIORITY"), Some("6"));
        let blind = summary(&plan, &c, true, Duration::ZERO, 7);
        assert!(
            field(&blind, "MESSAGE")
                .unwrap()
                .contains("journal no longer")
        );
        assert_eq!(field(&blind, "BENCH_BLIND"), Some("true"));
    }

    #[test]
    fn entries_go_to_the_journal_length_prefixed() {
        let buf = encode(&[("MESSAGE", "a\nb".into())]);
        let mut want = b"SYSLOG_IDENTIFIER\n".to_vec();
        want.extend_from_slice(&10u64.to_le_bytes());
        want.extend_from_slice(b"kube-bench\nMESSAGE\n");
        want.extend_from_slice(&3u64.to_le_bytes());
        want.extend_from_slice(b"a\nb\n");
        assert_eq!(buf, want);
    }

    #[test]
    fn long_values_are_cut_on_a_character() {
        assert_eq!(cut("abc", 5), "abc");
        assert_eq!(cut("aé", 2), "a...");
    }
}
