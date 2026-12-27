// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uzcoded run`: the uzcode daemon, the one long-running service on
//! every host (uzcode.service).
//!
//! What it does is the sum of its [`Module`]s. Each module owns one
//! thing the host can do - the WireGuard mesh, the firewall, Kubernetes,
//! the edge's logs and metrics, runtime detection, the gVisor sandbox, kube-bench, calling home, the relay for shells - and knows both what that thing needs and how to get the host there.
//! The daemon only drives them: it reconciles every module when it
//! starts, again on SIGHUP (`systemctl reload uzcode`) or a `reload` on
//! its control socket ([`control`], `uzcoded reload`, which also says
//! how each module did), and again every [`TICK`] so a module that was
//! waiting on something picks it up by itself. SIGTERM stops every
//! module and exits.
//!
//! A module never takes the daemon down. What it can't do yet is a note
//! in the journal and another try on the next tick; a real error is
//! logged the same way. Adding a feature is adding a module here, not a
//! new service or a new binary.

pub mod address;
pub mod bench;
pub mod callhome;
pub mod checkin;
pub mod control;
pub mod egress;
pub mod firewall;
pub mod host;
pub mod kube;
pub mod legacy;
pub mod logs;
pub mod mesh;
pub mod metrics;
pub mod quorum;
pub mod relay;
pub mod runtime;
pub mod sandbox;
pub mod shell;
pub mod signer;
pub mod ssh;

use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::Duration;

use crate::callhome::ModuleStatus;
use crate::error::Result;

/// How often every module is given another chance to converge.
const TICK: Duration = Duration::from_secs(60);

/// One thing the daemon does on a host.
pub trait Module {
    /// Short name, used to prefix everything the module logs.
    fn name(&self) -> &'static str;

    /// Bring the host towards what this module wants. `force` is set on
    /// start and on reload; otherwise a module may skip the work when
    /// nothing it depends on has changed since it last converged.
    fn reconcile(&mut self, force: bool) -> Result<()>;

    /// Whether the module does anything on this host, as of its last
    /// reconcile; one that is off says so in the heartbeat ("off").
    fn on(&self) -> bool {
        true
    }

    /// Undo what the module set up, when the daemon stops.
    fn stop(&mut self) -> Result<()>;
}

/// Every module, in the order they are reconciled.
fn modules() -> Vec<Box<dyn Module>> {
    vec![
        Box::new(mesh::Mesh::default()),
        Box::new(address::Address::default()),
        Box::new(firewall::Firewall::default()),
        Box::new(ssh::Ssh::default()),
        // After the mesh and ssh: a new bastion says they're up.
        Box::new(checkin::CheckIn::default()),
        // Before kube: a new node's containerd has gVisor from k3s's first
        // start (#30).
        Box::new(sandbox::Sandbox::default()),
        Box::new(kube::Kube::default()),
        // After kube: it keeps its key in the cluster, and the API server
        // it points kube at checks the admins' tokens with it (#152).
        Box::new(signer::Signer::default()),
        // After kube: it reads the Nodes with kube-proxy's credentials.
        Box::new(egress::Egress::default()),
        // After kube too: it asks the cluster where its logs go.
        Box::new(logs::Logs::default()),
        // After kube too: it asks the cluster who scrapes its metrics.
        Box::new(metrics::Metrics::default()),
        // Falco on every node (#31); its events go out with the logs.
        Box::new(runtime::Runtime::default()),
        // kube-bench every few hours (#32); its results go out with the logs.
        Box::new(bench::Bench::default()),
        // Before the relay, which carries its shells on a bastion.
        Box::new(shell::Shell::default()),
        Box::new(relay::Relay::default()),
        // Last, so its heartbeat says how every other module just did.
        Box::new(callhome::CallHome::default()),
    ]
}

/// How each module did the last time it was reconciled.
static STATUSES: Mutex<Vec<ModuleStatus>> = Mutex::new(Vec::new());

/// How each module did the last time it was reconciled, for the heartbeat.
pub fn statuses() -> Vec<ModuleStatus> {
    STATUSES.lock().map(|s| s.clone()).unwrap_or_default()
}

fn record(name: &str, result: &Result<()>, on: bool) {
    let status = ModuleStatus {
        name: name.to_string(),
        status: match (result, on) {
            (Err(_), _) => "error",
            (Ok(()), true) => "ok",
            (Ok(()), false) => "off",
        }
        .to_string(),
        detail: result.as_ref().err().map(|e| e.to_string()),
    };
    if let Ok(mut statuses) = STATUSES.lock() {
        match statuses.iter_mut().find(|s| s.name == name) {
            Some(old) => *old = status,
            None => statuses.push(status),
        }
    }
}

/// What wakes the loop up before the next tick.
pub enum Event {
    /// Converge every module now; answer the control-socket client, if
    /// the reload came from one, with how it went.
    Reload(Option<UnixStream>),
    Stop,
}

pub fn run() -> Result<()> {
    // Blocked before any thread starts, so every thread inherits it.
    let signals = Signals::block()?;
    let (events, rx) = mpsc::channel();
    signals.forward(events.clone());
    if let Err(e) = control::listen(control::SOCKET_PATH, events) {
        eprintln!("control: {e}; reload with SIGHUP only");
    }

    legacy::move_config();
    let mut modules = modules();
    eprintln!(
        "uzcoded {} running: {}",
        env!("UZCODE_VERSION"),
        modules
            .iter()
            .map(|m| m.name())
            .collect::<Vec<_>>()
            .join(", ")
    );

    let mut force = true;
    let mut first = true;
    let mut clients = Vec::new();
    loop {
        let report = reconcile(&mut modules, force);
        if std::mem::take(&mut first) {
            legacy::drop_old_chains();
        }
        for client in clients.drain(..) {
            control::reply(client, &report);
        }
        match rx.recv_timeout(TICK) {
            Ok(Event::Reload(client)) => {
                clients.extend(client);
                force = true;
            }
            Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => force = false,
        }
    }

    eprintln!("stopping");
    for m in modules.iter_mut().rev() {
        if let Err(e) = guarded(|| m.stop()) {
            eprintln!("{}: stop: {e}", m.name());
        }
    }
    let _ = std::fs::remove_file(control::SOCKET_PATH);
    Ok(())
}

/// Give every module a turn, logging what went wrong. Returns one line
/// per module for a control-socket client.
fn reconcile(modules: &mut [Box<dyn Module>], force: bool) -> String {
    let mut report = String::new();
    for m in modules.iter_mut() {
        let result = guarded(|| m.reconcile(force));
        record(m.name(), &result, m.on());
        match result {
            Ok(()) => report.push_str(&format!("{}: ok\n", m.name())),
            Err(e) => {
                eprintln!("{}: {e}; trying again in {}s", m.name(), TICK.as_secs());
                report.push_str(&format!("{}: error: {e}\n", m.name()));
            }
        }
    }
    report
}

/// Run a module's step, turning a panic into an error like any other: a
/// bug in one module (or a crate it uses) must not take the daemon, and
/// with it every other module, down. Nothing is shared across the
/// unwind but the module itself, which starts over on the next tick.
fn guarded(step: impl FnOnce() -> Result<()>) -> Result<()> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(step)).unwrap_or_else(|panic| {
        let what = panic
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown cause".into());
        Err(crate::error::Error(format!("panicked: {what}")))
    })
}

/// SIGHUP, SIGTERM and SIGINT, blocked so they queue up for
/// [`Signals::wait`] instead of killing the process. Child processes
/// start with an empty mask (std resets it), so apt-get and friends are
/// still interruptible.
struct Signals(libc::sigset_t);

impl Signals {
    fn block() -> Result<Signals> {
        // SAFETY: plain libc signal-set calls on a zeroed local set.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for sig in [libc::SIGHUP, libc::SIGTERM, libc::SIGINT] {
                libc::sigaddset(&mut set, sig);
            }
            if libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
                bail!("block signals: {}", std::io::Error::last_os_error());
            }
            Ok(Signals(set))
        }
    }

    /// The next signal to arrive within `timeout`, if any.
    fn wait(&self, timeout: Duration) -> Option<i32> {
        let ts = libc::timespec {
            tv_sec: timeout.as_secs() as _,
            tv_nsec: 0,
        };
        // SAFETY: the set was initialised in block(); siginfo may be null.
        let sig = unsafe { libc::sigtimedwait(&self.0, std::ptr::null_mut(), &ts) };
        (sig > 0).then_some(sig)
    }

    /// Turn signals into [`Event`]s from a thread of their own: SIGHUP
    /// is a reload, anything else a stop.
    fn forward(self, events: Sender<Event>) {
        std::thread::spawn(move || {
            loop {
                let event = match self.wait(TICK) {
                    None => continue,
                    Some(libc::SIGHUP) => {
                        eprintln!("reloading");
                        Event::Reload(None)
                    }
                    Some(_) => Event::Stop,
                };
                if events.send(event).is_err() {
                    return;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panicking_module_is_an_error_not_a_crash() {
        let result = guarded(|| panic!("no avx2"));
        let err = result.unwrap_err().to_string();
        assert!(err.contains("no avx2"), "{err}");
        assert!(guarded(|| Ok(())).is_ok());
    }

    #[test]
    fn a_blocked_signal_is_waited_for_not_delivered() {
        let signals = Signals::block().unwrap();
        assert_eq!(signals.wait(Duration::from_secs(0)), None);
        // SAFETY: SIGHUP is blocked on this thread, so it only queues.
        unsafe { libc::raise(libc::SIGHUP) };
        assert_eq!(signals.wait(Duration::from_secs(1)), Some(libc::SIGHUP));
    }
}
