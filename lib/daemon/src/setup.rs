// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Putting things on the host `uzcoded` runs on. Neither command here
//! sets anything up - that is the daemon's job, done by its modules
//! whenever it runs (see [`crate::daemon`]).
//!
//! - `uzcoded setup` installs the daemon: this binary at [`BINARY_PATH`]
//!   and uzcode.service, enabled and started. It is what
//!   `uz daemon install` runs on the target after copying the binary
//!   there, and it needs nothing else on the host.
//! - `uzcoded join BUNDLE` hands each section of a [`Bundle`] to the
//!   module it belongs to, which puts its files in place, and reloads
//!   the daemon if anything changed - through its control socket, so it
//!   can say how each module took it.
//!
//! Each file is only written when it differs, and the service is
//! restarted or reloaded only if one was, so running either again is
//! cheap.

use std::fs;

use crate::bundle::Bundle;
use crate::daemon::{control, host, legacy, mesh};
use crate::error::{Context, Result};
use crate::{callhome, firewall, kube};

pub const BINARY_PATH: &str = "/usr/local/bin/uzcoded";
const CONFIG_DIR: &str = "/etc/uz";
const UNIT_PATH: &str = "/etc/systemd/system/uzcode.service";
const UNIT: &str = include_str!("../init/systemd/uzcode.service");

/// The unit's name before it became uzcode.service. Left behind, it
/// would be a second unit driving the same interface.
const OLD_UNITS: [&str; 1] = ["uc-daemon"];

/// Install the daemon on this host.
pub fn run() -> Result<()> {
    let mut restart = false;

    let exe = std::env::current_exe().ctx("locate uzcoded executable")?;
    let binary = fs::read(&exe).with_ctx(|| format!("read {}", exe.display()))?;
    restart |= host::put(BINARY_PATH, &binary, 0o755)?;

    // The old daemon is stopped first: running on while its settings are
    // gone, it would take them for "off" and stop k3s and the mesh.
    if legacy::has_old_config() {
        let _ = host::systemctl(&["stop", "uzcode"]);
        legacy::move_config();
        restart = true;
    }
    host::ensure_dir(CONFIG_DIR, 0o750)?;

    restart |= remove_old_unit()?;
    restart |= host::put(UNIT_PATH, UNIT.as_bytes(), 0o644)?;

    host::systemctl(&["daemon-reload"])?;
    host::systemctl(&["enable", "--quiet", "uzcode"])?;
    host::systemctl(&[if restart { "restart" } else { "start" }, "uzcode"])?;
    println!(
        "uzcode is {}",
        if restart { "restarted" } else { "running" }
    );
    Ok(())
}

/// Hand every section of the bundle at `bundle_path` to its module and
/// have the daemon pick the result up.
pub fn join(bundle_path: &str) -> Result<()> {
    let bundle = Bundle::load(bundle_path)?;
    let mut changed = false;
    if let Some(d) = &bundle.mesh {
        changed |= mesh::accept(d).ctx("mesh")?;
    }
    if let Some(s) = &bundle.firewall {
        changed |= firewall::accept(s).ctx("firewall")?;
    }
    if let Some(s) = &bundle.kube {
        changed |= kube::accept(s).ctx("kube")?;
    }
    if let Some(s) = &bundle.callhome {
        changed |= callhome::accept(s).ctx("callhome")?;
    }
    if let Some(s) = &bundle.address {
        changed |= crate::address::accept(s).ctx("address")?;
    }
    if let Some(s) = &bundle.ssh {
        changed |= crate::daemon::ssh::accept(s).ctx("ssh")?;
    }
    if let Some(s) = &bundle.checkin {
        changed |= crate::daemon::checkin::accept(s).ctx("checkin")?;
    }
    if let Some(s) = &bundle.shell {
        changed |= crate::daemon::shell::accept(s).ctx("shell")?;
    }

    if !changed {
        println!("{}: already up to date", bundle.host);
        return Ok(());
    }
    match control::request(control::SOCKET_PATH, "reload") {
        Ok(answer) => {
            println!("{}: delivered; uzcode reloaded", bundle.host);
            for line in answer.lines() {
                println!("  {line}");
            }
        }
        // Not running, or a daemon from before the control socket:
        // reload-or-restart does both, and also starts a stopped unit.
        Err(_) => {
            host::systemctl(&["reload-or-restart", "uzcode"]).ctx(
                "reload uzcode (is the daemon installed? `uz daemon install` puts it on the host)",
            )?;
            println!("{}: delivered; uzcode reloaded", bundle.host);
        }
    }
    Ok(())
}

/// Stop, disable and delete the pre-rename unit if it is still around.
/// The daemon moves what it left in place when it starts
/// ([`legacy::move_config`]).
fn remove_old_unit() -> Result<bool> {
    let mut removed = false;
    for unit in OLD_UNITS {
        let path = format!("/etc/systemd/system/{unit}.service");
        if !std::path::Path::new(&path).exists() {
            continue;
        }
        // It may already be stopped or broken; removing it is what matters.
        let _ = host::systemctl(&["disable", "--now", unit]);
        fs::remove_file(&path).with_ctx(|| format!("remove {path}"))?;
        println!("removed {path}");
        removed = true;
    }
    Ok(removed)
}
