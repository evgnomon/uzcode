// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The admin shell, as a daemon module: on a bastion, a shell from the
//! console for cluster admin work, carried by the relay (see
//! [`crate::relay`]) like the shells into workspaces, with nothing to
//! install on the admin's machine and nothing listening on the host.
//!
//! A bastion is a host that passes ports on (`gateway` in
//! /etc/uz/config.toml): the one way in for the people who run the
//! cluster. Elsewhere the module is off, and says so in the heartbeat,
//! so the console offers the shell on bastions only.
//!
//! The shell logs in as [`USER`], an account of its own without root and
//! without a password, which the module makes when it isn't there. Every
//! session is recorded by the daemon (root) into [`LOG_DIR`], which that
//! account can't read or change: one asciicast file per session, with who
//! opened it from the console, what was typed and what the terminal
//! showed. These are the bastion's session logs (#7 ships them off the
//! host).

use std::path::Path;
use std::process::{Command, Stdio};

use crate::config::{self, Config};
use crate::daemon::{Module, host};
use crate::error::{Context, Result};

/// The account admin shells log in as.
pub const USER: &str = "admin";

/// Where the sessions are recorded, root's only.
pub const LOG_DIR: &str = "/var/log/uzcode/sessions";

/// Whether this host offers admin shells: it is a bastion.
pub fn offered() -> bool {
    Config::load(config::DEFAULT_PATH).is_ok_and(|c| !c.gateway.is_empty())
}

#[derive(Default)]
pub struct Shell {
    /// Whether it was on when it last converged, so a change is said once.
    on: Option<bool>,
}

impl Module for Shell {
    fn name(&self) -> &'static str {
        "shell"
    }

    fn on(&self) -> bool {
        self.on == Some(true)
    }

    fn reconcile(&mut self, force: bool) -> Result<()> {
        let on = offered();
        let changed = self.on != Some(on);
        self.on = Some(on);
        if !on {
            if changed || force {
                eprintln!("shell: off; a bastion (a host with `gateway` set) takes admin shells");
            }
            return Ok(());
        }
        host::ensure_dir("/var/log/uzcode", 0o755)?;
        host::ensure_dir(LOG_DIR, 0o700)?;
        let made = ensure_user(USER)?;
        if changed || force || made {
            eprintln!(
                "shell: admin shells from the console log in as {USER}, recorded in {LOG_DIR}"
            );
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Make account `user`, with a home and bash and no password, unless it is
/// there; whether it was made.
fn ensure_user(user: &str) -> Result<bool> {
    let known = Command::new("id")
        .args(["-u", user])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ctx("run id")?;
    if known.success() {
        return Ok(false);
    }
    let shell = if Path::new("/bin/bash").exists() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    let out = Command::new("useradd")
        .args(["--create-home", "--user-group", "--shell", shell])
        .args(["--comment", "uzcode admin shell", user])
        .stdin(Stdio::null())
        .output()
        .ctx("run useradd")?;
    if !out.status.success() {
        bail!(
            "make the account {user}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    eprintln!("shell: made the account {user}");
    Ok(true)
}
