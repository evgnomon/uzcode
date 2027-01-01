// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz net forget`: see [`uz_daemon::forget`].

use std::process::ExitCode;

use uz_daemon::error::Result;
use uz_daemon::{bail, err, flags, forget};

const USAGE: &str = "usage: uz net forget [--dry-run] [--quiet]

Forget the servers that left your clusters, on this machine, so whoever gets
one of their addresses next is a new machine to it. Your clusters say which
servers left and when. What uz wrote itself for one goes: its ssh entry, the
mesh's route to it, and that it's a Kubernetes node in the inventory. What you
wrote, or what isn't clear, stays and is listed. Your ssh settings are copied
to ~/.local/state/uzcode/ssh-copies first.

`uz sync -t net_forget` has it run every hour (or list net_forget under sync:
in config.yaml).

  --dry-run   say what would go and touch nothing (also UZ_DRY_RUN=1, or
              dry_run: true under uz: in config.yaml)
  --quiet     say only what went and what failed (also UZ_QUIET=1, or
              quiet: true)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("uz net forget: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    if args.first().map(String::as_str) == Some("--summary") {
        println!("forget the servers that left your clusters");
        return Ok(());
    }
    if flags::wants_help(args) {
        println!("{USAGE}");
        return Ok(());
    }
    if let Some(other) = args.iter().find(|a| *a != "--dry-run" && *a != "--quiet") {
        bail!("unknown argument {other:?}\n{USAGE}");
    }
    let home = std::env::var_os("HOME").ok_or_else(|| err!("no HOME"))?;
    forget::run(&forget::Options {
        home: home.into(),
        dry_run: flags::on(args, "--dry-run"),
        quiet: flags::on(args, "--quiet"),
    })
}
