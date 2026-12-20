// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz daemon`, run from the control node: `install` (see
//! [`uz_daemon::install`]), `publish` (see [`uz_daemon::publish`]), `reload` (see [`uz_daemon::reload`]) and
//! `register` (see [`uz_daemon::register`]).

use std::process::ExitCode;

use uz_daemon::{install, publish, register, reload};

const USAGE: &str = "usage: uz-daemon-ctl install|publish|reload|register ARGS...";

/// A subcommand's entry point, as `uz_daemon` exposes it.
type Command = fn(&[String]) -> uz_daemon::error::Result<()>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (name, run): (&str, Command) = match args.first().map(String::as_str) {
        Some("install") => ("install", install::run),
        Some("reload") => ("reload", reload::run),
        Some("publish") => ("publish", publish::run),
        Some("register") => ("register", register::run),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    match run(&args[1..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("uz daemon {name}: error: {e}");
            ExitCode::FAILURE
        }
    }
}
