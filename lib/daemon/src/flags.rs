// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! A tiny command-line flag parser with the same surface uz net mesh's users
//! already type: single-dash long flags (`-config PATH`, `-force`),
//! `-flag=value` too, and parsing that stops at the first non-flag
//! argument so `uz net mesh forward NAME tcp 443` works unchanged.

use std::collections::HashMap;

use serde_yaml::Value;

use crate::error::{Error, Result};

/// Whether a command line asks for help: `-h`, `--help` or `-help`
/// anywhere before a `--`. Commands check it before doing anything, so
/// asking a command for help never runs it.
pub fn wants_help(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| matches!(arg.as_str(), "-h" | "--help" | "-help"))
}

/// The part of a usage text about one subcommand: every line starting
/// with `start` (e.g. `"  enable "`), each with the more indented lines
/// under it. Empty when the usage has no such line.
pub fn usage_of(usage: &str, start: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in usage.lines() {
        if line.starts_with(start) {
            inside = true;
        } else if !(inside && line.starts_with("   ")) {
            inside = false;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Str,
    Int,
    Bool,
}

pub struct FlagSet {
    name: String,
    kinds: HashMap<String, Kind>,
    values: HashMap<String, String>,
    args: Vec<String>,
}

impl FlagSet {
    pub fn new(name: &str) -> FlagSet {
        FlagSet {
            name: name.to_string(),
            kinds: HashMap::new(),
            values: HashMap::new(),
            args: Vec::new(),
        }
    }

    pub fn string(&mut self, name: &str, default: &str) -> &mut Self {
        self.define(name, Kind::Str, default)
    }

    pub fn int(&mut self, name: &str, default: i64) -> &mut Self {
        self.define(name, Kind::Int, &default.to_string())
    }

    pub fn bool(&mut self, name: &str, default: bool) -> &mut Self {
        self.define(name, Kind::Bool, &default.to_string())
    }

    fn define(&mut self, name: &str, kind: Kind, default: &str) -> &mut Self {
        self.kinds.insert(name.to_string(), kind);
        self.values.insert(name.to_string(), default.to_string());
        self
    }

    /// Parse args, leaving everything from the first non-flag argument
    /// onwards as positional arguments.
    pub fn parse(&mut self, args: &[String]) -> Result<()> {
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                i += 1;
                break;
            }
            if arg.len() < 2 || !arg.starts_with('-') {
                break;
            }

            let body = arg.trim_start_matches('-');
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (body.to_string(), None),
            };

            let kind = *self
                .kinds
                .get(&name)
                .ok_or_else(|| Error(format!("flag provided but not defined: -{name}")))?;

            let value = match (kind, inline) {
                (_, Some(v)) => v,
                (Kind::Bool, None) => "true".to_string(),
                (_, None) => {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| Error(format!("flag needs an argument: -{name}")))?
                }
            };

            if kind == Kind::Int && value.parse::<i64>().is_err() {
                return Err(Error(format!(
                    "invalid value {value:?} for flag -{name}: parse error"
                )));
            }
            if kind == Kind::Bool && value.parse::<bool>().is_err() {
                return Err(Error(format!(
                    "invalid boolean value {value:?} for -{name}"
                )));
            }

            self.values.insert(name, value);
            i += 1;
        }

        self.args = args[i..].to_vec();
        Ok(())
    }

    pub fn get_str(&self, name: &str) -> String {
        self.values
            .get(name)
            .cloned()
            .unwrap_or_else(|| panic!("{}: undefined flag -{name}", self.name))
    }

    pub fn get_int(&self, name: &str) -> i64 {
        self.get_str(name).parse().unwrap_or(0)
    }

    pub fn get_bool(&self, name: &str) -> bool {
        self.get_str(name).parse().unwrap_or(false)
    }

    pub fn nargs(&self) -> usize {
        self.args.len()
    }

    pub fn arg(&self, i: usize) -> String {
        self.args.get(i).cloned().unwrap_or_default()
    }
}

/// Whether `flag` (`--dry-run`) is on: on the command line, else
/// `UZ_DRY_RUN`, else `dry_run` under `uz:` in the user config
/// (`~/.config/uzcode/config.yaml`). `0`, `false`, `no`, `off` or empty
/// turn it off. What `uz::flag::on` is to the `uz` crate.
pub fn on(args: &[String], flag: &str) -> bool {
    if args.iter().any(|a| a == flag) {
        return true;
    }
    let name = flag.trim_start_matches('-').replace('-', "_");
    if let Ok(value) = std::env::var(format!("UZ_{}", name.to_uppercase())) {
        return truthy(&value);
    }
    let Ok(dir) = crate::inventory::find() else {
        return false;
    };
    let Some(config) = dir
        .parent()
        .and_then(|d| std::fs::read_to_string(d.join("config.yaml")).ok())
        .and_then(|body| serde_yaml::from_str::<Value>(&body).ok())
    else {
        return false;
    };
    match &config["uz"][name.as_str()] {
        Value::Bool(b) => *b,
        Value::String(s) => truthy(s),
        Value::Number(n) => n.as_f64() != Some(0.0),
        _ => false,
    }
}

fn truthy(value: &str) -> bool {
    !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "no" | "off"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn separate_and_inline_values_both_work() {
        let mut fs = FlagSet::new("t");
        fs.string("config", "/etc/uz/config.toml")
            .int("listen-port", 51820);
        fs.parse(&argv(&["-config", "/tmp/c.toml", "--listen-port=1234"]))
            .unwrap();
        assert_eq!(fs.get_str("config"), "/tmp/c.toml");
        assert_eq!(fs.get_int("listen-port"), 1234);
    }

    #[test]
    fn bools_stand_alone() {
        let mut fs = FlagSet::new("t");
        fs.bool("force", false);
        fs.parse(&argv(&["-force"])).unwrap();
        assert!(fs.get_bool("force"));
    }

    #[test]
    fn parsing_stops_at_the_first_positional() {
        let mut fs = FlagSet::new("t");
        fs.string("config", "");
        fs.parse(&argv(&["NAME", "-config", "x"])).unwrap();
        assert_eq!(fs.nargs(), 3);
        assert_eq!(fs.arg(0), "NAME");
        assert_eq!(fs.get_str("config"), "");
    }

    #[test]
    fn help_is_asked_for_anywhere_before_dashdash() {
        assert!(wants_help(&argv(&["-h"])));
        assert!(wants_help(&argv(&["web1", "--help"])));
        assert!(wants_help(&argv(&["-config", "x", "-help"])));
        assert!(!wants_help(&argv(&["web1", "--", "-h"])));
        assert!(!wants_help(&argv(&["web1", "help"])));
    }

    #[test]
    fn usage_of_takes_a_subcommands_lines() {
        let usage = "usage: x COMMAND\n\n  enable HOST --to C\n      --version V   a release\n  \
                     disable HOST\n      --purge\n  enable HOST --control\n\nHOST is a host.";
        assert_eq!(
            usage_of(usage, "  enable "),
            "  enable HOST --to C\n      --version V   a release\n  enable HOST --control\n"
        );
        assert_eq!(
            usage_of(usage, "  disable "),
            "  disable HOST\n      --purge\n"
        );
        assert_eq!(usage_of(usage, "  nope "), "");
    }

    #[test]
    fn unknown_flags_are_rejected() {
        let mut fs = FlagSet::new("t");
        assert!(fs.parse(&argv(&["-nope"])).is_err());
    }
}
