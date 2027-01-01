// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz` — the top level uzcode command.
//!
//! Like `git`, it holds no subcommand logic of its own: `uz secret ...` runs
//! the `uz-secret` executable, so new subcommands are added by dropping a
//! `uz-<name>` executable next to `uz` or anywhere on `PATH`. With no
//! command at all it is the coding agent, [`uz::chat`].

use std::collections::BTreeSet;
use std::process::{Command, ExitCode};
use uz::chat::Search;
use uz::dispatch::{self, is_executable, resolve, search_dirs};

const PREFIX: &str = "uz-";

/// Short names for commands: `uz ws` is `uz workspace`, `uz a` is `uz agent`.
const ALIASES: &[(&str, &str)] = &[("ws", "workspace"), ("a", "agent")];

/// The agent's options: `uz --ask --output --commands --no-shell --long-cache`, and the search engine.
const CHAT_FLAGS: &[&str] = &[
    "--ask",
    "--output",
    "--commands",
    "--no-shell",
    "--long-cache",
    "--no-subagents",
    "--drive",
    "--silent",
    "--ephemeral",
    "--parallel",
    "--exa",
    "--duckduckgo",
];

/// The search engines' flags.
const SEARCH_FLAGS: &[(&str, Search)] = &[
    ("--parallel", Search::Parallel),
    ("--exa", Search::Exa),
    ("--duckduckgo", Search::DuckDuckGo),
];

/// The agent's flags that take a value, `--subagent-model haiku` or
/// `--subagent-model=haiku`: the subagents' model, for all kinds or one
/// (`--subagent-model-explore`), and their effort; and the providers to take
/// a model from first (`--provider-order claude,openrouter`). uzcode's own
/// addresses (`--uzcode-repo`) are every command's, see `uz::endpoints`.
fn is_value_flag(flag: &str) -> bool {
    flag == "--subagent-effort"
        || flag == "--subagent-model"
        || flag == "--drive-repo"
        || flag == "--drive-name"
        || flag == "--drive-has"
        || flag == "--drive-jobs"
        || flag == "--forge"
        || flag == "--provider-order"
        || flag
            .strip_prefix("--subagent-model-")
            .is_some_and(|kind| !kind.is_empty() && kind.chars().all(|c| c.is_ascii_lowercase()))
}

/// Environment variables to set: names and values.
type Vars = Vec<(String, String)>;

/// The count in `-j10`, `--drive-jobs 10` for short.
fn short_jobs(arg: &str) -> Option<&str> {
    arg.strip_prefix("-j")
        .filter(|n| n.starts_with(|c: char| c.is_ascii_digit()))
}

/// `args` without the agent's flags that take a value, and those as the
/// `UZ_<FLAG>` variables they stand for; `None` when one has no value.
fn split_values(args: &[String]) -> Option<(Vec<String>, Vars)> {
    let (mut rest, mut values) = (Vec::new(), Vec::new());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let (flag, value) = match arg.split_once('=') {
            Some((flag, value)) if is_value_flag(flag) => (flag, value.to_string()),
            _ if is_value_flag(arg) => (arg.as_str(), args.next()?.clone()),
            _ if arg == "-j" => ("--drive-jobs", args.next()?.clone()),
            _ if let Some(n) = short_jobs(arg) => ("--drive-jobs", n.to_string()),
            _ => {
                rest.push(arg.clone());
                continue;
            }
        };
        let name = flag
            .trim_start_matches('-')
            .replace('-', "_")
            .to_uppercase();
        values.push((format!("UZ_{name}"), value));
    }
    Some((rest, values))
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Where uzcode itself is, given before any command: in the environment,
    // where the command it hands over to reads it.
    match uz::endpoints::take(args) {
        Ok((rest, values)) => {
            for (name, value) in values {
                // SAFETY: at the start of main, before any other thread runs.
                unsafe { std::env::set_var(name, value) };
            }
            args = rest;
        }
        Err(e) => {
            eprintln!("uz: {e}");
            return ExitCode::from(2);
        }
    }
    // The agent's flags with a value go in the environment, where
    // `uz::flag::value` reads them, the command line winning over what was
    // there; only for the agent, not for a command they came before.
    if let Some((rest, values)) = split_values(&args)
        && !values.is_empty()
        && rest.iter().all(|a| CHAT_FLAGS.contains(&a.as_str()))
    {
        if values.iter().any(|(name, _)| name == "UZ_DRIVE_JOBS") && !uz::flag::on(&rest, "--drive")
        {
            eprintln!("uz: -j is how many uz drive: give it with --drive");
            return ExitCode::from(2);
        }
        for (name, value) in values {
            // SAFETY: at the start of main, before any other thread runs.
            unsafe { std::env::set_var(name, value) };
        }
        args = rest;
    }
    // A session of `uz --remote` is always the chat, whatever says
    // `remote` or `tui` in the environment or config.
    let session = std::env::var_os(uz::chat::headless::FD_VAR).is_some();
    // `uz --remote`, the agent with no chat of its own, and `uz --tui`, the
    // chat with no agent of its own; each may also come from `UZ_REMOTE` or
    // `UZ_TUI` or the user config, with the agent's flags.
    let agent = args.iter().all(|a| CHAT_FLAGS.contains(&a.as_str()));
    let mode = |flag: &str| {
        !session && (args.iter().any(|a| a == flag) || agent && uz::flag::on(&[], flag))
    };
    if mode("--remote") {
        return uz::remote::server::main(&args);
    }
    if mode("--tui") {
        return uz::remote::tui::main(&args);
    }
    // No command is the agent. Each of its flags may also come from
    // `UZ_<FLAG>` or the user config, see `uz::flag`.
    if args.iter().all(|a| CHAT_FLAGS.contains(&a.as_str())) {
        let has = |flag: &str| uz::flag::on(&args, flag);
        let search = SEARCH_FLAGS.iter().find(|(f, _)| has(f)).map(|(_, s)| *s);
        uz::claude::LONG_CACHE.store(has("--long-cache"), std::sync::atomic::Ordering::Relaxed);
        uz::chat::NO_SUBAGENTS.store(has("--no-subagents"), std::sync::atomic::Ordering::Relaxed);
        if has("--drive")
            && let Some(why) = uz::chat::drive_has_problem()
        {
            eprintln!("uz: {why}");
            return ExitCode::from(2);
        }
        // `-j`: this uz only keeps that many others driving.
        if has("--drive") && !session && uz::chat::drive_child().is_none() {
            match uz::chat::drive_jobs() {
                Ok(Some(n)) => return uz::chat::drive_many(n, &args),
                Ok(None) => {}
                Err(why) => {
                    eprintln!("uz: {why}");
                    return ExitCode::from(2);
                }
            }
        }
        uz::chat::DRIVE.store(has("--drive"), std::sync::atomic::Ordering::Relaxed);
        uz::chat::SILENT.store(has("--silent"), std::sync::atomic::Ordering::Relaxed);
        uz::chat::EPHEMERAL.store(has("--ephemeral"), std::sync::atomic::Ordering::Relaxed);
        return uz::chat::main(
            has("--ask"),
            has("--output"),
            has("--commands"),
            // A session of `uz --remote` is only the chat: a TUI's lines go
            // to the model, never run as commands.
            !session && !has("--no-shell"),
            search,
        );
    }
    let subcommand = match args[0].as_str() {
        "help" | "-h" | "--help" => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        "--version" | "-v" => {
            println!("uz {}", env!("UZCODE_VERSION"));
            return ExitCode::SUCCESS;
        }
        arg if arg.starts_with('-') => {
            eprintln!("uz: unknown option '{arg}'");
            print_usage();
            return ExitCode::from(2);
        }
        arg => ALIASES
            .iter()
            .find(|(short, _)| *short == arg)
            .map_or(arg, |(_, long)| long)
            .to_string(),
    };

    let program = format!("{PREFIX}{subcommand}");
    if resolve(&program).is_none() {
        eprintln!("uz: '{subcommand}' is not a uz command. See 'uz help'.");
        return ExitCode::from(2);
    }
    dispatch::exec(&program, &args[1..])
}

fn print_usage() {
    println!(
        "Usage: uz --remote [--listen ADDR] [--new-url] [agent flags] | uz --tui [URL]\n       uz [--ask] [--output] [--commands] [--no-shell] [--long-cache] [--no-subagents] [--drive [--silent] [-j N] [--ephemeral] [--drive-name NAME] [--drive-has DEVICES] [--drive-repo REPO] [--forge URL]] [--subagent-model MODEL] [--subagent-effort LEVEL] [--provider-order P1,P2] [--parallel|--exa|--duckduckgo] | <command> [<args>]\n"
    );
    println!("With no command, uz is a coding agent: talk to it and it runs commands and");
    println!("edits files for you, through the providers in ~/.config/uzcode/agent.yaml:");
    println!("OpenRouter, any OpenAI-compatible API, a Claude subscription (`uz agent login");
    println!("claude`) or GitHub Copilot (`uz agent login copilot`). `uz agent model` lists");
    println!("the models of each one with a key; provider:, model: and effort: in the same");
    println!("file (or UZ_PROVIDER, UZ_MODEL, UZ_EFFORT) pick what it starts on, and naming");
    println!("a model there or in the chat saves it. A model more than one provider serves");
    println!("comes from the one model_providers: names for it, else the first of");
    println!("provider_order: (or `--provider-order claude,openrouter`) that has it.");
    println!("It runs them straight away, deletions included, and never asks;");
    println!("`uz --ask` (or UZ_ASK=1, or ask: true under uz: in config.yaml) asks");
    println!("before deleting files and before risky commands, like a git push.");
    println!("You see its answers; `uz --output` also shows what the commands print.");
    println!("Each command it runs shows as a few words on what it does, like");
    println!("`· list the rust files`; `uz --commands` shows the command line instead.");
    println!("A line that is a command, like `ls -al`, runs on the terminal straight");
    println!("away; `uz --no-shell` sends every line to the model instead.");
    println!("Your Claude subscription keeps the conversation cached for an hour; Claude on");
    println!("OpenRouter for five minutes, and `uz --long-cache` makes that an hour too.");
    println!("It hands looking around, web research, test runs and big changes side by");
    println!("side to subagents on a faster model, so your context stays small and cheap;");
    println!("`--subagent-model` (fast, balanced, strong, same or a model) and");
    println!("`--subagent-effort` pick theirs, and `uz --no-subagents` keeps it all on one.");
    println!("`uz --drive` turns it around: uz drives. It suggests what to do next, from");
    println!("what waits for you on the board (`uz work`) and what it learned about you,");
    println!("and runs the work packages you approved one by one, a fresh context for each,");
    println!("built only from the approved body and your answers (uz-drive's key comes from");
    println!("`uz work drive-key`). `--silent` only loops over the board: no suggestions,");
    println!(
        "and nothing printed but drive's own lines. Between them it asks the coming packages' questions ahead"
    );
    println!("and proposes what it found missing, for you to approve; nothing from Forgejo");
    println!("reaches its prompts. `--drive-repo` is the forge `uz work draft` reads issues");
    println!("from: host, host/owner or host/owner/name; else the origin of your repo.");
    println!("Run as many as you like, here or in workspaces (`uz ws up NAME --drive`): each");
    println!("takes a package of its own, and the board says which is on what, by the name");
    println!("of its machine or --drive-name. --forge is where it clones repositories from.");
    println!("`-j 4` (--drive-jobs) runs four here, silent, and keeps them running: one that");
    println!("ends is started again, on the new uz when one was installed. They build one at");
    println!("a time, and Ctrl-C stops them all.");
    println!("Each tests what it has (tools, clusters, secrets, OS and architecture) and gets");
    println!("only packages that need no more; `--drive-has hw:yubikey` names a device on it.");
    println!("`--ephemeral` (set in those workspaces) says it runs on a machine that's made");
    println!("new each time: removing files there needs no yes. Force pushes, and deleting");
    println!("branches, on other machines or from a cluster still wait for one.");
    println!("What it makes comes as a pull request by its own forge account, linked to the");
    println!("package; `uz work accept` merges it. Nothing else of drive's gets to main.");
    println!("Every flag can also be set as UZ_<FLAG> (UZ_NO_SHELL=1) or under `uz:` in");
    println!("config.yaml (no_shell: true); the command line wins, then the environment.");
    println!("Running uzcode yourself? --uzcode-site, --uzcode-api, --uzcode-repo,");
    println!("--uzcode-mirror, --uzcode-image and --uzcode-archive, before any command,");
    println!("point it at your own console, API, repository (releases and source), GitHub");
    println!("mirror, workspace image and apt archive instead of uzcode.ai's.");
    println!("--secrets-vault and --secrets-organization, there too, say which cluster's");
    println!("password vault uz's secrets are in, and which of its organizations (Workspace).");
    println!("It searches the web with Parallel, else Exa (their keys under search: in");
    println!("agent.yaml), else DuckDuckGo; `uz --exa` or `uz --duckduckgo` picks one.");
    println!("`uz --remote` runs it headless on another machine (or this one) and prints a");
    println!("URL; `uz --tui URL` pairs with it, with certificates both ways, and then is");
    println!("the chat for its sessions from wherever you are, tabs on the left.\n");
    let commands = discover();
    if commands.is_empty() {
        println!("No uz commands found on PATH.");
    } else {
        println!("Commands:");
        // A command with a short name is listed as `workspace, ws`.
        let labels: Vec<(&String, String)> = commands
            .iter()
            .map(
                |command| match ALIASES.iter().find(|(_, long)| long == command) {
                    Some((short, _)) => (command, format!("{command}, {short}")),
                    None => (command, command.clone()),
                },
            )
            .collect();
        let width = labels.iter().map(|(_, l)| l.len()).max().unwrap_or(0);
        for (command, label) in &labels {
            match summary(command) {
                Some(summary) => println!("  {label:width$}  {summary}"),
                None => println!("  {label}"),
            }
        }
        println!("\nRun 'uz <command> -h' for the options of a command.");
    }
}

/// One line describing a subcommand, as printed by `uz-<name> --summary`.
/// A subcommand that does not answer is still listed, just without a summary.
fn summary(command: &str) -> Option<String> {
    let path = resolve(&format!("{PREFIX}{command}"))?;
    let output = Command::new(path).arg("--summary").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let line = String::from_utf8(output.stdout).ok()?;
    let line = line.lines().next()?.trim();
    (!line.is_empty()).then(|| line.to_string())
}

/// Every `uz-<name>` executable reachable from the search path, deduplicated
/// and sorted for the help output. Names with a dash are the tools behind a
/// group's commands (`uz-db-pg` for `uz db pg`), listed by their group.
fn discover() -> BTreeSet<String> {
    let mut commands = BTreeSet::new();
    for dir in search_dirs() {
        let Ok(entries) = dir.read_dir() else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str().and_then(|n| n.strip_prefix(PREFIX)) else {
                continue;
            };
            if !name.is_empty() && !name.contains('-') && is_executable(&entry.path()) {
                commands.insert(name.to_string());
            }
        }
    }
    commands
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn the_subagent_flags_with_a_value_go_to_the_environment() {
        let line = "--ask --subagent-model haiku --subagent-effort=medium";
        let (rest, values) = split_values(&words(line)).unwrap();
        assert_eq!(rest, ["--ask"]);
        assert_eq!(
            values,
            [
                ("UZ_SUBAGENT_MODEL".to_string(), "haiku".to_string()),
                ("UZ_SUBAGENT_EFFORT".to_string(), "medium".to_string()),
            ]
        );
        let (_, values) = split_values(&words("--subagent-model-research strong")).unwrap();
        assert_eq!(values[0].0, "UZ_SUBAGENT_MODEL_RESEARCH");
        for line in ["--drive -j 10", "--drive -j10", "--drive-jobs=10 --drive"] {
            let (rest, values) = split_values(&words(line)).unwrap();
            assert_eq!(rest, ["--drive"], "{line}");
            assert_eq!(values, [("UZ_DRIVE_JOBS".to_string(), "10".to_string())]);
        }
        assert!(split_values(&words("--drive -j")).is_none());
        assert!(split_values(&words("--subagent-model")).is_none());
        let (rest, values) = split_values(&words("vm create --name x")).unwrap();
        assert_eq!((rest.len(), values.len()), (4, 0));
    }
}
