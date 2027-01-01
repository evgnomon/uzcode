// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The `uz` command groups and the tools behind each command.
//!
//! Each group is run by its own `uz-<group>` executable. A tool is named
//! after the command that runs it, `uz db resources sync` runs
//! `uz-db-resources-yaml sync`, and can be run by that name directly too.

use crate::group::{Fallback, Group, Run, Sub};
use std::ffi::OsString;
use std::process::ExitCode;

const fn exec(name: &'static str, summary: &'static str, argv: &'static [&'static str]) -> Sub {
    Sub {
        name,
        summary,
        run: Run::Exec(argv),
    }
}

const fn group(name: &'static str, group: &'static Group) -> Sub {
    Sub {
        name,
        summary: group.summary,
        run: Run::Group(group),
    }
}

/// A group that is only a new name for one tool.
const fn alias(path: &'static str, summary: &'static str, argv: &'static [&'static str]) -> Group {
    Group {
        path,
        summary,
        commands: &[],
        fallback: Some(Fallback {
            argv,
            summary,
            bare: true,
        }),
    }
}

pub const ALL: &[&Group] = &[
    &IMAGE, &CERT, &DEB, &DB, &NET, &DAEMON, &VM, &NEW, &AGENT, &TERMINAL, &MAIL,
];

pub static IMAGE: Group = Group {
    path: "uz image",
    summary: "move, build and run container images",
    commands: &[
        exec(
            "push",
            "push images through the bastion to the registry",
            &["uz-image-push"],
        ),
        exec(
            "pull",
            "pull images through the bastion from the registry",
            &["uz-image-pull"],
        ),
        group("run", &IMAGE_RUN),
    ],
    fallback: None,
};

pub static IMAGE_RUN: Group = Group {
    path: "uz image run",
    summary: "run the workflow containers on the current directory",
    commands: &[exec(
        "barge",
        "run the barge container",
        &["uz-image-run-barge"],
    )],
    fallback: None,
};

pub static CERT: Group = Group {
    path: "uz secret cert",
    summary: "manage X.509 certificates and trust",
    commands: &[
        exec(
            "trust",
            "trust the CA serving a TLS endpoint",
            &["uz-secret-cert-trust"],
        ),
        group("p12", &CERT_P12),
    ],
    fallback: Some(Fallback {
        argv: &["uz-secret-cert-gen"],
        summary: "certgen's local CA, server and client certificates \
                  (init, server, client, list, show, verify, delete, nginx-config)",
        bare: false,
    }),
};

pub static CERT_P12: Group = Group {
    path: "uz secret cert p12",
    summary: "bundle zygote keys and certificates as PKCS#12",
    commands: &[exec(
        "fetch",
        "fetch the zygote CA and user certificates and bundle them",
        &["uz-secret-cert-p12-fetch"],
    )],
    fallback: Some(Fallback {
        argv: &["uz-secret-cert-p12-bundle"],
        summary: "KEYNAME bundles that function key and certificate",
        bare: true,
    }),
};

pub static DEB: Group = Group {
    path: "uz deb",
    summary: "build and publish Debian packages",
    commands: &[
        exec(
            "build",
            "make Debian packages into ./dist",
            &["uz-deb-build"],
        ),
        exec(
            "publish",
            "publish ./dist to the apt repository",
            &["uz-deb-publish"],
        ),
    ],
    fallback: None,
};

pub static DB: Group = Group {
    path: "uz db",
    summary: "run and manage local databases",
    commands: &[
        exec(
            "pg",
            "PostgreSQL instances, schemas and queries",
            &["uz-db-pg"],
        ),
        exec(
            "migrate",
            "apply SQL migrations to SQLite or PostgreSQL",
            &["uz-db-migrate"],
        ),
        group("resources", &DB_RESOURCES),
    ],
    fallback: None,
};

pub static DB_RESOURCES: Group = Group {
    path: "uz db resources",
    summary: "Kubernetes-style resources kept in PostgreSQL",
    commands: &[
        exec(
            "sync",
            "sync resource YAMLs into PostgreSQL",
            &["uz-db-resources-yaml", "sync"],
        ),
        exec(
            "dump",
            "write the stored resources back out",
            &["uz-db-resources-yaml", "dump"],
        ),
        exec(
            "configmap",
            "query and update ConfigMaps",
            &["uz-db-resources-configmap"],
        ),
        exec(
            "schema",
            "create the resources table with uz db pg",
            &["uz-db-resources-schema"],
        ),
        exec(
            "pods",
            "run pods from the stored resources with podman",
            &["uz-db-resources-pods"],
        ),
    ],
    fallback: None,
};

pub static NET: Group = Group {
    path: "uz net",
    summary: "mesh networks, VPNs and DNS",
    commands: &[
        exec(
            "mesh",
            "WireGuard mesh and port forwarding",
            &["uz-net-mesh"],
        ),
        exec("ipsec", "full-mesh strongSwan IPsec VPN", &["uz-net-ipsec"]),
        exec(
            "firewall",
            "default-deny inbound firewall on hosts",
            &["uz-net-firewall"],
        ),
        exec(
            "forget",
            "forget the servers that left your clusters",
            &["uz-net-forget"],
        ),
        exec(
            "dig",
            "print only the A records of a DNS lookup",
            &["uz-net-dig"],
        ),
    ],
    fallback: None,
};

pub static MAIL: Group = Group {
    path: "uz mail",
    summary: "read your mail and look after the mail server on your cluster",
    commands: &[
        exec(
            "pull",
            "fetch new mail from your accounts to this machine",
            &["uz-mail-pull"],
        ),
        exec(
            "view",
            "read the mail on this machine, the newest first, and reply to it",
            &["uz-mail-view"],
        ),
        exec(
            "send",
            "write a new mail, with attachments, and send it",
            &["uz-mail-send"],
        ),
        exec(
            "configure",
            "DNS, reverse DNS and Stalwart settings for trusted mail",
            &["uz-mail-configure"],
        ),
        exec(
            "settings",
            "IMAP and SMTP settings for mail apps",
            &["uz-mail-settings"],
        ),
        exec(
            "domain",
            "the domains the mail server takes mail for",
            &["uz-mail-domain"],
        ),
        exec(
            "account",
            "mail accounts, their passwords and aliases",
            &["uz-mail-account"],
        ),
    ],
    fallback: None,
};

pub static DAEMON: Group = Group {
    path: "uz daemon",
    summary: "install and reload the uzcode daemon on hosts",
    commands: &[
        exec(
            "install",
            "install the uzcode daemon on a host with systemd",
            &["uz-daemon-ctl", "install"],
        ),
        exec(
            "publish",
            "give a cluster's new nodes this checkout's uzcoded, without a release",
            &["uz-daemon-ctl", "publish"],
        ),
        exec(
            "reload",
            "have the daemon on hosts converge every module now",
            &["uz-daemon-ctl", "reload"],
        ),
        Sub {
            name: "register",
            summary: "have hosts call home to uzcode.ai",
            run: Run::Builtin(daemon_register),
        },
    ],
    fallback: None,
};

/// `uz daemon register`: `uz-daemon-ctl register`, with the uzcode.ai API
/// key also taken from the user config (its endpoint is in the environment
/// already, [`crate::endpoints::export`]). The command line is read there
/// and wins; the environment and config.yaml are read here.
fn daemon_register(args: &[OsString]) -> ExitCode {
    if let Some(key) = crate::flag::value(None, "--uzcode-api-key") {
        // SAFETY: single-threaded, right before exec.
        unsafe { std::env::set_var("UZ_UZCODE_API_KEY", key) };
    }
    crate::dispatch::exec(
        "uz-daemon-ctl",
        std::iter::once(OsString::from("register")).chain(args.iter().cloned()),
    )
}

pub static VM: Group = alias(
    "uz vm",
    "create and run virtual machines locally with KVM/QEMU or on Hetzner and UpCloud",
    &["uz-vm-local"],
);

pub static NEW: Group = Group {
    path: "uz new",
    summary: "scaffold scripts and units",
    commands: &[
        exec(
            "script",
            "an executable script with a shebang",
            &["uz-new-script"],
        ),
        exec("unit", "a systemd unit running a command", &["uz-new-unit"]),
    ],
    fallback: None,
};

pub static AGENT: Group = Group {
    path: "uz agent",
    summary: "log in, pick the model and run the HTTP backend and MCP server of the agent",
    commands: &[
        exec(
            "api",
            "HTTP backend: OTP auth, API keys, cloud servers, tasks and the chat UI",
            &["uz-agent-api"],
        ),
        exec(
            "mcp",
            "MCP server for operating the uzcode agent",
            &["uz-agent-mcp"],
        ),
        Sub {
            name: "usage",
            summary: "the OpenRouter usage and credits, and the Claude subscription usage, of the agent",
            run: Run::Builtin(agent_usage),
        },
        Sub {
            name: "login",
            summary: "log in with a Claude subscription or GitHub Copilot and save the token for the chat",
            run: Run::Builtin(agent_login),
        },
        Sub {
            name: "model",
            summary: "the models the agent can chat with: lists them, or makes the named one the one new uz sessions start on",
            run: Run::Builtin(agent_model),
        },
        Sub {
            name: "serve",
            summary: "the coding agent in a web page: uz on a terminal of its own, drawn by restty",
            run: Run::Builtin(crate::chat::serve::main),
        },
        Sub {
            name: "model-update",
            summary: "fetch every provider's model list again, for uz agent model and the chat",
            run: Run::Builtin(agent_model_update),
        },
        Sub {
            name: "compact",
            summary: "at a uz prompt: cut old tool output and summarize the earlier conversation",
            run: Run::Builtin(agent_compact),
        },
        Sub {
            name: "status",
            summary: "at a uz prompt: the model, effort and mode, and how much of the model's context the conversation has taken",
            run: Run::Builtin(agent_status),
        },
        Sub {
            name: "effort",
            summary: "how hard the model thinks: minimal, low, medium, high, xhigh or max, saved for new sessions",
            run: Run::Builtin(agent_effort),
        },
        Sub {
            name: "skill",
            summary: "turn the skills in .agents/skills and ~/.agents/skills on and off: the picker, or NAME on and -NAME off, saved for new sessions",
            run: Run::Builtin(agent_skill),
        },
        Sub {
            name: "export",
            summary: "at a uz prompt: write the conversation to a file, to import later",
            run: Run::Builtin(agent_export),
        },
        Sub {
            name: "session",
            summary: "the sessions uz saved, with when and where: check one out again, in the directory it was in",
            run: Run::Builtin(agent_session),
        },
        Sub {
            name: "import",
            summary: "carry on from an exported conversation: in a new session, or the one at the prompt",
            run: Run::Builtin(agent_import),
        },
        Sub {
            name: "rewind",
            summary: "at a uz prompt: go back to before an earlier line and edit it again",
            run: Run::Builtin(agent_rewind),
        },
        Sub {
            name: "exit",
            summary: "at a uz prompt: leave uz",
            run: Run::Builtin(agent_exit),
        },
        Sub {
            name: "quit",
            summary: "at a uz prompt: leave uz, like exit",
            run: Run::Builtin(agent_quit),
        },
    ],
    fallback: None,
};

/// `uz agent login claude|copilot [--name NAME] [--print]`: the Claude
/// subscription's token, or a GitHub token for Copilot, saved as the key of
/// the provider of that name (`claude`, `copilot`) in `agent.yaml`.
fn agent_login(args: &[OsString]) -> ExitCode {
    let usage = "usage: uz agent login claude|copilot [--name NAME] [--print]";
    let mut args = args.iter().map(|a| a.to_string_lossy().into_owned());
    let (mut kind, mut name, mut print) = (None, None, false);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{usage}\n");
                println!("claude: logs in with your Claude subscription (Pro or Max).");
                println!(
                    "copilot: logs in to GitHub with a device code; the account needs Copilot."
                );
                println!(
                    "The token is saved as the api_key of the provider of that name in {},",
                    crate::providers::path().display()
                );
                println!(
                    "or of NAME with --name, for a second account. `uz` then offers its models"
                );
                println!(
                    "in `uz agent model`, next to the other providers there; provider: there names"
                );
                println!("the one it starts on. --print shows the token instead of saving it.");
                return ExitCode::SUCCESS;
            }
            "--print" => print = true,
            "--name" => name = args.next(),
            "claude" if kind.is_none() => kind = Some(crate::providers::Kind::Claude),
            "copilot" if kind.is_none() => kind = Some(crate::providers::Kind::Copilot),
            _ => {
                eprintln!("{usage}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(kind) = kind.filter(|_| name.as_deref() != Some("")) else {
        eprintln!("{usage}");
        return ExitCode::from(2);
    };
    let name = name.unwrap_or_else(|| kind.as_str().to_string());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let done = if kind == crate::providers::Kind::Copilot {
        runtime.block_on(crate::copilot::login(&name, print))
    } else {
        runtime.block_on(crate::claude::login(&name, print))
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz agent login: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// `uz agent compact|status|rewind|export|exit|quit`: the chat's own commands, which a
/// session takes at its prompt; typed in a shell there is no session to act on.
fn session_only(name: &str, args: &[OsString]) -> ExitCode {
    let help = args.iter().any(|arg| arg == "-h" || arg == "--help");
    let say = format!(
        "uz agent {name}: type it at a uz session's prompt; \
         in a shell there is no session to act on"
    );
    if help {
        println!("usage: uz agent {name}\n\n{say}");
        return ExitCode::SUCCESS;
    }
    eprintln!("{say}");
    ExitCode::from(2)
}

fn agent_compact(args: &[OsString]) -> ExitCode {
    session_only("compact", args)
}

fn agent_status(args: &[OsString]) -> ExitCode {
    session_only("status", args)
}

fn agent_export(args: &[OsString]) -> ExitCode {
    session_only("export", args)
}

/// `uz agent effort [LEVEL]` in a shell: lists the efforts or saves one for
/// the sessions to come; see [`crate::chat::agent_effort`].
fn agent_effort(args: &[OsString]) -> ExitCode {
    let args: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if args.iter().any(|a| a == "-h" || a == "--help") || args.len() > 1 {
        println!("usage: uz agent effort [minimal|low|medium|high|xhigh|max]\n");
        println!("How hard the model thinks before it answers. With no level: the levels,");
        println!("the one new sessions start on marked. With one: saves it as effort: in");
        println!(
            "{}, for new `uz` sessions. Typed at a uz prompt it",
            crate::providers::path().display()
        );
        println!("switches that session too (the picker picks one without a level).");
        return if args.len() > 1 {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }
    match crate::chat::agent_effort(args.first().map(String::as_str)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz agent effort: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// `uz agent skill [NAME...]` in a shell: lists the skills or saves which
/// are on for the sessions to come; see [`crate::chat::agent_skill`].
fn agent_skill(args: &[OsString]) -> ExitCode {
    let args: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage: uz agent skill [NAME... | -NAME... | none]\n");
        println!("Skills are directories with a SKILL.md in .agents/skills of the project");
        println!("(the working directory up to its repository root) or in ~/.agents/skills;");
        println!("a project one wins over a global one of the same name. With no NAME: the");
        println!("skills there are, the ones new sessions start with on marked. NAME turns a");
        println!("skill on, -NAME turns it off and none turns them all off, more than one at");
        println!(
            "a time, saved as skills: in {}. Typed at a",
            crate::providers::path().display()
        );
        println!("uz prompt it changes that session too. Without a NAME the picker turns");
        println!("the skills you take (Tab takes more than one) on or off; without a");
        println!("terminal they are listed.");
        return ExitCode::SUCCESS;
    }
    match crate::chat::agent_skill(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz agent skill: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// `uz agent import [FILE]` in a shell: a new session that carries on from
/// an exported conversation, the one picked without FILE.
fn agent_import(args: &[OsString]) -> ExitCode {
    let args: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if args.iter().any(|a| a == "-h" || a == "--help") || args.len() > 1 {
        println!("usage: uz agent import [FILE]\n");
        println!("Starts uz on a conversation `uz agent export` wrote, to carry on from it.");
        println!("FILE is a path, or a name in ~/.local/state/uzcode/sessions, where export");
        println!("puts them without one; with no FILE the picker picks one of those.");
        println!("Typed at a uz prompt it takes the place of that session's conversation.");
        return if args.len() > 1 {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }
    crate::chat::resume(args.into_iter().next().unwrap_or_default())
}

/// `uz agent session [N|NAME]` in a shell: uz on a saved session, see
/// [`crate::chat::agent_session`].
fn agent_session(args: &[OsString]) -> ExitCode {
    let args: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if args.iter().any(|a| a == "-h" || a == "--help") || args.len() > 1 {
        println!("usage: uz agent session [N|NAME|FILE|WORDS]\n");
        println!("uz saves every session as it goes, in ~/.local/state/uzcode/sessions, one");
        println!("file each, named by when its first line was typed; clearing the context");
        println!("(Ctrl-L, `chat clear`) starts a new one. This checks one out again: uz");
        println!("starts in the directory the session was in, on its model and effort, with");
        println!("its conversation, and carries on saving into it.");
        println!();
        println!("With no argument the picker picks it, the last saved first, with the date,");
        println!("the directory, how many lines and the first line; without a terminal the");
        println!("sessions are listed, numbered. N is a number from that list, NAME a");
        println!("session's name, and other words start the picker filtered on them.");
        println!("Typed at a uz prompt it saves that session and switches to the one picked.");
        return if args.len() > 1 {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }
    crate::chat::agent_session(args.first().map(String::as_str).unwrap_or_default())
}

fn agent_rewind(args: &[OsString]) -> ExitCode {
    session_only("rewind", args)
}

fn agent_exit(args: &[OsString]) -> ExitCode {
    session_only("exit", args)
}

fn agent_quit(args: &[OsString]) -> ExitCode {
    session_only("quit", args)
}

/// `uz agent model-update`: fetches every provider's model list again into
/// the cache; see [`crate::chat::agent_model_update`].
fn agent_model_update(args: &[OsString]) -> ExitCode {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("usage: uz agent model-update\n");
        println!("Fetches every provider's model list again and keeps it in the cache, what");
        println!("typing `uz agent model-update` at a session's prompt does for that session.");
        return ExitCode::SUCCESS;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    match runtime.block_on(crate::chat::agent_model_update()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz agent model-update: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// `uz agent model [<number|name|id> [provider]]`: see
/// [`crate::chat::agent_model`].
fn agent_model(args: &[OsString]) -> ExitCode {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    match runtime.block_on(crate::chat::agent_model(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz agent model: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// `uz agent usage`: the OpenRouter usage of the `openrouter` provider's
/// key in `agent.yaml`, the key the coding agent itself chats with, and the
/// Claude subscription usage of the `claude` provider's token. Each is shown
/// when the provider has a key.
fn agent_usage(args: &[OsString]) -> ExitCode {
    use crate::providers::{Kind, first};
    const USAGE: &str = "usage: uz agent usage [--key KEY]";
    let mut args = args.iter().map(|arg| arg.to_string_lossy().into_owned());
    let mut key = first(Kind::OpenRouter).map(|p| p.key).unwrap_or_default();
    let token = first(Kind::Claude).map(|p| p.key).unwrap_or_default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}\n");
                println!("Shows what the agent's own credentials have used, from the providers in");
                println!(
                    "{}. With an OpenRouter key (or --key): the",
                    crate::providers::path().display()
                );
                println!(
                    "key's spend, limits and credits. With a Claude subscription (uz agent login"
                );
                println!(
                    "claude): how much of its 5-hour and weekly windows is used. Both are shown"
                );
                println!("if both are there.");
                return ExitCode::SUCCESS;
            }
            "--key" => {
                key = args.next().unwrap_or_default();
            }
            other => {
                eprintln!("uz agent usage: unknown argument '{other}'");
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    if key.trim().is_empty() && token.is_empty() {
        eprintln!(
            "add an openrouter provider with its api_key (https://openrouter.ai/keys) to {}, \
             or pass --key KEY, or log in to Claude with `uz agent login claude`",
            crate::providers::path().display()
        );
        return ExitCode::from(2);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let mut reports = Vec::new();
    let mut failed = false;
    let mut fail = |err: anyhow::Error| {
        eprintln!("uz agent usage: {err:#}");
        failed = true;
    };
    if !key.trim().is_empty() {
        match runtime.block_on(crate::openrouter::OpenRouter::new(key).usage()) {
            Ok(usage) => reports.push(usage.report()),
            Err(err) => fail(err),
        }
    }
    if !token.is_empty() {
        match runtime.block_on(crate::claude::usage_report(&token)) {
            Ok(usage) => reports.push(usage.report()),
            Err(err) => fail(err),
        }
    }
    print!("{}", reports.join("\n"));
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

pub static TERMINAL: Group = alias(
    "uz terminal",
    "browser-style windows, tabs and splits in the terminal",
    &["uz-terminal-tm"],
);
