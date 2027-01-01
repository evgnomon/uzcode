// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz-work`: `uz work`, see [`uz::work`].

use std::io::{IsTerminal, Read, Write};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use uz::work::{self, Board};

/// Work packages, drive's control plane, from your terminal.
///
/// A package holds what drive is asked to do (its body), its log and its
/// links. You propose one, someone approves exactly the body they read,
/// drive takes it from the backlog, and you answer what it parks and
/// accept what it hands in. Every step goes through the API with your own
/// login at IAM, so the log names you, and IAM's work.* permissions decide
/// what you may do.
#[derive(Parser)]
#[command(name = "uz work", bin_name = "uz work", version = env!("UZCODE_VERSION"), after_help = EXAMPLES)]
struct Cli {
    /// The API [default: UZ_API, else api: in config.yaml, else
    /// https://api.<console_host> of the cluster].
    #[arg(long, value_name = "URL", global = true)]
    api: Option<String>,
    /// IAM, where you log in [default: UZ_IAM_HOST, else iam_host: in
    /// config.yaml, else the cluster's iam_host].
    #[arg(long, value_name = "NAME", global = true)]
    iam_host: Option<String>,
    /// IAM's client uz work logs in as [default: UZ_IAM_CLIENT, else
    /// iam_client: in config.yaml, else uz-work].
    #[arg(long, value_name = "ID", global = true)]
    iam_client: Option<String>,
    /// The kubeconfig context whose cluster to use [default: the current
    /// one].
    #[arg(long, value_name = "NAME", env = "UZ_KUBE_CONTEXT", global = true)]
    context: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// The board, first to go first, and how many uz are at work
    /// [default].
    #[command(visible_alias = "ls")]
    List {
        /// Only packages in this state: proposal, backlog, in_progress,
        /// parked, review, done or dropped.
        #[arg(long)]
        state: Option<String>,
    },
    /// A package: its body, its approval (who, when, sha256), the decision
    /// it waits on, its links and its log.
    Show { key: String },
    /// Propose a package under your name: its body is all it needs.
    Propose {
        /// What it's called [default: the body's first line, until drive
        /// gives it a better one].
        #[arg(long)]
        title: Option<String>,
        /// owner/name on the forge, where the work is done [default:
        /// UZ_REPO, else repo: in config.yaml, else drive works it out from
        /// the body].
        #[arg(long)]
        repo: Option<String>,
        /// The body: what drive is asked to do.
        #[arg(long, conflicts_with = "body_file")]
        body: Option<String>,
        /// The body from a file, `-` for stdin.
        #[arg(long, value_name = "FILE")]
        body_file: Option<String>,
        /// What a uz has to have to take it, with commas: kube:core,
        /// secret:cloudflare, tool:podman, arch:arm64, os:windows,
        /// hw:yubikey.
        #[arg(long, value_name = "NEEDS", value_delimiter = ',')]
        needs: Vec<String>,
        /// Where it goes in the backlog, higher first (takes work.plan).
        #[arg(long, default_value_t = 0, allow_negative_numbers = true)]
        priority: i32,
        /// The result it's for: a project's key, or the result in a few
        /// words, which makes a new one.
        #[arg(long)]
        project: Option<String>,
        /// The package it's a part of: approved with it, and done before it.
        #[arg(long, value_name = "KEY")]
        part_of: Option<String>,
        /// The working time it may use before it's parked, like 2h, 90m or
        /// 1h30m (takes work.plan) [default: 2h, or none with --tokens].
        #[arg(long, value_name = "TIME")]
        time: Option<String>,
        /// The tokens it may use, like 5M or 500k (takes work.plan).
        #[arg(long, value_name = "N")]
        tokens: Option<String>,
    },
    /// Draft proposals from Forgejo issues: a model with no tools reads
    /// them and their comments and writes one or more proposals, linked
    /// to them, under your name (takes work.propose). They're marked as
    /// drafted, and nothing runs until someone with work.approve approves
    /// them.
    Draft {
        /// owner/name#N, its URL, or #N with --repo.
        #[arg(required = true, value_name = "ISSUE")]
        issues: Vec<String>,
        /// owner/name for a bare #N, and where the proposals go [default:
        /// the repository of their issues].
        #[arg(long)]
        repo: Option<String>,
        /// The model to draft with, a name or an alias as `uz agent model`
        /// takes it [default: UZ_DRAFT_MODEL, else draft_model: in
        /// config.yaml, else the model uz agent starts on].
        #[arg(long = "draft-model", visible_alias = "model", value_name = "MODEL")]
        model: Option<String>,
        /// Print the proposals instead of proposing them.
        #[arg(long)]
        dry_run: bool,
    },
    /// A new title or body; a new body on an approved package sends it
    /// back to proposal, its approval cleared.
    Edit {
        key: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long, conflicts_with = "body_file")]
        body: Option<String>,
        /// The body from a file, `-` for stdin.
        #[arg(long, value_name = "FILE")]
        body_file: Option<String>,
    },
    /// Put a package in a project, the packages for one result, or make it a
    /// part of another. An approval stands; an empty name takes it out.
    Place {
        key: String,
        /// A project's key (P-3), or the result in a few words, which makes
        /// a new one.
        #[arg(long, required_unless_present = "part_of")]
        project: Option<String>,
        /// The package it's a part of, whose project it's then in.
        #[arg(long, value_name = "KEY")]
        part_of: Option<String>,
    },
    /// Put the waiting proposals in plain words, 120 at most, and the open
    /// packages in projects by result: a model with no tools reads them, and
    /// uz-drive writes it on the board (takes drive's API key). What someone
    /// approved keeps its words, and the old ones stay in the log.
    Rewrite {
        /// Only these [default: every proposal that's too long, and every
        /// open package in no project].
        keys: Vec<String>,
        /// The model to write with, a name or an alias as `uz agent model`
        /// takes it [default: UZ_DRAFT_MODEL, else draft_model: in
        /// config.yaml, else the model uz agent starts on].
        #[arg(long = "draft-model", visible_alias = "model", value_name = "MODEL")]
        model: Option<String>,
        /// Print what it would write, and write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Show the body and its sha256, and approve exactly that into the
    /// backlog, and its parts with it: asks on a terminal, else takes --sha.
    Approve {
        key: String,
        /// The sha256 of the body you read (its first 12 hex digits do):
        /// approves only if the body is still that one. Once more for each
        /// part that's approved with it.
        #[arg(long)]
        sha: Vec<String>,
    },
    /// Set a package's priority, higher first. uz takes the project with the
    /// highest score: its highest priority, a point for each day it waited,
    /// and 2 once it's started.
    Plan {
        key: String,
        #[arg(allow_negative_numbers = true)]
        priority: i32,
    },
    /// What a uz has to have to take a package; --add and --remove change
    /// it (on an approved one that takes work.plan, and the approval
    /// stands).
    Needs {
        key: String,
        /// kube:core, secret:cloudflare, tool:podman, arch:arm64,
        /// os:windows, hw:yubikey; several with commas.
        #[arg(long, value_name = "NEEDS", value_delimiter = ',')]
        add: Vec<String>,
        #[arg(long, value_name = "NEEDS", value_delimiter = ',')]
        remove: Vec<String>,
    },
    /// Hold a package until a set time: uz leaves it alone until then, and
    /// takes it up by itself after (takes work.plan). An approval or an
    /// answer it still lacks, it waits for all the same. Without a time,
    /// say what it waits for now.
    Wait {
        key: String,
        /// How long from now (90m, 26h, 2d), or a moment with its zone
        /// (2027-01-31T14:30:00Z).
        #[arg(conflicts_with = "over", requires = "what")]
        until: Option<String>,
        /// What it waits for, in a line.
        what: Vec<String>,
        /// It waits no longer: uz may take it now.
        #[arg(long)]
        over: bool,
    },
    /// What a package may use before uz parks it and asks how to go on, and
    /// what it used so far: working time, tokens or both, whichever is gone
    /// first. --time and --tokens change it (that takes work.plan).
    Budget {
        key: String,
        /// Working time, like 2h, 90m or 1h30m; `none` for tokens only.
        #[arg(long, value_name = "TIME")]
        time: Option<String>,
        /// Tokens as uz work stats counts them, like 5M or 500k; `none` for
        /// time only.
        #[arg(long, value_name = "N")]
        tokens: Option<String>,
    },
    /// What all packages together may use in a day, and what today used.
    /// Once it's reached uz takes no new package until midnight; what runs
    /// is finished. --time and --tokens change it (that takes work.plan).
    Limit {
        /// Working time, like 8h; `none` for no limit on it.
        #[arg(long, value_name = "TIME")]
        time: Option<String>,
        /// Tokens, like 50M; `none` for no limit on them.
        #[arg(long, value_name = "N")]
        tokens: Option<String>,
        /// Where a day begins and ends, like Europe/Berlin [default: this
        /// machine's time zone].
        #[arg(long, value_name = "ZONE")]
        zone: Option<String>,
    },
    /// Have a broken primary branch mended first: the board builds it after
    /// each merge, one build after the other, and when one fails it makes a
    /// package that goes before all others. You say yes once, to what those
    /// packages say (takes work.approve). Without a build, the watched ones.
    Watch {
        /// The repository, owner/name.
        #[arg(requires = "workflow")]
        repo: Option<String>,
        /// The workflow's file, like build.yaml; it has workflow_dispatch.
        workflow: Option<String>,
        /// What a uz has to have to mend it, like tool:cargo.
        #[arg(long, value_name = "NEEDS", value_delimiter = ',')]
        needs: Vec<String>,
        /// Approve without asking, but only the text with this sha256 (or
        /// its first 12 characters or more).
        #[arg(long)]
        sha: Option<String>,
        /// Take the yes back, and leave the build alone.
        #[arg(long, requires = "workflow", conflicts_with_all = ["needs", "sha"])]
        stop: bool,
    },
    /// The uz that ask for work: which run, what each has, and what only
    /// one machine has, with the open packages that need it.
    Uz,
    /// Answer the decision a parked package waits on, sending it back to
    /// the backlog, or, when drive asked before its turn, back to be
    /// approved with the answer in its body; without an answer, show the
    /// question.
    Answer {
        key: String,
        /// The answer.
        text: Vec<String>,
        /// Answer with one of the decision's options, by its number.
        #[arg(long, value_name = "N", conflicts_with = "text")]
        option: Option<usize>,
    },
    /// Accept what drive handed in for review: it's done, and a pull request
    /// that's still open is merged.
    Accept { key: String },
    /// Send a review back to drive, with notes on what's left.
    Reopen {
        key: String,
        #[arg(required = true)]
        notes: Vec<String>,
    },
    /// Say something on a package: drive reads it the next time it takes
    /// the package (takes work.answer). One in review goes back to the
    /// backlog with it, if you may reopen it (work.accept).
    Comment {
        key: String,
        #[arg(required = true)]
        text: Vec<String>,
    },
    /// Give a package up, from any state before done.
    Drop { key: String, reason: Vec<String> },
    /// Link a package to an issue, a PR, a commit, a session or another
    /// package.
    Link {
        key: String,
        /// issue, pr, commit, session, blocks or relates.
        kind: String,
        /// owner/name#N (issue, pr), owner/name@sha (commit), a session's
        /// id, or WP-N (blocks, relates).
        target: String,
    },
    /// What ran in a session drive attached to a package: each line it
    /// was sent, each command and file, and its replies.
    Session {
        key: String,
        /// The session, as the package's links name it [default: its
        /// latest].
        session: Option<String>,
        /// The export as it's kept, as JSON.
        #[arg(long)]
        json: bool,
    },
    /// What the sessions on a package took: time, requests, tokens, the
    /// context at its largest, tools, subagents and jobs, a session a row;
    /// without a package, each package a session worked on.
    Stats {
        key: Option<String>,
        /// The counts as they're kept, as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Issue uz-drive's API key (takes work.approve) and keep it as
    /// drive_api_key: in agent.yaml, where uz --drive reads it: from then
    /// on drive takes approved packages from the board. It can run work
    /// and read the board, nothing else, and every key it had before is
    /// revoked.
    DriveKey {
        /// Print the key instead of keeping it in agent.yaml.
        #[arg(long)]
        print: bool,
    },
    /// Log in at IAM in the browser (the other commands do it when they
    /// need to). Only at a terminal: a script gets an error at once.
    Login,
    /// Forget the kept token.
    Logout,
}

const EXAMPLES: &str = "Examples:
  uz work                                   the board, and how many uz are at work
  uz work list --state backlog
  uz work propose --body 'Let uz work list the parked packages first'
  uz work propose --repo uzcode/uzcode --title 'uz work' --body-file brief.md
  uz work draft uzcode/uzcode#225 uzcode/uzcode#226   proposals from issues, under your name
  uz work draft '#225' --repo uzcode/uzcode --dry-run
  uz work show WP-3
  uz work approve WP-3                      shows the body and its sha256, then asks
  uz work approve WP-3 --sha 3f2a9c01b4d7   approves only that body
  uz work plan WP-3 10
  uz work place WP-3 --project 'Pages load fast'   the packages for one result go together
  uz work place WP-4 --part-of WP-3         approved with WP-3, and done before it
  uz work rewrite --dry-run                 the waiting proposals in plain words, by result
  uz work needs WP-3 --add kube:core        only a uz that reaches core takes it
  uz work wait WP-3 26h the old server off for a day   uz takes it up by itself after that
  uz work wait WP-3 --over                  or sooner
  uz work budget WP-3 --time 4h             parked once it worked that long; 2h when nobody says
  uz work limit --time 8h --tokens 50M      no new package today past that
  uz work watch uzcode/uzcode build.yaml --needs tool:cargo   a broken master is mended first
  uz work uz                                which uz ask for work, and what each has
  uz work answer WP-3 --option 2
  uz work accept WP-3
  uz work reopen WP-3 the tests are missing
  uz work comment WP-3 mind the docs too    drive reads it when it takes WP-3
  uz work link WP-3 issue uzcode/uzcode#222
  uz work link WP-3 blocks WP-4
  uz work session WP-3                      what ran in its latest session
  uz work stats WP-3                        what its sessions took: tokens, context, subagents, jobs
  uz work stats                             the same for every package, the biggest first
  uz work drive-key                         a new API key for uz --drive, kept in agent.yaml";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--summary") {
        println!(
            "work packages, drive's control plane: propose, approve, answer, accept, from your terminal"
        );
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("uz work: {err}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz work: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// `--body` or `--body-file` (`-` for stdin), if either is given.
fn body_of(body: Option<String>, file: Option<String>) -> Result<Option<String>> {
    Ok(match (body, file) {
        (Some(body), _) => Some(body),
        (None, Some(file)) if file == "-" => {
            let mut body = String::new();
            std::io::stdin()
                .read_to_string(&mut body)
                .context("reading the body from stdin")?;
            Some(body)
        }
        (None, Some(file)) => {
            Some(std::fs::read_to_string(&file).with_context(|| format!("reading {file}"))?)
        }
        (None, None) => None,
    })
}

/// Asks `question` on the terminal; yes only for y or yes.
fn confirm(question: &str) -> Result<bool> {
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

async fn run(cli: Cli) -> Result<()> {
    // The API and IAM over rustls, with the pure-Rust provider.
    let _ = rustls_graviola::default_provider().install_default();
    let board = Board::find(cli.api, cli.iam_host, cli.iam_client, cli.context)?;
    let out = match cli.command.unwrap_or(Command::List { state: None }) {
        Command::List { state } => {
            let state = state.as_deref().map(work::state_name).transpose()?;
            let answer = board.list(state.as_deref()).await?;
            let list = work::list_text(&answer);
            match state.as_deref() {
                // Any other state leaves out the packages uz are on.
                None | Some("in_progress") => format!(
                    "{list}\n{}{}",
                    work::at_work_text(&answer),
                    work::budget::day_text(&answer)
                ),
                Some(_) => list,
            }
        }
        Command::Show { key } => work::show_text(&board.show(&key).await?),
        Command::Propose {
            title,
            repo,
            body,
            body_file,
            needs,
            priority,
            project,
            part_of,
            time,
            tokens,
        } => {
            let budget = match (&time, &tokens) {
                (None, None) => Value::Null,
                (time, tokens) => work::budget::changed(
                    (&Value::Null, &Value::Null),
                    (time.as_deref(), tokens.as_deref()),
                )?,
            };
            let needs = work::needs_of(&needs)?;
            let repo = uz::flag::value(repo, "--repo");
            let body = body_of(body, body_file)?.unwrap_or_default();
            if title.is_none() && body.trim().is_empty() {
                bail!("say what it's about: --body, --body-file or --title");
            }
            let made = board
                .propose(json!({
                    "title": title, "body": body, "repo": repo, "needs": needs,
                    "priority": priority, "project": project, "part_of": part_of,
                    "budget": budget,
                }))
                .await?;
            format!(
                "Proposed {}: {}\nIts body's sha256 is {}; it needs an approval before drive takes it.\n",
                made["key"].as_str().unwrap_or("?"),
                made["title"].as_str().unwrap_or("?"),
                work::body_sha(made["body"].as_str().unwrap_or_default()),
            )
        }
        Command::Draft {
            issues,
            repo,
            model,
            dry_run,
        } => draft(&board, issues, repo, model, dry_run).await?,
        Command::Edit {
            key,
            title,
            body,
            body_file,
        } => {
            let body = body_of(body, body_file)?;
            if title.is_none() && body.is_none() {
                bail!("say what changes: --title, --body or --body-file");
            }
            let mut change = serde_json::Map::new();
            if let Some(title) = title {
                change.insert("title".into(), json!(title));
            }
            if let Some(body) = body {
                change.insert("body".into(), json!(body));
            }
            work::moved_text(&board.edit(&key, Value::Object(change)).await?)
        }
        Command::Approve { key, sha } => {
            let package = board.show(&key).await?;
            print!("{}", work::approve_text(&package));
            let parts = work::proposed_parts(&package).len();
            let given = Some(sha.as_slice()).filter(|s| !s.is_empty());
            let approval = work::approval(&package, given)?;
            if given.is_none() {
                let key = package["key"].as_str().unwrap_or("it");
                let it = match parts {
                    0 => format!("{key} with the body above"),
                    1 => format!("{key} and its part, as above"),
                    n => format!("{key} and its {n} parts, as above"),
                };
                if !std::io::stdin().is_terminal() {
                    let mut shas = vec![approval["sha"].as_str().unwrap_or_default()];
                    let parts = approval["parts"].as_object().into_iter().flatten();
                    shas.extend(parts.filter_map(|(_, sha)| sha.as_str()));
                    bail!(
                        "nobody here to ask: approve {it} with --sha {}",
                        shas.join(" --sha ")
                    );
                }
                if !confirm(&format!("Approve {it}?"))? {
                    bail!("not approved");
                }
            }
            work::moved_text(&board.post(&key, "approve", approval).await?)
        }
        Command::Place {
            key,
            project,
            part_of,
        } => {
            let place = json!({"project": project, "part_of": part_of});
            board.edit(&key, place).await?;
            work::place_text(&board.show(&key).await?)
        }
        Command::Rewrite {
            keys,
            model,
            dry_run,
        } => {
            let model = uz::flag::value(model, "--draft-model");
            uz::chat::rewrite(&keys, model.as_deref(), dry_run).await?
        }
        Command::Plan { key, priority } => {
            let package = board
                .post(&key, "plan", json!({"priority": priority}))
                .await?;
            format!(
                "{} has priority {} now\n",
                package["key"].as_str().unwrap_or("?"),
                package["priority"]
            )
        }
        Command::Needs { key, add, remove } => {
            let (add, remove) = (work::needs_of(&add)?, work::needs_of(&remove)?);
            let mut package = board.show(&key).await?;
            if !add.is_empty() || !remove.is_empty() {
                let had = package["needs"].as_array().cloned().unwrap_or_default();
                let mut needs: Vec<String> = had
                    .iter()
                    .filter_map(|n| n.as_str().map(String::from))
                    .collect();
                needs.extend(add);
                needs.retain(|n| !remove.contains(n));
                let change = json!({"needs": needs});
                // A proposal's are its author's to edit; an approved one's
                // are planned, its approval as it was.
                package = match package["state"].as_str() {
                    Some("proposal") => board.edit(&key, change).await?,
                    _ => board.post(&key, "plan", change).await?,
                };
            }
            work::needs_text(&package)
        }
        Command::Wait {
            key,
            until,
            what,
            over,
        } => {
            let until = match until {
                Some(until) => Some(work::until_of(&until, chrono::Utc::now())?.to_rfc3339()),
                None => over.then(String::new),
            };
            let package = match until {
                Some(until) => {
                    let hold = json!({"held_until": until, "held_for": what.join(" ")});
                    board.post(&key, "plan", hold).await?
                }
                None => board.show(&key).await?,
            };
            work::wait_text(&package)
        }
        Command::Budget { key, time, tokens } => {
            let mut package = board.show(&key).await?;
            if time.is_some() || tokens.is_some() {
                let budget = work::budget::changed(
                    (&package["budget_ms"], &package["budget_tokens"]),
                    (time.as_deref(), tokens.as_deref()),
                )?;
                package = board.post(&key, "plan", json!({"budget": budget})).await?;
            }
            work::budget::budget_text(&package)?
        }
        Command::Limit { time, tokens, zone } => {
            let mut answer = board.list(None).await?;
            if time.is_some() || tokens.is_some() || zone.is_some() {
                let day = &answer["day"];
                let mut limit = work::budget::changed(
                    (&day["limit_ms"], &day["limit_tokens"]),
                    (time.as_deref(), tokens.as_deref()),
                )?;
                limit["zone"] = json!(zone.or_else(work::budget::zone));
                let day = board
                    .call(reqwest::Method::POST, "/work/limits", Some(limit))
                    .await?;
                answer = json!({"day": day});
            }
            match work::budget::day_text(&answer) {
                none if none.is_empty() => bail!("this board has no daily limit yet"),
                said => said,
            }
        }
        Command::Watch {
            repo: Some(repo),
            workflow: Some(workflow),
            needs,
            sha,
            stop,
        } => {
            let mut build = json!({"repo": repo, "workflow": workflow});
            let mut path = "/work/watches/stop";
            if !stop {
                path = "/work/watches";
                let seen = board.call(reqwest::Method::GET, path, None).await?;
                let body = seen["body"].as_str().unwrap_or_default();
                let shown = work::body_sha(body);
                println!("{body}\nsha256: {shown}\n");
                match sha.map(|s| s.trim().to_ascii_lowercase()) {
                    Some(given) if given.len() >= 12 && shown.starts_with(&given) => {}
                    Some(_) => bail!("that isn't the sha256 of the text above"),
                    None if !std::io::stdin().is_terminal() => bail!(
                        "nobody here to ask: approve the text above, for each time {workflow} \
                         fails, with --sha {shown}"
                    ),
                    None => {
                        let ask = format!("Approve this for each time {workflow} of {repo} fails?");
                        if !confirm(&ask)? {
                            bail!("not approved");
                        }
                    }
                }
                build["needs"] = json!(work::needs_of(&needs)?);
                build["sha"] = json!(shown);
            }
            let seen = board.call(reqwest::Method::POST, path, Some(build)).await?;
            work::watches_text(&seen)
        }
        Command::Watch { .. } => {
            let seen = board
                .call(reqwest::Method::GET, "/work/watches", None)
                .await?;
            work::watches_text(&seen)
        }
        Command::Uz => work::workers_text(&board.list(None).await?),
        Command::Answer { key, text, option } => {
            let answer = match option {
                Some(n) => {
                    let package = board.show(&key).await?;
                    let decision = work::pending(&package).with_context(|| {
                        format!(
                            "{} isn't waiting for an answer",
                            work::package_key(&key).unwrap_or(key.clone())
                        )
                    })?;
                    let options = decision["options"].as_array().cloned().unwrap_or_default();
                    match n.checked_sub(1).and_then(|i| options.get(i)) {
                        Some(option) => option.as_str().unwrap_or_default().to_string(),
                        None => bail!(
                            "there's no option {n}; the decision is:\n{}",
                            work::decision_text(decision)
                        ),
                    }
                }
                None if text.is_empty() => {
                    let package = board.show(&key).await?;
                    match work::pending(&package) {
                        Some(decision) => bail!(
                            "{} waits on:\n{}answer with text, or --option N",
                            package["key"].as_str().unwrap_or("it"),
                            work::decision_text(decision)
                        ),
                        None => bail!(
                            "{} isn't waiting for an answer: it's {}",
                            package["key"].as_str().unwrap_or("it"),
                            package["state"].as_str().unwrap_or("?")
                        ),
                    }
                }
                None => text.join(" "),
            };
            let answered = board
                .post(&key, "answer", json!({"answer": answer}))
                .await?;
            work::answered_text(&answered)
        }
        Command::DriveKey { print } => {
            let issued = board
                .call(reqwest::Method::POST, "/work/drive-key", None)
                .await?;
            let key = issued["api_key"]
                .as_str()
                .context("the API gave no key back")?;
            let revoked = issued["revoked"].as_u64().unwrap_or(0);
            let revoked = match revoked {
                0 => String::new(),
                n => format!(", and revoked the {n} it had before"),
            };
            if print {
                println!("{key}");
                format!("Issued uz-drive's API key{revoked}\n")
            } else {
                let path = uz::providers::save_drive_key(key)?;
                format!(
                    "Issued uz-drive's API key{revoked}; it's in {} as drive_api_key:. \
                     uz --drive takes approved packages from the board now.\n",
                    path.display()
                )
            }
        }
        Command::Accept { key } => work::moved_text(&board.post(&key, "accept", json!({})).await?),
        Command::Reopen { key, notes } => work::moved_text(
            &board
                .post(&key, "reopen", json!({"notes": notes.join(" ")}))
                .await?,
        ),
        Command::Comment { key, text } => {
            let package = board
                .post(&key, "comments", json!({"body": text.join(" ")}))
                .await?;
            format!("commented; {}", work::moved_text(&package))
        }
        Command::Drop { key, reason } => work::moved_text(
            &board
                .post(&key, "drop", json!({"reason": reason.join(" ")}))
                .await?,
        ),
        Command::Link { key, kind, target } => {
            let answer = board
                .post(&key, "links", work::link_body(&kind, &target)?)
                .await?;
            let links: Vec<String> = answer["links"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|l| {
                    let kind = l["relation"].as_str().unwrap_or_else(|| {
                        match l["kind"].as_str().unwrap_or("?") {
                            "forgejo_issue" => "issue",
                            other => other,
                        }
                    });
                    format!("  {kind:<8} {}\n", l["target"].as_str().unwrap_or("?"))
                })
                .collect();
            format!("{} links to:\n{}", work::package_key(&key)?, links.concat())
        }
        Command::Session { key, session, json } => {
            let session = match session {
                Some(session) => session,
                None => work::sessions(&board.show(&key).await?)
                    .last()
                    .map(|s| s.to_string())
                    .with_context(|| format!("{key} has no session attached yet"))?,
            };
            let answer = board.session(&key, &session).await?;
            match json {
                true => format!("{}\n", serde_json::to_string_pretty(&answer["export"])?),
                false => work::session_text(&work::package_key(&key)?, &answer),
            }
        }
        Command::Stats { key, json } => {
            let answer = match &key {
                Some(key) => board.show(key).await?,
                None => board.stats().await?,
            };
            match (json, key) {
                (true, _) => {
                    format!("{}\n", serde_json::to_string_pretty(&answer["sessions"])?)
                }
                (false, Some(_)) => work::stats::package_text(&answer),
                (false, None) => work::stats::board_text(&answer, &board.list(None).await?),
            }
        }
        Command::Login => {
            board.login().await?;
            format!(
                "Logged in at {} for uz work on {}.\n",
                board.iam(),
                board.api()
            )
        }
        Command::Logout => {
            if board.logout()? {
                format!("Forgot the token for {}.\n", board.iam())
            } else {
                format!("There was no token for {}.\n", board.iam())
            }
        }
    };
    print!("{out}");
    Ok(())
}

/// `uz work draft`: reads the issues, has a model with no tools write
/// proposals from them, and proposes each under the caller's name.
async fn draft(
    board: &Board,
    issues: Vec<String>,
    repo: Option<String>,
    model: Option<String>,
    dry_run: bool,
) -> Result<String> {
    use uz::work::draft::{self, IssueRef, Thread};
    let refs = issues
        .iter()
        .map(|i| IssueRef::parse(i, repo.as_deref()))
        .collect::<Result<Vec<_>>>()?;
    // Before the model is paid for: whether the API takes proposals from you.
    if !dry_run
        && !board
            .permissions()
            .await?
            .iter()
            .any(|p| p == "work.propose")
    {
        bail!(
            "you don't hold work.propose at {}: drafts land as proposals under your name",
            board.api()
        );
    }
    let mut threads: Vec<Thread> = Vec::new();
    for issue in refs {
        if threads.iter().any(|t| t.issue.target() == issue.target()) {
            continue;
        }
        let (data, comments) = uz::chat::read_issue(issue.host.as_deref(), &issue.repo, issue.n)
            .await
            .with_context(|| format!("reading {}", issue.target()))?;
        threads.push(Thread {
            issue,
            data,
            comments,
        });
    }
    let marker = draft::marker(&threads);
    let model = uz::flag::value(model, "--draft-model");
    eprintln!(
        "drafting from {} with no tools...",
        threads
            .iter()
            .map(|t| t.issue.target())
            .collect::<Vec<_>>()
            .join(", ")
    );
    let (drafts, written) = work::ask(
        &draft::system(),
        &draft::prompt(&threads, &marker),
        model.as_deref(),
        |reply| draft::parse(reply, &threads, repo.as_deref()),
    )
    .await?;
    let drafted_with = format!("{} ({})", written.model, written.provider);
    if dry_run {
        return Ok(format!(
            "{} drafted by {drafted_with}, not proposed:\n\n{}",
            drafts.len(),
            draft::text_of(&drafts)
        ));
    }
    let mut out = String::new();
    let mut keys = Vec::new();
    for d in &drafts {
        let made = board.propose(draft::request(d, &drafted_with)).await?;
        let key = made["key"].as_str().unwrap_or("?").to_string();
        out += &format!(
            "Proposed {key}: {}\n  in {}, from {}, body sha256 {}\n",
            d.title,
            d.repo,
            d.issues.join(", "),
            &work::body_sha(&d.body)[..12],
        );
        keys.push(key);
    }
    out += &format!(
        "Drafted by {drafted_with} from the issues' text, as proposals under your name. \
         Nothing runs until someone with work.approve has read and approved each \
         (uz work show {key}, uz work approve {key}).\n",
        key = keys.first().map_or("WP-N", String::as_str),
    );
    Ok(out)
}
