// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz` with no command: a coding agent on the terminal.
//!
//! Each line typed goes to a model, which answers or asks to
//! run a shell command, read, write or edit a file in the current directory,
//! search the web (Parallel when `agent.yaml` has its key under `search:`,
//! else Exa when it has that one, else DuckDuckGo's HTML page, no key;
//! `--parallel`, `--exa` or `--duckduckgo` picks one) or read a page
//! (rendered by Cloudflare when it has an account under `fetch:`, else
//! fetched as is).
//! Commands, writes, edits and deletions are shown and run straight away:
//! nothing asks. With `--ask`, deleting files and the commands the model
//! marks `ask` are confirmed first; the rest still runs straight away.
//! A command still running after its timeout carries on as a job the model
//! follows and stops itself. Only the model's replies are printed, not what
//! the commands print, unless `--output` is given. A command the model runs
//! shows as a few words on what it does, like `· list the rust files`, unless
//! `--commands` is given, which shows the command line itself. A line that
//! starts with a program, builtin, alias or function (`ls -al`, `git status`)
//! is a command: the prompt colors the program as it is typed, and it runs on
//! the terminal straight away (a space before it sends the line to the model instead), with the same confirmations, without the model hearing
//! about it (but where it left the directory, which the model is told);
//! the user's bash aliases, functions and variables work there too, and what
//! a command changes in the shell stays for the next, see [`shell`];
//! `--no-shell` (or `UZ_NO_SHELL=1`, or `no_shell: true` under `uz:` in the
//! user config, see [`crate::flag`]) sends every line to the model. `--drive`
//! turns the chat around: uz suggests what's next and runs the work
//! packages people approved on the board, one by one, see [`drive`]. The model can drive the chat
//! itself with the `chat` tool: `model` switches the model (no `model` lists
//! them), `clear` clears the screen
//! and the conversation context like Ctrl-L,
//! and `exit` leaves uz. Esc or Ctrl-C stops the model,
//! and the command it is waiting on, and goes back to the prompt; Ctrl-C at
//! the prompt quits. Holding Space at an empty prompt records the microphone
//! and sends what was said instead, see `voice`. Ctrl-L at the prompt clears
//! the screen and the model's context with it. `uz agent model` picks one of
//! the models of every provider with a key in the picker (it lists them without
//! a terminal),
//! `uz agent model <number|name> [provider]` switches to one straight away; either
//! way the lines after it go to that model, with the context kept. The same
//! words typed in a shell save the choice for the new sessions instead
//! (`provider:` and `model:` in `agent.yaml`), and the sessions a switch is typed in save it too:
//! the other `uz` processes running keep their model, the ones started after
//! follow. The
//! lists of models are kept in `~/.cache/uzcode/models.json` so that
//! starting uz does not wait on the providers; `uz agent model-update` fetches them
//! again. A model
//! more than one provider serves is
//! listed once for each, with the provider beside it. `uz agent exit` (or
//! `quit`) leaves uz, `uz agent compact` sums up the earlier conversation,
//! `uz agent rewind [N]` goes back to before the line typed N lines ago
//! (the picker picks it without N) and puts it back at the prompt to edit,
//! `uz agent effort [LEVEL]` sets how hard the model thinks (and saves it),
//! `uz agent skill [NAME...]` turns skills on and off, more than one at a
//! time, from `.agents/skills` in the project and `~/.agents/skills` (and
//! saves them; see [`skills`]), as the model's `skill` tool does for the
//! session,
//! `uz agent export [FILE]` writes the conversation to a file and `uz agent
//! import [FILE]` carries on from one (typed in a shell, in a new session),
//! every session is saved as it goes in `~/.local/state/uzcode/sessions`
//! (a cleared context starts a new one) and `uz agent session [N|NAME]`
//! checks one out again, in the directory it was in, on its model (the
//! picker picks it, with dates, without an argument),
//! and `uz agent status` prints the model, the effort, the mode and how much
//! of the model's context the conversation has taken: the
//! message count, an estimate before the first turn, the real token count of
//! the last one and the model's window.
//! What the model is told about all this is the main skill, `chat/main.md`, always in its system prompt.
//! So are the repository's `AGENTS.md` files, with where each sits: the ones from the
//! repository root down to the working directory, and, once a tool reads or
//! changes files somewhere else (a subdirectory, a repository nested in this
//! one), the ones that apply there (see [`instruction_files`]).
//! The providers and their keys are in `agent.yaml` in the user config, see
//! [`providers`]: OpenRouter, a Claude subscription (see [`claude`]), GitHub
//! Copilot (see [`copilot`]) and any server that speaks OpenAI's chat
//! completions; the session starts on the first of them with a key, or the
//! one `provider:` there (or `UZ_PROVIDER`) names. Without any the AI
//! is off and every line runs in
//! bash, like a plain shell with uz's history and confirmations. The model
//! is `model:` in `agent.yaml` (or `UZ_MODEL`), else the provider's default
//! (GLM 5.3 Flash on OpenRouter), and the reasoning effort `effort:` (or
//! `UZ_EFFORT`). The session
//! keeps one model: each line is one request to it, and it changes only
//! when `uz agent model` or `chat model` says so. The `chat` tool gives the
//! model the rest of `uz agent` as well (`model-update`, `effort`, `status`,
//! `compact`, `export`, `clear` and `exit`), so it can do what the user asks
//! of the chat itself; its effort and model last for the session, unsaved.

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use rustyline::error::ReadlineError;
use rustyline::history::{DefaultHistory, SearchDirection};
use rustyline::{
    Cmd, CompletionType, ConditionalEventHandler, Config, Editor, Event, EventContext,
    EventHandler, KeyCode, KeyEvent, Modifiers, Movement, RepeatCount,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::task::JoinHandle;

use crate::{claude, copilot, providers};

mod diff;
mod drive;
mod guard;
pub mod headless;
mod hl;
mod out;
pub mod serve;
mod shell;
mod skills;
mod stats;
mod sub;
mod voice;

/// A status line, `· text` on the terminal; see [`out::note`].
macro_rules! note {
    ($($arg:tt)*) => {
        out::note(&format!($($arg)*))
    };
}

const DEFAULT_MODEL: &str = "z-ai/glm-5.3-flash";
/// The model on the Claude subscription unless `UZ_MODEL` says otherwise.
const DEFAULT_CLAUDE_MODEL: &str = "anthropic/claude-sonnet-5.5";
const DEFAULT_EFFORT: &str = "high";
/// OpenRouter's models `uz agent model` offers: everyday, reading, patches, features,
/// short hard thinking and the strongest.
const MODELS: &[&str] = &[
    DEFAULT_MODEL,
    "anthropic/claude-haiku-5.5",
    "z-ai/glm-5.3",
    "meta/muse-spark-1.3",
    "openai/gpt-6-luna",
    "anthropic/claude-opus-5.6",
];
/// What the Claude subscription serves, in OpenRouter's names (see
/// `claude::model_id`).
const CLAUDE_MODELS: &[&str] = &[
    "anthropic/claude-haiku-5.5",
    DEFAULT_CLAUDE_MODEL,
    "anthropic/claude-opus-5.6",
    "anthropic/claude-opus-5.5",
];
const DUCKDUCKGO: &str = "https://html.duckduckgo.com/html/";
const EXA: &str = "https://api.exa.ai/search";
const PARALLEL: &str = "https://api.parallel.ai/v1beta/search";
/// How long a search or a page may take.
const WEB_TIMEOUT: Duration = Duration::from_secs(60);
/// Tool output beyond this is cut, so one noisy command can't fill the context.
const MAX_OUTPUT: usize = 30_000;
/// How long bash waits before a command carries on as a job.
const DEFAULT_TIMEOUT: u64 = 120;
/// The most of a job's output kept; a server can run for hours.
const MAX_KEPT: usize = 1 << 20;
/// Commands that delete files: with `--ask`, the user is asked before these.
const DELETES: &[&str] = &["rm", "rmdir", "unlink", "shred", "-delete"];
/// Always in the system prompt: how commands run, jobs, what needs asking.
const MAIN_SKILL: &str = include_str!("chat/main.md");
/// In the system prompt unless subagents are off: when to use `task`.
const SUBAGENTS_SKILL: &str = include_str!("chat/subagents.md");
/// Builtins worth running when typed at the prompt; `cd` changes uz's own
/// directory, and `source`, `export`, `alias` and the like change the shell
/// state later commands run with. Keywords like `if` and `for` are left out:
/// they start sentences.
const BUILTINS: &[&str] = &[
    "cd", "echo", "printf", "pwd", "type", "command", "time", "source", ".", "export", "unset",
    "alias", "unalias", "declare", "umask", "ulimit",
];

/// A command runs on the terminal: Ctrl-C stops it, not uz.
static FOREGROUND: AtomicBool = AtomicBool::new(false);

/// The model is working on a line: Ctrl-C stops it, like Esc, not uz.
static BUSY: AtomicBool = AtomicBool::new(false);

/// Told when Ctrl-C stops the model.
static STOP: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// A prompt or a command has the terminal: Esc isn't watched for.
static LENT: AtomicBool = AtomicBool::new(false);

/// The terminal settings from before the Esc watcher changed them; Some while
/// they are changed.
static SAVED: Mutex<Option<libc::termios>> = Mutex::new(None);

/// Locks `SAVED`, poisoned or not. The watcher holds it only to look at or
/// change the settings, never across `poll` or `read`: they can block for
/// seconds, and a thread that hands the terminal back (Ctrl-C, `chat exit`)
/// would wait on it while the user answers nothing.
fn saved() -> std::sync::MutexGuard<'static, Option<libc::termios>> {
    SAVED.lock().unwrap_or_else(|e| e.into_inner())
}

/// The process groups of the jobs still running, stopped when uz exits.
static GROUPS: Mutex<BTreeSet<i32>> = Mutex::new(BTreeSet::new());

/// Set when Ctrl-L cleared the screen: the context goes with it, before the
/// line being typed is sent.
static CLEARED: AtomicBool = AtomicBool::new(false);

/// Set when Ctrl-D was pressed: at the prompt, at a question or while the
/// model works, it closes the session once the model is stopped.
static QUIT: AtomicBool = AtomicBool::new(false);

/// The AI is on and typed commands run straight away: what the prompt loop
/// decides from, kept for the line editor to color the line the same way.
static AI: AtomicBool = AtomicBool::new(false);
/// `--no-subagents`: no `task` tool, and compaction on the session's own
/// model; set once at start, by `uz` or [`start_with`].
pub static NO_SUBAGENTS: AtomicBool = AtomicBool::new(false);
/// `--drive`: uz suggests what's next and runs approved work packages; see
/// [`drive`].
pub use drive::{
    DRIVE, EPHEMERAL, SILENT, drive_child, drive_has_problem, drive_jobs, drive_many, forge_token,
    read_issue, rewrite,
};

/// Whether subagents are on: the `task` tool, and compaction on a faster model.
fn subagents() -> bool {
    !NO_SUBAGENTS.load(Ordering::Relaxed)
}
static SHELL: AtomicBool = AtomicBool::new(false);

/// The last command the user typed failed: the ₿ turns red, like in bash.
static FAILED: AtomicBool = AtomicBool::new(false);

fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        // graviola is pure Rust, see `kube::cloudflare::client`.
        let _ = rustls_graviola::default_provider().install_default();
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(600))
            .build()
            .expect("HTTP client")
    })
}

/// `ask` confirms every command and change instead of running it straight away;
/// `output` shows what the commands print as well as the model's replies;
/// `commands` shows the model's command lines instead of their titles;
/// `shell` runs a line that is a command instead of sending it to the model;
/// `search` is where web_search looks, the first with a key if not given.
pub fn main(
    ask: bool,
    output: bool,
    commands: bool,
    shell: bool,
    search: Option<Search>,
) -> ExitCode {
    headless::start();
    // Worker threads keep reading the jobs' pipes while the prompt waits.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");
    let result = runtime.block_on(run(ask, output, commands, shell, search));
    stop_jobs();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// A search engine web_search can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Search {
    Parallel,
    Exa,
    DuckDuckGo,
}

/// The engine web_search uses, with its key.
#[derive(Debug, PartialEq, Eq)]
enum Engine {
    Parallel(String),
    Exa(String),
    DuckDuckGo,
}

impl Engine {
    /// The one asked for, else Parallel, then Exa, whichever has a key, else
    /// DuckDuckGo.
    fn pick(search: Option<Search>) -> Result<Engine> {
        let settings = providers::settings();
        let (parallel, exa) = (settings.parallel_key.clone(), settings.exa_key.clone());
        let key = |key: Option<String>, name: &str, site: &str| {
            key.ok_or_else(|| {
                anyhow!(
                    "add search: {name}: api_key: ({site}) to {} to search with it",
                    providers::path().display()
                )
            })
        };
        Ok(match search {
            Some(Search::Parallel) => {
                Engine::Parallel(key(parallel, "parallel", "https://parallel.ai")?)
            }
            Some(Search::Exa) => Engine::Exa(key(exa, "exa", "https://exa.ai")?),
            Some(Search::DuckDuckGo) => Engine::DuckDuckGo,
            None => parallel
                .map(Engine::Parallel)
                .or_else(|| exa.map(Engine::Exa))
                .unwrap_or(Engine::DuckDuckGo),
        })
    }
}

/// The providers a session can talk to, from `agent.yaml`; see
/// [`crate::providers`].
pub(crate) use crate::providers::{Kind, Provider};

/// A model on a provider: what `uz agent model` lists and switches to.
#[derive(Clone, Debug)]
pub(crate) struct Choice {
    /// The provider's name in `agent.yaml`.
    pub(crate) provider: String,
    /// The provider's id for it; the Claude subscription's are OpenRouter's.
    pub(crate) model: String,
    /// From the provider's whole list, not the few it offers first: `opus`
    /// means the picked Opus, not every Opus OpenRouter ever served.
    pub(crate) extra: bool,
}

impl PartialEq for Choice {
    fn eq(&self, other: &Choice) -> bool {
        self.provider == other.provider && self.model == other.model
    }
}

impl Eq for Choice {}

impl Choice {
    pub(crate) fn new(provider: &str, model: &str) -> Choice {
        Choice {
            provider: provider.to_string(),
            model: model.to_string(),
            extra: false,
        }
    }

    fn extra(provider: &str, model: &str) -> Choice {
        Choice {
            extra: true,
            ..Choice::new(provider, model)
        }
    }
}

/// The name a model goes by whoever serves it: `anthropic/claude-opus-5.5`
/// and Copilot's `claude-opus-5-5` are both `claude-opus-5.5`.
fn common_name(model: &str) -> String {
    let name = model.rsplit('/').next().unwrap_or(model).to_lowercase();
    let chars: Vec<char> = name.chars().collect();
    chars
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let digits = |j: Option<usize>| {
                j.and_then(|j| chars.get(j))
                    .is_some_and(char::is_ascii_digit)
            };
            if *c == '-' && digits(i.checked_sub(1)) && digits(Some(i + 1)) {
                '.'
            } else {
                *c
            }
        })
        .collect()
}

/// A model list from the cache under `key`, unless `refresh` or it was
/// fetched more than a day ago; else from `fetch`, and kept in the cache.
/// When the fetch fails, a stale list is still taken.
async fn cached_list<F>(key: &str, refresh: bool, fetch: F) -> Result<Vec<String>>
where
    F: std::future::Future<Output = Result<Vec<String>>>,
{
    let cached = (!refresh)
        .then(|| cache_get(key))
        .flatten()
        .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok());
    match cached {
        Some(models) if cache_fresh(key) => Ok(models),
        stale => match fetch.await {
            Ok(models) => {
                cache_set(key, json!(models));
                Ok(models)
            }
            Err(err) => match stale {
                Some(models) => {
                    note!("{key}'s models: {err:#}; taking the list from before");
                    Ok(models)
                }
                None => Err(err),
            },
        },
    }
}

/// The models of every provider that can be talked to: the ones each
/// offers first (`models:` in the file, else uz's picks for OpenRouter and
/// the Claude subscription), then the rest of what it lists. The lists come
/// from the cache (see [`cache_path`]); a list that isn't there yet is
/// fetched, and `refresh` fetches them all again.
pub(crate) async fn pool(providers: &[Provider], refresh: bool) -> Vec<Choice> {
    let mut pool = Vec::new();
    for provider in providers {
        let name = provider.name.as_str();
        let picks: Vec<String> = if !provider.models.is_empty() {
            provider.models.clone()
        } else {
            match provider.kind {
                Kind::OpenRouter => MODELS.iter().map(|m| m.to_string()).collect(),
                Kind::Claude => CLAUDE_MODELS.iter().map(|m| m.to_string()).collect(),
                Kind::OpenAi | Kind::Copilot => Vec::new(),
            }
        };
        pool.extend(picks.iter().map(|m| Choice::new(name, m)));
        if !provider.list_models {
            continue;
        }
        let listed: Result<Vec<String>> = match provider.kind {
            Kind::OpenRouter => {
                let list = if refresh {
                    refresh_models().await
                } else {
                    models().await
                };
                list.map(|list| {
                    list.iter()
                        .filter_map(chat_model_id)
                        .map(String::from)
                        .collect()
                })
            }
            // The subscription has no list to ask for.
            Kind::Claude => Ok(Vec::new()),
            Kind::Copilot => {
                cached_list(
                    &format!("copilot:{name}"),
                    refresh,
                    copilot::models(&provider.key),
                )
                .await
            }
            Kind::OpenAi => {
                cached_list(&format!("openai:{name}"), refresh, openai_models(provider)).await
            }
        };
        match listed {
            Ok(models) => {
                // Copilot's list is what the account may pick: all of it is
                // offered, none of it extra.
                let extra = provider.kind != Kind::Copilot;
                for model in models.iter().filter(|m| !picks.contains(m)) {
                    pool.push(if extra {
                        Choice::extra(name, model)
                    } else {
                        Choice::new(name, model)
                    });
                }
            }
            Err(err) => note!("{}'s models: {err:#}", provider.label()),
        }
    }
    pool
}

/// The ids an OpenAI-style provider's `/models` lists.
async fn openai_models(provider: &Provider) -> Result<Vec<String>> {
    let mut request = client()
        .get(format!("{}/models", provider.base_url))
        .timeout(Duration::from_secs(20));
    if !provider.key.is_empty() {
        request = request.bearer_auth(&provider.key);
    }
    for (name, value) in &provider.headers {
        request = request.header(name, value);
    }
    let list: Value = request
        .send()
        .await
        .with_context(|| format!("calling {}", provider.label()))?
        .error_for_status()?
        .json()
        .await
        .context("reading the model list")?;
    let mut ids: Vec<String> = list["data"]
        .as_array()
        .ok_or_else(|| anyhow!("the model list came without data"))?
        .iter()
        .filter_map(|m| m["id"].as_str().map(String::from))
        .collect();
    ids.sort();
    ids.dedup();
    Ok(ids)
}

/// The model a session on `provider` starts on: the one the file names,
/// else uz's default for OpenRouter and the Claude subscription, else the
/// first it lists.
fn default_model(provider: &Provider, pool: &[Choice]) -> String {
    if let Some(model) = &provider.default_model {
        return model.clone();
    }
    match provider.kind {
        Kind::OpenRouter if provider.models.is_empty() => DEFAULT_MODEL.to_string(),
        Kind::Claude if provider.models.is_empty() => DEFAULT_CLAUDE_MODEL.to_string(),
        _ => pool
            .iter()
            .find(|c| c.provider == provider.name)
            .map(|c| c.model.clone())
            .unwrap_or_default(),
    }
}

/// The provider named `name`, in any case.
fn named<'a>(providers: &'a [Provider], name: &str) -> Option<&'a Provider> {
    providers
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(name.trim()))
}

/// The provider a session starts on: the one `UZ_PROVIDER` names, else
/// `provider:` in `agent.yaml`, when it can be talked to; else the first in
/// the file that can.
fn start_provider(providers: &[Provider]) -> Option<&Provider> {
    let wanted = env("UZ_PROVIDER").or_else(|| providers::settings().provider.clone());
    let found = wanted.as_deref().and_then(|name| named(providers, name));
    if let (Some(name), None) = (&wanted, found) {
        note!(
            "the provider to start on is {name}, but {} has no usable provider {name}",
            providers::path().display()
        );
    }
    found.or(providers.first())
}

/// The model a session on `start` starts on: `UZ_MODEL`, else `model:` in
/// `agent.yaml` when it was saved for that provider, else the provider's
/// default. An alias (`UZ_MODEL=opus`) is the model it means on `start`.
fn start_model(start: &Provider, pool: &[Choice], prefer: &Prefer) -> String {
    let named = named_start_model(start, pool);
    if prefer.resolve(&named).eq_ignore_ascii_case(named.trim()) {
        return named;
    }
    let on_start: Vec<Choice> = pool
        .iter()
        .filter(|c| c.provider == start.name)
        .cloned()
        .collect();
    choice_named(&on_start, &named, prefer, &start.name)
        .map(|c| c.model)
        .unwrap_or_else(|| prefer.resolve(&named))
}

fn named_start_model(start: &Provider, pool: &[Choice]) -> String {
    let settings = providers::settings();
    env("UZ_MODEL")
        .or_else(|| {
            settings.model.clone().filter(|_| {
                settings
                    .provider
                    .as_deref()
                    .is_none_or(|p| p.eq_ignore_ascii_case(&start.name))
            })
        })
        .unwrap_or_else(|| default_model(start, pool))
}

/// The models `subagent_models:` gives the kinds, said when it names one
/// that isn't.
fn start_sub_models() -> Vec<(String, String)> {
    let models = providers::settings().subagent_models.clone();
    for (kind, _) in models.iter().filter(|(k, _)| !sub::is_kind(k)) {
        note!(
            "subagent_models: there is no kind of subagent {kind}; one of {}",
            sub::kinds()
        );
    }
    models
}

/// What to say when no provider can be talked to.
fn no_provider() -> String {
    format!(
        "no provider has a key: add one under providers: in {}, or log in with \
         `uz agent login claude` or `uz agent login copilot`",
        providers::path().display()
    )
}

struct Session {
    /// The providers that can be talked to, from `agent.yaml`.
    providers: Vec<Provider>,
    /// The name of the one `model` runs on.
    provider: String,
    /// The model every line goes to.
    model: String,
    /// What `uz agent model` lists and picks from.
    pool: Vec<Choice>,
    /// Which provider a model several serve is taken from.
    prefer: Prefer,
    ask: bool,
    /// OpenRouter's reasoning effort: low, medium or high.
    effort: String,
    messages: Vec<Value>,
    /// Print what commands and jobs print, not only the model's replies.
    show_output: bool,
    /// Print the model's command lines, not the few words on what they do.
    show_commands: bool,
    jobs: BTreeMap<usize, Job>,
    next_job: usize,
    search: Engine,
    /// The job bash is waiting on, stopped if Esc is pressed meanwhile.
    waiting: Option<usize>,
    /// What OpenRouter's last reply said the turn took in tokens.
    last_usage: Option<Value>,
    /// The tokens every request has billed so far, shown beside the spinner.
    tokens: Tokens,
    /// What this conversation took, saved with it: unlike `tokens`, a
    /// cleared context starts it again.
    stats: stats::Stats,
    /// What the subagents' requests took, by kind and model (`explore on
    /// claude-haiku-5.5`): also in `tokens`, and on lines of their own in
    /// `uz agent status`.
    subs: BTreeMap<String, Tokens>,
    /// The model the subagents run on, a tier or a name: `--subagent-model`,
    /// else `subagent_model:` in `agent.yaml`, until `uz agent model --sub`
    /// switches it; empty for each kind's own.
    sub_model: String,
    /// A kind and the model it runs on, over `sub_model`: `subagent_models:`
    /// in `agent.yaml`, until `uz agent model --sub KIND=MODEL` switches it.
    sub_models: Vec<(String, String)>,
    /// The subagents' conversations not saved yet: they go beside the
    /// session's file once it has one.
    transcripts: Vec<Value>,
    /// When the line being worked on was typed: the spinner counts from it.
    since: Instant,
    /// The AGENTS.md files in the system prompt, outermost first: the ones
    /// for the working directory, and for every place a tool has worked in.
    instructed: Vec<PathBuf>,
    /// The ones of them in the system prompt; the others were handed on in
    /// the conversation, so the cached prompt stays as it is.
    prompted: Vec<PathBuf>,
    /// Sent as `prompt_cache_key`, so the requests of the session go where
    /// its prompt is cached.
    cache_key: String,
    /// The lines typed for the model, oldest first, with where each sits in
    /// `messages`: what `uz agent rewind` goes back to.
    asked: Vec<(usize, String)>,
    /// Every line typed for the model, with when, oldest first, including
    /// the ones a rewind or a compaction dropped: what Up finds in this
    /// session, and only in it.
    prompts: Vec<(u64, String)>,
    /// The names of the skills on, in the order they were turned on: the
    /// ones found here go into the system prompt (see [`skills`]).
    skills: Vec<String>,
    /// When the conversation's first line was typed: it names its file in
    /// the sessions directory.
    started: Option<chrono::DateTime<chrono::Local>>,
    /// The file in the sessions directory the conversation is saved in,
    /// once it has been; a cleared context starts another.
    saved_as: Option<PathBuf>,
    /// A hash of what was saved last, so an unchanged session isn't
    /// written again.
    saved: u64,
}

/// A command started by bash, followed with job_output and stopped with job_kill.
struct Job {
    child: tokio::process::Child,
    /// Its process group, which is its pid.
    group: i32,
    output: Arc<Mutex<Output>>,
    /// How much of the output the model has seen.
    seen: usize,
    /// Copy the output to the terminal as it comes: while bash waits for it.
    echo: Arc<AtomicBool>,
    readers: Vec<JoinHandle<()>>,
    status: Option<ExitStatus>,
    /// Where its bash ended up, for a command waited on.
    state: Option<shell::Started>,
}

/// A job's stdout and stderr together; only the last `MAX_KEPT` bytes stay.
#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    /// Bytes dropped from the front.
    start: usize,
}

impl Output {
    fn push(&mut self, chunk: &[u8]) {
        self.bytes.extend_from_slice(chunk);
        if self.bytes.len() > MAX_KEPT {
            let cut = self.bytes.len() - MAX_KEPT;
            self.bytes.drain(..cut);
            self.start += cut;
        }
    }

    /// What came after `seen`, and the new `seen`.
    fn since(&self, seen: usize) -> (String, usize) {
        let mut text = String::new();
        if seen < self.start {
            text.push_str("[earlier output dropped]\n");
        }
        let from = seen.saturating_sub(self.start).min(self.bytes.len());
        text.push_str(&String::from_utf8_lossy(&self.bytes[from..]));
        (text, self.start + self.bytes.len())
    }
}

/// Copies one of a job's pipes into its output until it closes.
fn pump<R: AsyncRead + Unpin + Send + 'static>(
    job: usize,
    from: Option<R>,
    output: Arc<Mutex<Output>>,
    echo: Arc<AtomicBool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(mut from) = from else { return };
        let mut buf = [0; 8192];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            if echo.load(Ordering::Relaxed) {
                out::output(job, &buf[..n]);
            }
            output.lock().unwrap().push(&buf[..n]);
        }
    })
}

fn signal_group(group: i32, signal: i32) {
    // SAFETY: kill only sends a signal; a negative pid names the group.
    unsafe { libc::kill(-group, signal) };
}

/// Waits up to `secs` for every process of a group to be gone.
async fn group_gone(group: i32, secs: u64) -> bool {
    let until = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        // SAFETY: signal 0 only checks whether the group still exists.
        if unsafe { libc::kill(-group, 0) } == -1 {
            return true;
        }
        if tokio::time::Instant::now() >= until {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// On the way out of uz: stops the jobs, and drops what was typed on the
/// terminal and not read yet, so a prompt typed ahead isn't run by the
/// shell uz leaves to.
fn stop_jobs() {
    for group in std::mem::take(&mut *GROUPS.lock().unwrap()) {
        signal_group(group, libc::SIGTERM);
    }
    // SAFETY: tcflush only discards the input queue of fd 0; on a file or
    // pipe it fails and changes nothing.
    unsafe {
        libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
    }
}

/// Whether a command line deletes files. It errs on the side of asking:
/// `git rm` and `echo rm` count too.
fn deletes(command: &str) -> bool {
    command
        .split(|c: char| c.is_whitespace() || ";|&()<>`'\"{}$".contains(c))
        .map(|word| word.trim_start_matches('\\'))
        .map(|word| word.rsplit('/').next().unwrap_or(word))
        .any(|word| DELETES.contains(&word))
}

/// Whether a command gets the terminal: only `ssh-add`, which asks for a key's
/// passphrase.
fn on_terminal(command: &str) -> bool {
    let word = command.split_whitespace().next().unwrap_or("");
    word.rsplit('/').next() == Some("ssh-add")
}

async fn run(
    ask: bool,
    output: bool,
    commands: bool,
    shell: bool,
    search: Option<Search>,
) -> Result<()> {
    SHELL.store(shell, Ordering::Relaxed);
    // Read PATH and the user's aliases while the session starts and they type,
    // not when the first key or line comes: the prompt colors nothing till then.
    std::thread::spawn(move || {
        path_index();
        if shell {
            user_shell();
        }
        WARM.store(true, Ordering::Relaxed);
    });
    let mut session = Session::new(ask, output, commands, search).await?;
    let ai = AI.load(Ordering::Relaxed);
    if !shell && !ai {
        std::thread::spawn(user_shell);
    }
    let start = START.lock().unwrap_or_else(|e| e.into_inner()).take();
    match start {
        Some(Start::Import(file)) => session.import_picked(&file)?,
        Some(Start::Checkout(path)) => session.checkout(&path.display().to_string())?,
        None => {}
    }
    tokio::spawn(async {
        while tokio::signal::ctrl_c().await.is_ok() {
            if FOREGROUND.load(Ordering::Relaxed) {
                continue;
            }
            if BUSY.load(Ordering::Relaxed) {
                STOP.notify_waiters();
                continue;
            }
            stop_jobs();
            restore_terminal(&mut saved());
            eprintln!();
            std::process::exit(130);
        }
    });
    let mut shown: Option<String> = None;
    let mut drive = if drive::on() && ai {
        drive::Drive::new()
    } else {
        drive::Drive::default()
    };
    loop {
        // What the last line did is in the session's file before the next.
        session.save();
        follow_session(&session.prompts);
        if QUIT.swap(false, Ordering::Relaxed) {
            eprintln!();
            return Ok(());
        }
        // With `--drive`, uz may have a line of its own to send before the
        // user's: a suggestion, or the next turn on the board.
        if drive::on()
            && ai
            && let Some(step) = drive.next().await
        {
            if step.fresh {
                session.save();
                session.forget();
            }
            if let Some(wait) = step.wait {
                if !wait_or_stop(wait).await {
                    note!("stopped");
                    drive.stopped(None, None).await;
                }
                continue;
            }
            drive::suggesting(step.suggesting);
            drive::set_alone(step.alone);
            drive::set_agent(&session.model);
            out::mute(step.alone && drive::silent());
            let went = send_line(&mut session, &step.line, None, &mut shown).await;
            out::mute(false);
            drive::set_alone(false);
            drive::suggesting(false);
            let trail = session.trail();
            match went {
                _ if drive::over_budget() => {
                    // What it left running would go on using the machine.
                    stop_jobs();
                    drive.out_of_budget(trail).await;
                }
                Went::Through => drive.turn_over(&session.last_reply(), trail).await,
                Went::Stopped => drive.stopped(trail, None).await,
                Went::Failed(err) => drive.stopped(trail, Some(&err)).await,
            }
            continue;
        }
        let Some(line) = read_prompt(&prompt())? else {
            eprintln!();
            return Ok(());
        };
        // Kept in bash's history, unless it goes to the model below.
        let mut typed = TypedLine::new(&line);
        // Ctrl-L comes while the line is typed, so the line goes fresh.
        if CLEARED.swap(false, Ordering::Relaxed) {
            session.forget();
            note!("context cleared");
        }
        // A line starting with a space is for the model, never a command.
        let spaced = line.starts_with(char::is_whitespace);
        let line = agent_alias(line.trim());
        let line = line.as_ref();
        let agent = agent_command(line);
        if line == "exit" || matches!(agent, Some("exit" | "quit")) {
            return Ok(());
        }
        if !ai && (agent_model_line(line).is_some() || agent.is_some() || agent_arg_line(line)) {
            eprintln!("· AI off: {}, to turn it on", no_provider());
            continue;
        }
        if line == "uz agent model-update" {
            drop(session.update_models().await);
            continue;
        }
        if let Some(rest) = agent_model_line(line) {
            let name = rest.trim();
            if let Some(sub) = sub_model_arg(name) {
                drop(session.switch_sub(sub));
                continue;
            }
            if name.is_empty()
                || choice_named(&session.pool, name, &session.prefer, &session.provider).is_none()
            {
                session.pick_model(name)
            } else {
                session.switch_and_save(name);
            }
            shown = Some(session.models());
            continue;
        }
        if agent == Some("status") {
            drop(session.status().await);
            continue;
        }
        if let Some(arg) = agent_arg(line, "rewind") {
            session.rewind(arg);
            continue;
        }
        if let Some(arg) = agent_arg(line, "effort") {
            session.pick_effort(arg);
            continue;
        }
        if let Some(arg) = agent_arg(line, "skill") {
            session.pick_skills(arg);
            continue;
        }
        if let Some(arg) = agent_arg(line, "export") {
            match session.export(arg) {
                Ok(path) => note!("exported to {}", path.display()),
                Err(err) => note!("{err:#}"),
            }
            continue;
        }
        if let Some(arg) = agent_arg(line, "session") {
            if let Err(err) = session.checkout(arg) {
                note!("{err:#}");
            }
            shown = Some(session.models());
            continue;
        }
        if let Some(arg) = agent_arg(line, "import") {
            if let Err(err) = session.import_picked(arg) {
                note!("{err:#}");
            }
            shown = Some(session.models());
            continue;
        }
        if agent == Some("compact") {
            if let Err(err) = session.compact().await {
                note!("{err:#}");
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        // A typed command runs straight away, without the model: no `· model`
        // print, and nothing about it in the next turn.
        let command = direct_command(line).filter(|_| !(spaced && ai));
        if command.is_none() && !ai {
            continue;
        }
        // A prompt stays in its session; a command goes everywhere.
        match command {
            Some(_) => typed.command(),
            None => typed.prompt(&mut session),
        }
        let went = send_line(&mut session, line, command, &mut shown).await;
        // The user's own task is done: with `--drive`, uz comes with what next.
        if matches!(went, Went::Through) && command.is_none() {
            drive.after_task();
        }
    }
}

/// Waits `wait`, Esc or Ctrl-C ending it early: whether it went the whole way.
async fn wait_or_stop(wait: Duration) -> bool {
    let ctrl_c = STOP.notified();
    tokio::pin!(ctrl_c);
    ctrl_c.as_mut().enable();
    BUSY.store(true, Ordering::Relaxed);
    let waited = tokio::select! {
        () = tokio::time::sleep(wait) => true,
        () = escape() => false,
        () = ctrl_c => false,
    };
    BUSY.store(false, Ordering::Relaxed);
    waited
}

/// How a line sent to the model, or run, ended.
enum Went {
    Through,
    /// Esc or Ctrl-C.
    Stopped,
    /// With the error it failed with.
    Failed(String),
}

/// Sends a line: a prompt to the model, or `command` to run straight away;
/// Esc or Ctrl-C stops it. Whether it went to the end without an error.
async fn send_line(
    session: &mut Session,
    line: &str,
    command: Option<&str>,
    shown: &mut Option<String>,
) -> Went {
    // The model the line goes to, printed when it is new; the same
    // again stays silent.
    if command.is_none() && shown.as_deref() != Some(session.models().as_str()) {
        note!("{}", session.models());
    }
    // Where the prompt was sent: the model may cd away while it works,
    // and the user gets the prompt back where they sent it from.
    let sent_in = command
        .is_none()
        .then(|| std::env::current_dir().ok())
        .flatten();
    let shown_after = async {
        match command {
            Some(command) => session.run_typed(command).await,
            None => session.ask(line).await,
        }
    };
    let ctrl_c = STOP.notified();
    tokio::pin!(ctrl_c);
    ctrl_c.as_mut().enable();
    BUSY.store(true, Ordering::Relaxed);
    let (done, stopped) = tokio::select! {
        done = shown_after => match done {
            Err(err) if err.is::<Stopped>() => (Ok(()), true),
            done => (done, false),
        },
        // A typed command has the terminal and Ctrl-C to stop it: no Esc
        // watcher to take keys from it or leave it in cbreak.
        () = escape(), if command.is_none() => (Ok(()), true),
        () = ctrl_c => (Ok(()), true),
        () = drive::past_budget() => (Ok(()), true),
    };
    BUSY.store(false, Ordering::Relaxed);
    if stopped {
        out::text_end();
        match drive::over_budget() {
            true => session.stopped_by(
                "uz, as the package's budget is used up",
                "uz stopped you there: the package's budget is used up.",
            ),
            false => {
                note!("stopped");
                session.stopped();
            }
        }
    }
    let went = match &done {
        _ if stopped => Went::Stopped,
        Ok(()) => Went::Through,
        Err(err) => Went::Failed(format!("{err:#}")),
    };
    if let Err(err) = done {
        if headless::on() {
            headless::emit(json!({"type": "error", "text": format!("{err:#}")}));
        } else {
            eprintln!("uz: {err:#}");
        }
    }
    if let Some(dir) = sent_in {
        session.back_to(&dir);
    }
    // What the line took, left on the screen once the spinner is gone.
    if command.is_none()
        && let Some(line) = session.tokens.done(session.since.elapsed().as_secs())
    {
        if headless::on() {
            headless::emit(json!({"type": "done", "text": line}));
        } else if out::tty() {
            eprintln!("\x1b[2m· {line}\x1b[0m\n");
        } else {
            eprintln!("· {line}\n");
        }
    }
    // A tool call may have switched the model or cleared the context
    // without the prompt loop seeing it; what the model last ran on is
    // what the next line starts from.
    *shown = Some(session.models());
    if CLEARED.swap(false, Ordering::Relaxed) {
        session.save();
        session.forget();
        note!("context cleared");
    }
    went
}

/// The command line a typed line runs straight away, without the model: with
/// the AI off every line does, with it on only one that reads like a command.
/// Models that cache a prompt only up to a `cache_control` breakpoint; the
/// others (OpenAI, DeepSeek, GLM, ...) cache a repeated prefix by themselves.
fn caches_on_request(model: &str) -> bool {
    model.starts_with("anthropic/") || model.starts_with("google/")
}

/// `messages` for a request: for a model that needs it, the system prompt,
/// the last message and the one the request before ended on (the one before
/// the latest reply) carry a cache breakpoint, so each request reads all
/// but its newest messages from the cache, even after a big batch of tool
/// calls. The history itself stays as it is.
fn cached(model: &str, messages: &[Value]) -> Vec<Value> {
    let mut messages = messages.to_vec();
    if !caches_on_request(model) {
        return messages;
    }
    let last = messages.len().saturating_sub(1);
    let previous = messages
        .iter()
        .rposition(|m| m["role"] == "assistant")
        .and_then(|i| i.checked_sub(1))
        .unwrap_or(0);
    for (i, message) in messages.iter_mut().enumerate() {
        if i != 0 && i != last && i != previous {
            continue;
        }
        // A tool call with no text has no content to mark.
        if let Some(text) = message["content"].as_str().filter(|t| !t.is_empty()) {
            let parts = if message["role"] == "system" {
                claude::split(text)
            } else {
                vec![text]
            };
            message["content"] = json!(
                parts
                    .into_iter()
                    .map(|t| json!({"type": "text", "text": t, "cache_control": claude::breakpoint()}))
                    .collect::<Vec<_>>()
            );
        }
    }
    messages
}

/// How many times a request is tried: a rate limit or a server hiccup is
/// worth a pause, not the end of the user's turn.
const ATTEMPTS: u32 = 4;

/// Posts `body` to the chat completions of an OpenAI-style `provider`
/// (OpenRouter is one) and returns the response once it is a success,
/// trying again after a pause on a network error, 429 or 5xx.
async fn open(provider: &Provider, body: &Value) -> Result<reqwest::Response> {
    let name = provider.label();
    let mut attempt = 1;
    loop {
        let mut request = client()
            .post(format!("{}/chat/completions", provider.base_url))
            .json(body);
        if !provider.key.is_empty() {
            request = request.bearer_auth(&provider.key);
        }
        for (header, value) in &provider.headers {
            request = request.header(header, value);
        }
        let (retry, error) = match request.send().await {
            Err(e) => (
                true,
                anyhow::Error::new(e).context(format!("calling {name}")),
            ),
            Ok(response) if response.status().is_success() => return Ok(response),
            Ok(response) => {
                let status = response.status();
                let text = response.text().await.unwrap_or_default();
                let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                let msg = value["error"]["message"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| text.trim().chars().take(300).collect());
                let retry = status.as_u16() == 429 || status.is_server_error();
                (retry, anyhow::anyhow!("{name}: {status}: {msg}"))
            }
        };
        if !retry || attempt == ATTEMPTS {
            return Err(error);
        }
        eprintln!("\x1b[2m· {error:#}; trying again\x1b[0m");
        tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
        attempt += 1;
    }
}

/// Posts `body` and returns the whole reply, for requests that don't stream.
async fn send(provider: &Provider, body: &Value) -> Result<Value> {
    let value: Value = open(provider, body)
        .await?
        .json()
        .await
        .with_context(|| format!("reading {}'s reply", provider.label()))?;
    if let Some(error) = value.get("error") {
        bail!(
            "{}: {}",
            provider.label(),
            error["message"].as_str().unwrap_or("no message")
        );
    }
    Ok(value)
}

/// The whole request posted to `provider`, in its own API; its reply is
/// OpenAI's. The session and its subagents all go through here, each with
/// the provider it runs on.
async fn send_on(provider: &Provider, body: &Value) -> Result<Value> {
    match provider.kind {
        Kind::OpenRouter => send(provider, body).await,
        Kind::OpenAi => send(provider, &plain_request(body)).await,
        Kind::Claude => claude::send(&provider.key, body).await,
        Kind::Copilot => copilot::send(&provider.key, body).await,
    }
}

/// What [`text_only`] got back, and from which model.
pub struct Written {
    pub text: String,
    /// The model's id, as its provider names it.
    pub model: String,
    /// The provider's name in `agent.yaml`.
    pub provider: String,
}

/// One request with no tools: `system` and `user` in, the model's text
/// out. For reading text it mustn't take orders from (`uz work draft`
/// reads Forgejo issues anyone can write): no tool is offered, so nothing
/// the text says can run anything. On the model a session would start on
/// (`UZ_MODEL`, `model:` in `agent.yaml`, the provider's default), or on
/// `model` (a name, an alias or a tier as `uz agent model` takes them).
pub async fn text_only(system: &str, user: &str, model: Option<&str>) -> Result<Written> {
    let providers = providers::usable();
    let start = start_provider(&providers)
        .cloned()
        .ok_or_else(|| anyhow!("{}", no_provider()))?;
    let pool = pool(&providers, false).await;
    let prefer = Prefer::load();
    let (provider, model) = match model.map(str::trim).filter(|m| !m.is_empty()) {
        Some(name) => {
            let choice = choice_named(&pool, name, &prefer, &start.name)
                .ok_or_else(|| anyhow!("no provider here serves a model {name}"))?;
            let provider = named(&providers, &choice.provider)
                .cloned()
                .ok_or_else(|| anyhow!("{}", no_provider()))?;
            (provider, choice.model)
        }
        None => {
            let model = start_model(&start, &pool, &prefer);
            (start, model)
        }
    };
    let body = json!({
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "reasoning": {"effort": "medium"},
    });
    let value = send_on(&provider, &body).await?;
    let text = value["choices"][0]["message"]["content"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or_else(|| anyhow!("{model} on {} wrote nothing", provider.label()))?;
    Ok(Written {
        text,
        model,
        provider: provider.name,
    })
}

/// The request streamed to `provider`: the reply comes as OpenAI's SSE
/// chunks, whichever API it was asked in.
async fn stream_on(provider: &Provider, body: &Value) -> Result<claude::Bytes> {
    let bytes = |response: reqwest::Response| -> claude::Bytes {
        Box::pin(
            response
                .bytes_stream()
                .map(|bytes| bytes.map(|b| b.to_vec()).map_err(std::io::Error::other)),
        )
    };
    Ok(match provider.kind {
        Kind::OpenRouter => bytes(open(provider, body).await?),
        Kind::OpenAi => bytes(open(provider, &plain_request(body)).await?),
        Kind::Claude => claude::stream(&provider.key, body).await?,
        Kind::Copilot => copilot::stream(&provider.key, body).await?,
    })
}

/// `messages` as a request to a `kind` of provider running `model` takes
/// them: with cache breakpoints for the ones that take them (see
/// [`cached`]), and without Claude's own blocks for any but Claude, which
/// may turn a field they don't know away.
fn for_provider(kind: Option<Kind>, model: &str, messages: &[Value]) -> Vec<Value> {
    let mut messages = if matches!(kind, Some(Kind::OpenRouter | Kind::Claude)) {
        cached(model, messages)
    } else {
        messages.to_vec()
    };
    if kind != Some(Kind::Claude) {
        for message in &mut messages {
            if let Some(message) = message.as_object_mut() {
                message.remove(claude::CONTENT);
            }
        }
    }
    messages
}

/// Reads a streamed reply to its end; `on_text` gets each piece of text as
/// it comes, for the terminal.
async fn read_reply(mut stream: claude::Bytes, mut on_text: impl FnMut(&str)) -> Result<Reply> {
    let mut pending = Vec::new();
    let mut reply = Reply::default();
    'stream: while let Some(bytes) = stream.next().await {
        pending.extend_from_slice(&bytes.context("reading the model's reply")?);
        while let Some(end) = pending.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = pending.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line);
            // Comments (": OPENROUTER PROCESSING") keep the connection alive.
            let Some(data) = line.trim().strip_prefix("data:").map(str::trim) else {
                continue;
            };
            if data == "[DONE]" {
                break 'stream;
            }
            let Ok(chunk) = serde_json::from_str::<Value>(data) else {
                continue;
            };
            let text = reply.add(&chunk)?;
            if !text.is_empty() {
                on_text(&text);
            }
        }
    }
    Ok(reply)
}

/// The chat's request as a plain OpenAI-style API takes it: without
/// OpenRouter's own fields, asking for the usage at the end of a stream.
fn plain_request(body: &Value) -> Value {
    copilot::request(body)
}

/// Whether `provider` takes `prompt_cache_key`: OpenRouter and OpenAI do.
fn takes_cache_key(provider: &Provider) -> bool {
    match provider.kind {
        Kind::OpenRouter => true,
        Kind::OpenAi => provider.base_url.contains("api.openai.com"),
        Kind::Claude | Kind::Copilot => false,
    }
}

/// A key of its own for each session, `uz-` and 16 hex digits.
fn cache_key() -> String {
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("uz-{hex}")
}

/// A reply as its chunks come in.
#[derive(Default)]
struct Reply {
    text: String,
    /// The tool calls by their index in the reply: id, name, arguments so far.
    calls: Vec<(String, String, String)>,
    /// Reasoning to hand back with the tool calls, merged by `index`.
    details: Vec<Value>,
    /// Claude's content blocks, to send back unchanged (see [`claude::CONTENT`]).
    blocks: Option<Value>,
    usage: Option<Value>,
}

impl Reply {
    /// Takes one chunk of the stream; returns the text it adds.
    fn add(&mut self, chunk: &Value) -> Result<String> {
        if let Some(error) = chunk.get("error") {
            bail!(
                "the model: {}",
                error["message"].as_str().unwrap_or("no message")
            );
        }
        if let Some(usage) = chunk.get("usage").filter(|u| !u.is_null()) {
            self.usage = Some(usage.clone());
        }
        if let Some(blocks) = chunk.get(claude::CONTENT).filter(|b| b.is_array()) {
            self.blocks = Some(blocks.clone());
        }
        let delta = &chunk["choices"][0]["delta"];
        for call in delta["tool_calls"].as_array().into_iter().flatten() {
            let i = call["index"].as_u64().unwrap_or(0) as usize;
            while self.calls.len() <= i {
                self.calls.push(Default::default());
            }
            let slot = &mut self.calls[i];
            if let Some(id) = call["id"].as_str() {
                slot.0 = id.into();
            }
            if let Some(name) = call["function"]["name"].as_str() {
                slot.1.push_str(name);
            }
            if let Some(args) = call["function"]["arguments"].as_str() {
                slot.2.push_str(args);
            }
        }
        for part in delta["reasoning_details"].as_array().into_iter().flatten() {
            let same = |d: &&mut Value| d["index"] == part["index"] && d["type"] == part["type"];
            match self.details.iter_mut().find(same) {
                Some(have) => {
                    for (k, v) in part.as_object().into_iter().flatten() {
                        match (have[k].as_str(), v.as_str()) {
                            // Text and encrypted data arrive in pieces; the rest is whole.
                            (Some(a), Some(b))
                                if matches!(k.as_str(), "text" | "summary" | "data") =>
                            {
                                have[k] = json!(format!("{a}{b}"));
                            }
                            _ => have[k] = v.clone(),
                        }
                    }
                }
                None => self.details.push(part.clone()),
            }
        }
        let text = delta["content"].as_str().unwrap_or_default();
        self.text.push_str(text);
        Ok(text.to_string())
    }

    /// The reply as a message for the history.
    fn message(self) -> Value {
        let mut message = json!({
            "role": "assistant",
            "content": if self.text.trim().is_empty() { Value::Null } else { json!(self.text.trim()) },
        });
        let calls: Vec<Value> = self
            .calls
            .into_iter()
            .filter(|c| !c.1.is_empty())
            .map(|(id, name, arguments)| {
                json!({"id": id, "type": "function", "function": {"name": name, "arguments": arguments}})
            })
            .collect();
        if !calls.is_empty() {
            message["tool_calls"] = json!(calls);
        }
        if !self.details.is_empty() {
            message["reasoning_details"] = json!(self.details);
        }
        if let Some(blocks) = self.blocks {
            message[claude::CONTENT] = blocks;
        }
        message
    }
}

/// The most lines `read_file` returns, and the longest a line may be.
const MAX_LINES: usize = 2000;
const MAX_LINE: usize = 2000;
/// The most paths `glob` returns, and the most matches `grep` can be asked for.
const MAX_PATHS: usize = 500;
const MAX_MATCHES: usize = 500;

/// Lines `offset` (from 1) onward, numbered, at most `limit` of them.
fn read_file(path: &str, offset: Option<u64>, limit: Option<u64>) -> Result<String> {
    let text = std::fs::read_to_string(path).context("reading the file")?;
    let start = offset.unwrap_or(1).max(1) as usize - 1;
    let limit = (limit.unwrap_or(MAX_LINES as u64) as usize).clamp(1, MAX_LINES);
    let total = text.lines().count();
    let mut out = String::new();
    for (i, line) in text.lines().enumerate().skip(start).take(limit) {
        let line = match line.char_indices().nth(MAX_LINE) {
            Some((end, _)) => format!("{}… [line cut]", &line[..end]),
            None => line.to_string(),
        };
        out.push_str(&format!("{:>6}\t{line}\n", i + 1));
    }
    if start + limit < total {
        out.push_str(&format!(
            "[{} more lines; read from offset {}]\n",
            total - start - limit,
            start + limit + 1
        ));
    } else if start >= total && total > 0 {
        out.push_str(&format!("[the file has {total} lines]\n"));
    }
    Ok(out)
}

/// The files under `root` that .gitignore leaves in, matching `glob` if given.
/// (The walker's own override globs would win over .gitignore, so the glob is
/// a filter of its own.)
fn walk(root: &str, glob: &str) -> Result<impl Iterator<Item = ignore::DirEntry>> {
    let root = if root.is_empty() { "." } else { root };
    let mut builder = ignore::WalkBuilder::new(root);
    builder.sort_by_file_path(|a, b| a.cmp(b));
    let mut matcher = ignore::gitignore::GitignoreBuilder::new(root);
    if !glob.is_empty() {
        matcher.add_line(None, glob).context("reading the glob")?;
    }
    let matcher = matcher.build().context("reading the glob")?;
    let all = glob.is_empty();
    Ok(builder.build().flatten().filter(move |e| {
        e.file_type().is_some_and(|t| t.is_file())
            && (all || matcher.matched(e.path(), false).is_ignore())
    }))
}

fn grep(pattern: &str, path: &str, glob: &str, limit: Option<u64>) -> Result<String> {
    let re = regex::Regex::new(pattern).context("reading the pattern")?;
    let limit = (limit.unwrap_or(100) as usize).clamp(1, MAX_MATCHES);
    let mut out = String::new();
    let mut found = 0;
    'files: for entry in walk(path, glob)? {
        // Binary files and unreadable ones are not text to search.
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        for (i, line) in text.lines().enumerate() {
            if !re.is_match(line) {
                continue;
            }
            let line = match line.char_indices().nth(300) {
                Some((end, _)) => format!("{}…", &line[..end]),
                None => line.to_string(),
            };
            out.push_str(&format!("{}:{}:{line}\n", entry.path().display(), i + 1));
            found += 1;
            if found == limit {
                out.push_str(&format!("[stopped at {limit} matches]\n"));
                break 'files;
            }
        }
    }
    Ok(if out.is_empty() {
        "no matches\n".into()
    } else {
        out
    })
}

fn glob(pattern: &str, path: &str) -> Result<String> {
    let mut out = String::new();
    for (found, entry) in walk(path, pattern)?.enumerate() {
        if found == MAX_PATHS {
            out.push_str(&format!("[stopped at {MAX_PATHS} files]\n"));
            break;
        }
        out.push_str(&format!("{}\n", entry.path().display()));
    }
    Ok(if out.is_empty() {
        "no files\n".into()
    } else {
        out
    })
}

/// The share of the model's window the doer may fill before uz compacts.
const COMPACT_AT: f64 = 0.7;
/// A tool's output older than the last `KEEP_RECENT` messages is cut to this.
const PRUNED: usize = 500;
const KEEP_RECENT: usize = 8;
const SUMMARY_PROMPT: &str = "You summarise a conversation between a user and a coding agent \
    so the agent can carry on from the summary alone. Write a few short paragraphs or a list: \
    what the user wants, what has been done and found (file paths, commands, decisions, errors \
    and how they were fixed), what is still to do, and anything the user said to keep in mind. \
    Keep names, paths and numbers exact. Leave out pleasantries and raw output.";

/// Cuts the output of tools in all but the latest messages to its start.
fn prune_tool_output(messages: &mut [Value]) {
    let end = messages.len().saturating_sub(KEEP_RECENT);
    for message in &mut messages[..end] {
        let Some(text) = message["content"].as_str().filter(|t| t.len() > PRUNED) else {
            continue;
        };
        if message["role"] != "tool" {
            continue;
        }
        let mut cut = PRUNED;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        message["content"] = json!(format!(
            "{}\n[older output cut to save context]",
            &text[..cut]
        ));
    }
}

/// `messages` as text for the model to summarise.
fn transcript(messages: &[Value]) -> String {
    let mut out = String::new();
    for message in messages {
        let role = message["role"].as_str().unwrap_or_default();
        if let Some(text) = content(message).filter(|t| !t.is_empty()) {
            let text: String = text.chars().take(4000).collect();
            out.push_str(&format!("[{role}] {text}\n"));
        }
        for call in message["tool_calls"].as_array().into_iter().flatten() {
            let args: String = call["function"]["arguments"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(500)
                .collect();
            out.push_str(&format!(
                "[tool call] {} {args}\n",
                call["function"]["name"].as_str().unwrap_or_default()
            ));
        }
    }
    out
}

fn name_of(call: &Value) -> String {
    call["function"]["name"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// The tools that only look: they can run side by side.
fn is_reading(name: &str) -> bool {
    matches!(
        name,
        "web_search" | "fetch_url" | "src" | "read_file" | "grep" | "glob" | "task"
    )
}

/// Runs one of the looking tools; failures go back to the model as its output.
async fn read_only(search: &Engine, call: &Value) -> String {
    let name = name_of(call);
    let args: Value = call["function"]["arguments"]
        .as_str()
        .and_then(|a| serde_json::from_str(a).ok())
        .unwrap_or(Value::Null);
    let arg = |k: &str| args[k].as_str().unwrap_or_default().to_string();
    let number = |k: &str| args[k].as_u64();
    let result = match name.as_str() {
        "web_search" => {
            let count = number("count").unwrap_or(10).clamp(1, 10);
            web_search(search, &arg("query"), count).await
        }
        "fetch_url" => fetch_url(&arg("url")).await,
        "src" => src(&arg("prefix")),
        "read_file" => {
            note!("read {}", arg("path"));
            read_file(&arg("path"), number("offset"), number("limit"))
        }
        "grep" => {
            note!("search for {}", arg("pattern"));
            grep(&arg("pattern"), &arg("path"), &arg("glob"), number("limit"))
        }
        "glob" => {
            note!("find {}", arg("pattern"));
            glob(&arg("pattern"), &arg("path"))
        }
        other => Err(anyhow!("there is no tool called '{other}'")),
    };
    result.unwrap_or_else(|err| format!("error: {err:#}"))
}

fn direct_command(line: &str) -> Option<&str> {
    if AI.load(Ordering::Relaxed) {
        typed_command(line).filter(|_| SHELL.load(Ordering::Relaxed))
    } else {
        Some(line.trim()).filter(|c| !c.is_empty())
    }
}

/// A typed `uz a ...` as `uz agent ...`, the way the command line takes it:
/// otherwise the chat wouldn't know `uz a skill` and the `a` reads as prose.
fn agent_alias(line: &str) -> std::borrow::Cow<'_, str> {
    match line.strip_prefix("uz a") {
        Some(rest) if rest.is_empty() || rest.starts_with(' ') => format!("uz agent{rest}").into(),
        _ => line.into(),
    }
}

/// A typed `uz agent model ...` line, which the chat takes itself instead of
/// running in bash: the rest of the line after `uz agent model`, or `Some("")`
/// for `uz agent model-update`.
fn agent_model_line(line: &str) -> Option<&str> {
    if line == "uz agent model-update" {
        return Some("");
    }
    line.strip_prefix("uz agent model")
        .filter(|rest| rest.is_empty() || rest.starts_with(' '))
}

/// What follows `--sub` in `uz agent model --sub [NAME]`: the subagents'
/// model, not the session's.
fn sub_model_arg(rest: &str) -> Option<&str> {
    rest.trim()
        .strip_prefix("--sub")
        .filter(|r| r.is_empty() || r.starts_with(' '))
        .map(str::trim)
}

/// `explore=haiku edit=opus copilot` after `--sub`: each kind and the model
/// named for it, the words after one up to the next kind's. `None` when
/// the words don't start with a kind and `=`, so they name one model for
/// all.
fn kind_args(arg: &str) -> Result<Option<Vec<(String, String)>>> {
    if !arg
        .split_whitespace()
        .next()
        .is_some_and(|w| w.contains('='))
    {
        return Ok(None);
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for word in arg.split_whitespace() {
        match (word.split_once('='), pairs.last_mut()) {
            (Some((kind, model)), _) => {
                if !sub::is_kind(kind) {
                    bail!(
                        "there is no kind of subagent {kind}; one of {}",
                        sub::kinds()
                    );
                }
                pairs.push((kind.to_ascii_lowercase(), model.to_string()));
            }
            (None, Some((_, model))) => {
                model.push(' ');
                model.push_str(word);
            }
            (None, None) => return Ok(None),
        }
    }
    Ok(Some(pairs))
}

/// The models `pairs` names for their kinds, checked as `--sub` checks one:
/// `None` for `default`, the kind's own again.
fn checked_kind_models(
    parent: &sub::Parent<'_>,
    pairs: &[(String, String)],
) -> Result<Vec<(String, Option<String>)>> {
    pairs
        .iter()
        .map(|(kind, model)| {
            let model = model.trim();
            if model.is_empty() {
                bail!("no model for {kind}: --sub {kind}=MODEL, or {kind}=default");
            }
            let value = match model.eq_ignore_ascii_case("default") {
                true => None,
                false => Some(sub::named_model(parent, model)?),
            };
            Ok((kind.clone(), value))
        })
        .collect()
}

/// Puts the models `set` names for their kinds into `models` and saves them
/// as `subagent_models:` for new sessions; what to say about the saving.
fn save_kind_models(
    models: &mut Vec<(String, String)>,
    set: &[(String, Option<String>)],
) -> String {
    let mut said = String::new();
    for (kind, value) in set {
        models.retain(|(k, _)| k != kind);
        if let Some(value) = value {
            models.push((kind.clone(), value.clone()));
        }
        said = match providers::save_subagent_model_for(kind, value.as_deref()) {
            Ok(path) => format!(", saved in {} for new `uz` sessions", path.display()),
            Err(err) => format!(" (not saved: {err:#})"),
        };
        let var = format!("UZ_SUBAGENT_MODEL_{}", kind.to_ascii_uppercase());
        if env(&var).is_some() {
            note!("{var} is set in this environment and wins over it");
        }
    }
    said
}

/// `uz agent compact`, `status`, `exit` or `quit` typed at the prompt: the
/// session's own commands, which it takes instead of running them in bash;
/// the word after `uz agent`.
fn agent_command(line: &str) -> Option<&'static str> {
    let rest = line.strip_prefix("uz agent ")?.trim();
    AGENT_COMMANDS.iter().find(|c| **c == rest).copied()
}

/// A typed `uz agent <name> [ARG]` for the commands that take an argument
/// (`rewind`, `effort`, `skill`, `export`, `import`, `session`), which the chat takes itself:
/// what comes after the name, trimmed.
fn agent_arg<'l>(line: &'l str, name: &str) -> Option<&'l str> {
    line.strip_prefix("uz agent ")?
        .strip_prefix(name)
        .filter(|rest| rest.is_empty() || rest.starts_with(' '))
        .map(str::trim)
}

/// The `uz agent` commands with an argument that the prompt takes itself.
const AGENT_ARG_COMMANDS: &[&str] = &["rewind", "effort", "skill", "export", "import", "session"];

/// Whether the line is one of [`AGENT_ARG_COMMANDS`].
fn agent_arg_line(line: &str) -> bool {
    AGENT_ARG_COMMANDS
        .iter()
        .any(|name| agent_arg(line, name).is_some())
}

/// `command` with its first word, the program, highlighted softly: bold cyan
/// on the theme's own background, which reads on dark and light backgrounds
/// alike without the harsh contrast of reverse video. What a line that runs
/// straight away looks like at the prompt.
fn color_program(command: &str) -> String {
    let end = command.find(char::is_whitespace).unwrap_or(command.len());
    format!(
        "\x1b[1;36m{}\x1b[22;39m{}",
        &command[..end],
        &command[end..]
    )
}

/// The command line to run when what was typed is one rather than something for
/// the model: a line starting with a program, builtin, alias or function. The
/// prompt colors the program as it is typed, so the user sees it will run; a
/// line starting with a space goes to the model whatever its first word.
fn typed_command(line: &str) -> Option<&str> {
    if line.starts_with(char::is_whitespace) {
        return None;
    }
    let first = line.split_whitespace().next()?;
    let known = BUILTINS.contains(&first) || runnable(first) || user_shell_knows(first);
    known.then_some(line.trim_end())
}

/// Whether a program by this name is on PATH, or at this path when it has a /.
/// Asked for every key typed in the first word of a line, so PATH is read once
/// into an index, not stat'ed again for each key: with a long PATH that took
/// tens of milliseconds a key and the typing lagged.
fn runnable(name: &str) -> bool {
    if name.contains('/') {
        return executable(std::path::Path::new(name));
    }
    path_index().names.contains(name)
}

fn executable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The programs on PATH, and when they were read.
struct PathIndex {
    names: std::collections::HashSet<String>,
    path: Option<OsString>,
    at: Instant,
}

/// How long the index is used before PATH is read again, behind the typing.
const PATH_INDEX_TTL: Duration = Duration::from_secs(5);

fn read_path_index() -> PathIndex {
    let path = std::env::var_os("PATH");
    let mut names = std::collections::HashSet::new();
    for dir in path.iter().flat_map(std::env::split_paths) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && !names.contains(name)
                && executable(&entry.path())
            {
                names.insert(name.to_string());
            }
        }
    }
    PathIndex {
        names,
        path,
        at: Instant::now(),
    }
}

/// The index of PATH, read the first time and again in the background when
/// it is old or PATH has changed, so a key never waits for it.
fn path_index() -> Arc<PathIndex> {
    static INDEX: OnceLock<RwLock<Arc<PathIndex>>> = OnceLock::new();
    static READING: AtomicBool = AtomicBool::new(false);
    let cell = INDEX.get_or_init(|| RwLock::new(Arc::new(read_path_index())));
    let current = cell.read().unwrap_or_else(|e| e.into_inner()).clone();
    let stale = current.at.elapsed() > PATH_INDEX_TTL || current.path != std::env::var_os("PATH");
    if stale && !READING.swap(true, Ordering::Relaxed) {
        std::thread::spawn(move || {
            let index = Arc::new(read_path_index());
            *cell.write().unwrap_or_else(|e| e.into_inner()) = index;
            READING.store(false, Ordering::Relaxed);
        });
    }
    current
}

/// The user's bash aliases and functions, read from an interactive bash at
/// the start and kept up to date by the commands they type, so a typed `ll`
/// or `g status` runs as it would in their own shell, and an alias or
/// function they define stays.
#[derive(Default, Clone)]
struct UserShell {
    /// Their shell options, variables, aliases and functions.
    definitions: shell::Definitions,
    /// What their bash completes each command with, `complete -p`.
    completions: String,
    /// Each alias and what it stands for.
    aliases: BTreeMap<String, String>,
    functions: BTreeSet<String>,
    /// Where bash keeps their history, `$HISTFILE`.
    history: Option<PathBuf>,
}

impl UserShell {
    fn new(definitions: shell::Definitions, completions: String, history: Option<PathBuf>) -> Self {
        let aliases = definitions
            .aliases
            .lines()
            .filter_map(|line| line.strip_prefix("alias ")?.split_once('='))
            .map(|(name, quoted)| {
                let value = quoted.strip_prefix('\'').and_then(|v| v.strip_suffix('\''));
                (
                    name.to_string(),
                    value.unwrap_or(quoted).replace("'\\''", "'"),
                )
            })
            .collect();
        let functions = definitions.names.lines().map(str::to_string).collect();
        UserShell {
            definitions,
            completions,
            aliases,
            functions,
            history,
        }
    }

    fn knows(&self, name: &str) -> bool {
        self.aliases.contains_key(name) || self.functions.contains(name)
    }

    /// The command with its first word replaced by what it is an alias for:
    /// `..` is `cd ..`.
    fn expand(&self, command: &str) -> String {
        let command = command.trim_start();
        let first = command.split_whitespace().next().unwrap_or_default();
        match self.aliases.get(first) {
            Some(value) => format!("{value}{}", &command[first.len()..]),
            None => command.to_string(),
        }
    }

    /// What Tab offers for the last word of a command line in their bash, or
    /// only file names for a word in a line for the model; nothing when bash
    /// takes too long.
    fn complete(&self, line: &str, files: bool) -> Vec<String> {
        let definitions = format!("{}\n{}", self.definitions.script(), self.completions);
        let (line, mode) = match files {
            true => (line.to_string(), "files"),
            false => (self.expand(line), ""),
        };
        let Ok(mut bash) =
            shell::Bash::new(shell::Mode::Quiet, COMPLETE, &definitions, &[&line, mode])
        else {
            return Vec::new();
        };
        bash.command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        own_session(&mut bash.command);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let child = bash.command.spawn();
            bash.started();
            let _ = tx.send(child.and_then(|c| c.wait_with_output()));
        });
        let Ok(Ok(output)) = rx.recv_timeout(Duration::from_secs(2)) else {
            return Vec::new();
        };
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|word| word.trim_end().to_string())
            .filter(|word| !word.is_empty())
            .collect()
    }
}

/// Puts a command in a session of its own, away from the terminal.
fn own_session(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: setsid is async-signal-safe and touches no memory.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
}

/// Completes the last word of the command line in `$1` the way the user's
/// bash does on Tab: the command's own completion, loaded by bash-completion
/// when it has one, file names when it hasn't, command names for the first
/// word.
const COMPLETE: &str = r#"
_uz_line=$1
if [[ $2 == files ]]; then compgen -f -- "$_uz_line"; exit; fi
read -ra COMP_WORDS <<< "$_uz_line"
[[ -z $_uz_line || $_uz_line == *[[:space:]] ]] && COMP_WORDS+=("")
COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 ))
COMP_LINE=$_uz_line COMP_POINT=${#_uz_line} COMP_TYPE=9 COMP_KEY=9
_uz_cur=${COMP_WORDS[COMP_CWORD]}
if (( COMP_CWORD == 0 )); then compgen -c -- "$_uz_cur"; exit; fi
_uz_cmd=${COMP_WORDS[0]}
# bash-completion's loader answers 124 once it has loaded the real one.
for _uz_try in 1 2; do
  _uz_spec=$(complete -p -- "$_uz_cmd" 2>/dev/null || complete -p -D 2>/dev/null)
  [[ $_uz_spec =~ -F\ ([^ ]+) ]] || break
  COMPREPLY=()
  "${BASH_REMATCH[1]}" "$_uz_cmd" "$_uz_cur" "${COMP_WORDS[COMP_CWORD-1]}"
  (( $? == 124 )) || break
done
if (( ${#COMPREPLY[@]} )); then printf '%s\n' "${COMPREPLY[@]}"; else compgen -f -- "$_uz_cur"; fi
"#;

/// What the `chat` tool does: `uz agent`'s commands, for the model.
const CHAT_ACTIONS: &[&str] = &[
    "model",
    "model-update",
    "effort",
    "status",
    "compact",
    "export",
    "clear",
    "exit",
];

/// The `uz agent` commands the prompt itself takes, besides `model`.
const AGENT_COMMANDS: &[&str] = &["compact", "status", "exit", "quit"];

/// Tab at the prompt: a command line the way the user's bash
/// completes it, and file names in a line for the model.
struct Completion;

impl Completion {
    /// Where the word Tab replaces starts in `before`, and what it offers.
    fn candidates(before: &str) -> (usize, Vec<String>) {
        let word_start = before.rfind(char::is_whitespace).map_or(0, |i| {
            i + before[i..].chars().next().map_or(1, char::len_utf8)
        });
        let command = match word_start {
            0 => Some(before),
            _ => typed_command(before),
        };
        let word = &before[word_start..];
        let words = match command {
            Some(command) => user_shell().complete(command, false),
            None => user_shell().complete(word, true),
        };
        // `--opt=` and `host:` complete after the = or :, like bash does.
        let start = match words.iter().all(|w| w.starts_with(word)) {
            true => word_start,
            false => word
                .rfind(['=', ':'])
                .map_or(word_start, |i| word_start + i + 1),
        };
        let mut words: Vec<String> = words
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        // bash's `cd` completion already ends a `$CDPATH` directory with `/`.
        if let [only] = words.as_mut_slice()
            && !only.ends_with('/')
        {
            let dir = std::path::Path::new(only.as_str()).is_dir();
            only.push(if dir { '/' } else { ' ' });
        }
        (start, words)
    }
}

impl rustyline::completion::Completer for Completion {
    type Candidate = String;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _: &rustyline::Context<'_>,
    ) -> rustyline::Result<(usize, Vec<String>)> {
        Ok(Self::candidates(&line[..pos]))
    }
}

impl rustyline::hint::Hinter for Completion {
    type Hint = String;
}

/// The program of a line that will run straight away is highlighted as it is
/// typed, so it shows before Enter whether the line goes to bash or the model.
impl rustyline::highlight::Highlighter for Completion {
    fn highlight<'l>(&self, line: &'l str, _: usize) -> std::borrow::Cow<'l, str> {
        // PATH and the aliases are still being read: a key never waits for
        // them, the line is colored once they are in.
        if !WARM.load(Ordering::Relaxed) {
            return std::borrow::Cow::Borrowed(line);
        }
        // The chat takes `uz agent model` and the like itself; not bash lines.
        let full = agent_alias(line);
        if agent_model_line(&full).is_some()
            || agent_command(&full).is_some()
            || agent_arg_line(&full)
        {
            return std::borrow::Cow::Borrowed(line);
        }
        // `uz a login claude` runs as `uz agent login claude`.
        if full != line {
            return match direct_command(&full) {
                Some(_) => std::borrow::Cow::Owned(color_program(line)),
                None => std::borrow::Cow::Borrowed(line),
            };
        }
        let Some(command) = direct_command(line) else {
            return std::borrow::Cow::Borrowed(line);
        };
        // The command is a slice of the line: the line without its spaces around.
        let start = command.as_ptr() as usize - line.as_ptr() as usize;
        let end = start + command.len();
        std::borrow::Cow::Owned(format!(
            "{}{}{}",
            &line[..start],
            color_program(command),
            &line[end..]
        ))
    }

    fn highlight_char(&self, _: &str, _: usize, _: rustyline::highlight::CmdKind) -> bool {
        true
    }
}

impl rustyline::validate::Validator for Completion {}

impl rustyline::Helper for Completion {}

/// Set once PATH and the user's shell are read, in the background from the
/// start: till then the prompt colors nothing instead of waiting for them.
static WARM: AtomicBool = AtomicBool::new(false);

/// The user's shell as it is now: read on first use, empty when bash can't
/// tell in time, then as the last command they typed left it.
fn user_shell() -> UserShell {
    user_shell_cell()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Whether the user's shell knows `name` as an alias or function. Looks under
/// the lock instead of copying the shell, which holds every function body and
/// is run for each key typed.
fn user_shell_knows(name: &str) -> bool {
    user_shell_cell()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .knows(name)
}

fn user_shell_cell() -> &'static RwLock<UserShell> {
    static SHELL: OnceLock<RwLock<UserShell>> = OnceLock::new();
    SHELL.get_or_init(|| RwLock::new(read_user_shell().unwrap_or_default()))
}

/// Takes on the definitions a typed command's bash ended with.
fn update_user_shell(definitions: shell::Definitions) {
    let mut shell = user_shell_cell().write().unwrap_or_else(|e| e.into_inner());
    let (completions, history) = (shell.completions.clone(), shell.history.clone());
    *shell = UserShell::new(definitions, completions, history);
}

/// Asks an interactive bash, with no terminal to touch, for its definitions.
/// What the bashrc prints itself goes to stdout and is dropped; the state comes
/// back on its own pipe.
fn read_user_shell() -> Option<UserShell> {
    let mut bash = shell::Bash::new(shell::Mode::Read, "", "", &[]).ok()?;
    bash.command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    own_session(&mut bash.command);
    // A bashrc that never finishes leaves the thread behind, not uz waiting.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let child = bash.command.spawn();
        let started = bash.started();
        let _ = child.and_then(|mut c| c.wait());
        let _ = tx.send(started.state());
    });
    let state = rx.recv_timeout(Duration::from_secs(5)).ok()??;
    Some(UserShell::new(
        state.definitions?,
        state.completions.unwrap_or_default(),
        state.histfile.map(PathBuf::from),
    ))
}

/// Asks on the terminal. Options are numbered, with one more number last for
/// typing an answer of their own; typing one straight away works too.
fn ask_user(question: &str, options: &[String]) -> Result<String> {
    if headless::on() {
        let asked = json!({"type": "question", "question": question.trim(), "options": options});
        let answer = headless::read(asked)?.unwrap_or_default();
        let answer = match pick(&answer, options) {
            Pick::Option(option) => return Ok(option),
            Pick::Own => {
                headless::read(json!({"type": "ask", "prompt": "your answer"}))?.unwrap_or_default()
            }
            Pick::Typed => answer,
        };
        let answer = answer.trim();
        return Ok(if answer.is_empty() {
            "(no answer)".into()
        } else {
            answer.into()
        });
    }
    let mut prompt = format!("\x1b[1m?\x1b[0m {}\n", question.trim());
    for (i, option) in options.iter().enumerate() {
        prompt.push_str(&format!("  {}. {option}\n", i + 1));
    }
    if !options.is_empty() {
        prompt.push_str(&format!(
            "  {}. something else (type it)\n",
            options.len() + 1
        ));
    }
    prompt.push_str("> ");
    let answer = read_line(&prompt)?.unwrap_or_default();
    let answer = match pick(&answer, options) {
        Pick::Option(option) => return Ok(option),
        Pick::Own => read_line("> ")?.unwrap_or_default(),
        Pick::Typed => answer,
    };
    let answer = answer.trim();
    Ok(if answer.is_empty() {
        "(no answer)".into()
    } else {
        answer.into()
    })
}

#[derive(Debug, PartialEq)]
enum Pick {
    Option(String),
    /// The last number: they'll type their own answer next.
    Own,
    Typed,
}

fn pick(answer: &str, options: &[String]) -> Pick {
    match answer.trim().parse::<usize>() {
        Ok(n) if (1..=options.len()).contains(&n) => Pick::Option(options[n - 1].clone()),
        Ok(n) if !options.is_empty() && n == options.len() + 1 => Pick::Own,
        _ => Pick::Typed,
    }
}

/// The file a directory keeps its instructions for agents in.
const INSTRUCTIONS: &str = "AGENTS.md";
/// The most of one instructions file the model is given.
const MAX_INSTRUCTIONS: usize = 20_000;

/// The AGENTS.md files that apply to `dir` (a real path): the ones in it and
/// in the directories above it up to the root of its repository, outermost
/// first. Outside a repository only `dir`'s own counts, so a stray file in
/// the home directory or `/` does not reach every project under it. The walk
/// stops at the nearest `.git`, so a repository inside another (a submodule,
/// a vendored one) has its own rules, not its parent's.
fn instruction_files(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut in_repo = false;
    for d in dir.ancestors() {
        let file = d.join(INSTRUCTIONS);
        if file.is_file() {
            found.push(file);
        }
        if d.join(".git").exists() {
            in_repo = true;
            break;
        }
    }
    if !in_repo {
        found.retain(|f| f.parent() == Some(dir));
    }
    found.reverse();
    found
}

/// What the model is told of the AGENTS.md files in `files`; empty without any.
/// Each is headed with where it sits, as that is what says what it is about.
fn instructions_block(files: &[PathBuf]) -> String {
    let mut out = String::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        let mut text = text.trim().to_string();
        if text.is_empty() {
            continue;
        }
        if let Some((end, _)) = text.char_indices().nth(MAX_INSTRUCTIONS) {
            text.truncate(end);
            text.push_str("\n[cut]");
        }
        let dir = file.parent().unwrap_or(file);
        out += &format!(
            "\n\n## {} (applies to {} and everything under it)\n\n{text}",
            file.display(),
            dir.display()
        );
    }
    if out.is_empty() {
        return out;
    }
    format!(
        "\n\n# Instructions from AGENTS.md files\n\n\
         These are the project's own rules, written for you. Each applies to the \
         directory its file is in and everything under it, so where it sits is part of \
         what it says: one in a subdirectory is about that part of the code, and where \
         two disagree the one nearer the files you are changing wins.{out}"
    )
}

/// The AGENTS.md `files` learned in the middle of a session, as the model
/// reads them after a tool's output or the user's line. They go there, not
/// into the system prompt, so the provider's cache of the conversation so
/// far stays good; a compaction moves them into the system prompt.
fn instructed(files: &[PathBuf]) -> String {
    let block = instructions_block(files);
    let names: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
    format!(
        "[uz: instructions from {} apply to the files here; take them as part of the system \
         prompt]{block}",
        names.join(", ")
    )
}

/// The directory a tool call looks at or changes, if it names a path.
fn touched_dir(call: &Value) -> Option<PathBuf> {
    if !matches!(
        name_of(call).as_str(),
        "read_file" | "write_file" | "edit_file" | "grep" | "glob"
    ) {
        return None;
    }
    let args: Value = call["function"]["arguments"]
        .as_str()
        .and_then(|a| serde_json::from_str(a).ok())?;
    let path = std::path::Path::new(args["path"].as_str()?.trim());
    if path.as_os_str().is_empty() {
        return None;
    }
    let path = std::env::current_dir().ok()?.join(path);
    let mut dir = if path.is_dir() {
        path.as_path()
    } else {
        path.parent()?
    };
    // A file about to be written may be in a directory not made yet.
    while !dir.exists() {
        dir = dir.parent()?;
    }
    dir.canonicalize().ok()
}

/// What the model is told when uz runs in a tmux tab: to name it after the
/// task, in a call beside the others of its first reply, so it costs no
/// round trip of its own. Only there, so nobody else pays for the words.
const TITLE: &str = " uz runs in a tmux tab, which `uz terminal title` names. In your first \
     reply of this session that calls tools, add one more bash call beside the others: \
     `uz terminal title <two to four words on the task>` (title 'title the tab'), never a \
     reply of its own for it. Title it once; again only when the task moves on to \
     something else.";

/// uz runs in a tmux tab of its own (not as a session of `uz --remote`).
fn in_tmux() -> bool {
    let set = |var| std::env::var_os(var).is_some_and(|v| !v.is_empty());
    set("TMUX") && set("TMUX_PANE") && !headless::on()
}

fn system_prompt(
    model: &str,
    ask: bool,
    output: bool,
    instructed: &[PathBuf],
    skills: &[String],
) -> String {
    let cwd = std::env::current_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let confirms = if ask {
        "they run without asking, but deletions and `ask: true` ones are confirmed first"
    } else {
        "they run without asking, deletions and `ask: true` ones too, so be careful with \
         anything destructive"
    };
    let sees = if output {
        "The user sees a command's output on their terminal while it runs, and a job's output \
         when you read it, so never repeat or reformat it; when a command was all they asked \
         for, say nothing after it."
    } else {
        "The user sees what you run but not its output, only your replies, so tell \
         them what they need from it: the answer, not the raw output."
    };
    // What is the same in every session comes first and what isn't after
    // [`claude::SESSION`], so the provider caches the first part (with the
    // tools before it) once for every session, in any directory.
    let subagents = if subagents() { SUBAGENTS_SKILL } else { "" };
    let title = if in_tmux() { TITLE } else { "" };
    format!(
        "You are uz, the uzcode coding agent, running in a terminal on the user's machine. \
         Use the tools to look around, run commands and change files.\n\n{MAIN_SKILL}\
         {subagents}{}\
         You run on the model {model}. The working directory is {cwd}. Commands: {confirms}. \
         {sees}{title}{}{}",
        claude::SESSION,
        skills::block(&skills::here(), skills),
        instructions_block(instructed)
    )
}

/// Every tool there is; [`tools`] are the ones the model has.
fn all_tools() -> Value {
    let tool = |name: &str, description: &str, properties: Value, required: &[&str]| {
        json!({"type": "function", "function": {
            "name": name,
            "description": description,
            "parameters": {"type": "object", "properties": properties, "required": required},
        }})
    };
    let string = |description: &str| json!({"type": "string", "description": description});
    let integer = |description: &str| json!({"type": "integer", "description": description});
    let boolean = |description: &str| json!({"type": "boolean", "description": description});
    json!([
        tool(
            "bash",
            "Run a command with bash in the working directory, without a terminal and with stdin \
             closed; returns its exit status and output (stdout and stderr together). Where it \
             leaves the shell carries over to the commands and tools after it: a `cd`, an \
             `export`, a `source`. A command still running after the timeout carries on as a job. In ask mode, deleting files \
             asks the user first. The exception is ssh-add: it runs on the user's terminal so they can \
             type the key's passphrase. Several commands in one reply run one after another, \
             so batch the looking around.",
            json!({
                "command": string("the command line"),
                "title": string("what it does in a few lowercase words, shown to the user instead of the command, like 'list the rust files' or 'build the release binary'"),
                "timeout": integer("seconds to wait before it carries on as a job; 120 if left out"),
                "background": boolean("start it as a job and return straight away, for servers and watchers"),
                "ask": boolean("ask the user first, for anything hard to undo or reaching outside this machine"),
            }),
            &["command", "title"],
        ),
        tool(
            "job_output",
            "A job's output since you last looked, and whether it is still running.",
            json!({
                "job": integer("the job's id"),
                "wait": integer("seconds to wait for it to finish first; 0 if left out"),
            }),
            &["job"],
        ),
        tool(
            "job_kill",
            "Stop a job and everything it started; returns its last output.",
            json!({"job": integer("the job's id")}),
            &["job"],
        ),
        tool(
            "ask_user",
            "Ask the user a question and get their answer: the way to get input from them in the \
             middle of a task.",
            json!({
                "question": string("the question, one line"),
                "options": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "the answers to pick from, when there are a few; they are \
                                    numbered and the user can still type their own",
                },
            }),
            &["question"],
        ),
        tool(
            "web_search",
            "Search the web; returns each result's title, URL and snippet.",
            json!({
                "query": string("what to search for"),
                "count": integer("how many results, up to 10; 10 if left out"),
            }),
            &["query"],
        ),
        tool(
            "fetch_url",
            "Load a web page and return it as text, rendered in a browser so pages built by \
             JavaScript work too; links are listed at the end.",
            json!({"url": string("the page's http or https URL")}),
            &["url"],
        ),
        tool(
            "src",
            "List the git repositories under a directory, ~/src if left out, one path relative \
             to it per line; a repository's own nested ones are not listed. Use it to find the \
             repository a task is about.",
            json!({"prefix": string("the directory to look under; ~/src if left out")}),
            &[],
        ),
        tool(
            "read_file",
            "Read a text file; returns its lines numbered. Long files come in pieces: read the \
             next with offset, or find what you need with grep first.",
            json!({
                "path": string("the file's path"),
                "offset": integer("the line to start at, 1 for the first; 1 if left out"),
                "limit": integer("how many lines, up to 2000; 2000 if left out"),
            }),
            &["path"],
        ),
        tool(
            "grep",
            "Search file contents with a regular expression, skipping what .gitignore ignores; \
             returns path:line:text for each match.",
            json!({
                "pattern": string("the regular expression"),
                "path": string("the directory or file to search; the working directory if left out"),
                "glob": string("only files whose path matches, like '*.rs' or 'src/**/*.md'"),
                "limit": integer("how many matches, up to 500; 100 if left out"),
            }),
            &["pattern"],
        ),
        tool(
            "glob",
            "Find files by name with a glob pattern, skipping what .gitignore ignores; returns \
             one path per line.",
            json!({
                "pattern": string("the pattern, like '**/*.rs' or 'src/*/mod.rs'"),
                "path": string("the directory to look under; the working directory if left out"),
            }),
            &["pattern"],
        ),
        tool(
            "write_file",
            "Create or replace a file with the given content.",
            json!({"path": string("the file's path"), "content": string("the whole new content")}),
            &["path", "content"],
        ),
        tool(
            "edit_file",
            "Replace one exact occurrence of old_text in a file with new_text.",
            json!({
                "path": string("the file's path"),
                "old_text": string("text that occurs exactly once in the file"),
                "new_text": string("its replacement"),
            }),
            &["path", "old_text", "new_text"],
        ),
        tool(
            "chat",
            "Drive the chat itself, not the machine, when the user asks for it; the actions \
             are `uz agent`'s commands. action model switches the model for the lines after \
             it (model: a number from the list, part of a listed id or any id of the \
             provider; without it the models of every provider are listed), action \
             model-update fetches the providers' model lists again, action effort sets how \
             hard the model thinks (without effort it lists the levels), action status tells \
             the model, effort, mode and how much of the context is used, action compact sums \
             up the earlier conversation to free the context, action export writes the \
             conversation to a file (path, or a new one in the sessions directory), action \
             clear clears the screen and conversation context, action exit leaves uz.",
            json!({
                "action": string("what to do: model, model-update, effort, status, compact, \
                                  export, clear or exit"),
                "model": string("which model to switch to, for action model: a number from \
                                 the list, part of a listed id or any id of the provider"),
                "provider": string("for action model, which provider runs it when more than \
                                    one serves it, by the name the list shows beside it"),
                "for": string("for action model, subagents to switch the model the \
                               subagents run on instead of yours: a model, or fast, \
                               balanced, strong, same or default; model KIND=MODEL \
                               (edit=opus) sets one kind's"),
                "effort": string("for action effort, the level: low, medium, high and the \
                                  others the list shows"),
                "path": string("for action export, the file to write"),
            }),
            &["action"],
        ),
        tool(
            "skill",
            "Load skills, as `uz agent skill` does: a skill is a SKILL.md with instructions \
             for one kind of work, from .agents/skills of the project or ~/.agents/skills. \
             Without skills it lists the ones there are, the ones on marked with *, each with \
             what it is for. With skills it turns them on (or off): the ones on are put in \
             your system prompt from the next request on. Turn one on when the user asks, or \
             when the task at hand is what its description says it is for.",
            json!({
                "skills": string("the skills to turn on, space-separated; -name turns one \
                                  off, none turns them all off"),
            }),
            &[],
        ),
        tool(
            "task",
            "Hand big work to a subagent: a model of its own, faster and cheaper, does it in \
             a conversation of its own and gives back only its answer, so what it read and \
             ran doesn't fill your context. A simple task is yours to do; don't hand it \
             off. Hand it off when this conversation doesn't matter for it, a short brief \
             would do, and its steps (dead ends, retries, long output) are noise for you. \
             explore finds things out on this machine with src, read_file, grep and \
             glob; research on the web with web_search and fetch_url; run runs commands in \
             your shell (a build, the tests) and gives back the outcome and the errors that \
             matter; try is trial and error (fixing a build or a test by trying ways, a \
             tool's right flags, bisecting, shrinking a repro) in a scratch worktree of \
             your tree as it is now, thrown away after: it gives back what worked, a line \
             on each way that didn't, and its change as a patch for you to apply; edit is \
             only for several large changes side by side, on files that don't overlap: \
             each is made in your own tree, in place, and left uncommitted for you to look \
             at with git diff. explore, research, try and edit calls in one reply run side \
             by side; run goes one at a time. It sees nothing of this conversation, so \
             write a brief with what it needs, not a dump of the conversation, and ask for \
             exact paths and line numbers. If it fails, do the work yourself.",
            json!({
                "prompt": string("the task, with all it needs to know, and what to give back"),
                "kind": {
                    "type": "string",
                    "enum": ["explore", "research", "run", "try", "edit"],
                    "description": "what it does, explore if left out",
                },
                "model": string("fast, balanced, strong or same (yours), or a model's name as \
                                 chat model takes it; if left out, what the user set, else \
                                 the kind's own"),
            }),
            &["prompt"],
        ),
    ])
}

/// The tools the model has: all of them, but `task` when subagents are off,
/// and `drive` with `--drive`.
fn tools() -> Value {
    let mut all = all_tools();
    if let Some(list) = all.as_array_mut() {
        if !subagents() {
            list.retain(|t| t["function"]["name"] != "task");
        }
        if drive::on() {
            list.push(drive::tool_spec());
        }
    }
    all
}

impl Session {
    /// A new session on the provider and model the user config and the
    /// environment pick. Without a provider the AI is off (`AI` says so):
    /// on the terminal every line then runs in bash. The session starts on
    /// the one `UZ_PROVIDER` names, else the first in `agent.yaml`; the
    /// others' models are a `uz agent model` away.
    async fn new(ask: bool, output: bool, commands: bool, search: Option<Search>) -> Result<Self> {
        let providers = providers::usable();
        let start = start_provider(&providers).cloned();
        AI.store(start.is_some(), Ordering::Relaxed);
        let pool = pool(&providers, false).await;
        let prefer = Prefer::load();
        let known: Vec<String> = providers::load()
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.name)
            .collect();
        for line in prefer.problems(&known, &pool) {
            note!("{line}");
        }
        let model = start
            .as_ref()
            .map(|p| start_model(p, &pool, &prefer))
            .unwrap_or_default();
        let effort = start_effort();
        let instructed = std::env::current_dir()
            .and_then(|d| d.canonicalize())
            .map(|d| instruction_files(&d))
            .unwrap_or_default();
        for file in &instructed {
            note!("instructions from {}", file.display());
        }
        let skills = start_skills();
        let on = skills::on(&skills::here(), &skills);
        if !on.is_empty() {
            note!("skills {}", on.join(", "));
        }
        let system = system_prompt(&model, ask, output, &instructed, &skills);
        Ok(Session {
            skills,
            messages: vec![json!({"role": "system", "content": system})],
            prompted: instructed.clone(),
            instructed,
            cache_key: cache_key(),
            providers,
            provider: start.map(|p| p.name).unwrap_or_default(),
            pool,
            prefer,
            model,
            ask,
            effort,
            show_output: output,
            show_commands: commands,
            jobs: BTreeMap::new(),
            next_job: 1,
            search: Engine::pick(search)?,
            waiting: None,
            last_usage: None,
            tokens: Tokens::default(),
            stats: stats::Stats::default(),
            subs: BTreeMap::new(),
            sub_model: crate::flag::value(None, "--subagent-model")
                .or_else(|| providers::settings().subagent_model.clone())
                .unwrap_or_default(),
            sub_models: start_sub_models(),
            transcripts: Vec::new(),
            since: Instant::now(),
            asked: Vec::new(),
            prompts: Vec::new(),
            started: None,
            saved_as: None,
            saved: 0,
        })
    }

    /// The model, as the status line and `uz agent model` say it.
    fn models(&self) -> String {
        format!(
            "model {}",
            label(&self.pool, &Choice::new(&self.provider, &self.model))
        )
    }

    /// Who is at work, beside the spinner: the model without its maker's
    /// prefix, and the provider it runs on, dimmed.
    fn who(&self) -> String {
        let model = self.model.rsplit('/').next().unwrap_or(&self.model);
        format!(
            " \x1b[2m· {model} on {}{}\x1b[0m",
            providers::label(&self.provider),
            self.tokens.line()
        )
    }

    /// The provider the model runs on.
    fn current(&self) -> Result<&Provider> {
        named(&self.providers, &self.provider).ok_or_else(|| anyhow!("{}", no_provider()))
    }

    /// The kind of provider the model runs on.
    fn kind(&self) -> Option<Kind> {
        self.current().ok().map(|p| p.kind)
    }

    /// Makes `choice` the model.
    fn set_model(&mut self, choice: Choice) {
        if choice.model != self.model || choice.provider != self.provider {
            self.model = choice.model;
            self.provider = choice.provider;
            // Another model has no cache of this one's prompt to keep.
            self.settle();
            self.tokens.window = None;
        }
    }

    /// The system message, for the model, the directory and the AGENTS.md
    /// files it holds.
    fn system(&self) -> Value {
        json!({"role": "system", "content": system_prompt(
            &self.model, self.ask, self.show_output, &self.prompted, &self.skills)})
    }

    /// Takes the AGENTS.md files learned since into the system prompt. It
    /// changes the start of the prompt, so the provider's cache of it is gone:
    /// only for when it is gone anyway (a compaction).
    fn settle(&mut self) {
        self.prompted = self.instructed.clone();
        self.refresh();
    }

    /// Puts the system message as `system` says it.
    fn refresh(&mut self) {
        let system = self.system();
        if let Some(first) = self.messages.first_mut() {
            *first = system;
        }
    }

    /// Takes on the AGENTS.md files that apply to `dir` and the model wasn't
    /// given yet; the ones it added. They are not put in the system prompt,
    /// which would make the provider read the whole conversation again in
    /// full: the caller hands them on at the end of it (see [`instructed`]).
    fn learn(&mut self, dir: &std::path::Path) -> Vec<PathBuf> {
        let Ok(dir) = dir.canonicalize() else {
            return Vec::new();
        };
        let new: Vec<PathBuf> = instruction_files(&dir)
            .into_iter()
            .filter(|f| !self.instructed.contains(f))
            .collect();
        if !new.is_empty() {
            for file in &new {
                note!("instructions from {}", file.display());
            }
            self.instructed.extend(new.iter().cloned());
            // Outer files first, so the nearer ones read as the later word.
            self.instructed.sort_by_key(|f| f.components().count());
        }
        new
    }

    /// `output` of `call`, with the AGENTS.md files its path brought in, if
    /// any.
    fn touched(&mut self, call: &Value, output: String) -> String {
        let Some(dir) = touched_dir(call) else {
            return output;
        };
        let new = self.learn(&dir);
        if new.is_empty() {
            return output;
        }
        format!("{output}\n\n{}", instructed(&new))
    }

    /// Gives the model the AGENTS.md `files` at the end of the conversation,
    /// after the line or tool output it is about to read, so what is cached
    /// before stays as it is.
    fn hand_on(&mut self, files: &[PathBuf]) {
        let block = instructed(files);
        match self.messages.last_mut() {
            Some(last) if last["role"] != "system" && last["content"].is_string() => {
                let text = last["content"].as_str().unwrap_or_default();
                last["content"] = json!(format!("{text}\n\n{block}"));
            }
            _ => self
                .messages
                .push(json!({"role": "user", "content": block})),
        }
    }

    /// Forgets the conversation, as a fresh uz would: only the system message
    /// stays, for the directory it is in now. What comes next is another
    /// session, saved in a file of its own.
    /// The text of the model's last reply that has any: a turn's last word.
    fn last_reply(&self) -> String {
        self.messages
            .iter()
            .rev()
            .filter(|m| m["role"] == "assistant")
            .map(|m| match &m["content"] {
                Value::String(text) => text.clone(),
                Value::Array(parts) => parts
                    .iter()
                    .filter_map(|p| p["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => String::new(),
            })
            .find(|text| !text.trim().is_empty())
            .unwrap_or_default()
    }

    fn forget(&mut self) {
        self.messages.retain(|m| m["role"] == "system");
        self.asked.clear();
        self.prompts.clear();
        self.started = None;
        self.saved_as = None;
        self.saved = 0;
        self.stats = stats::Stats::default();
        self.instructed.clear();
        if let Ok(dir) = std::env::current_dir().and_then(|d| d.canonicalize()) {
            self.instructed = instruction_files(&dir);
        }
        self.settle();
    }

    /// The request streamed: the reply comes as OpenAI's SSE chunks.
    async fn stream(&self, body: &Value) -> Result<claude::Bytes> {
        stream_on(self.current()?, body).await
    }

    /// A line for the model: one turn, until it answers.
    async fn ask(&mut self, line: &str) -> Result<()> {
        self.started.get_or_insert_with(chrono::Local::now);
        self.asked.push((self.messages.len(), line.to_string()));
        self.messages.push(json!({"role": "user", "content": line}));
        self.since = Instant::now();
        self.tokens.turn = Turn::default();
        self.stats.begin();
        self.turn().await.map(drop)
    }

    /// `uz agent rewind [N]`: the conversation as it was before the line
    /// typed `N` lines ago (1, the last, by default; with no `N` on a terminal
    /// the picker picks it), and that line back at the prompt to edit. What
    /// the model did since is forgotten, not undone: the files stay as they are.
    fn rewind(&mut self, arg: &str) {
        if self.asked.is_empty() {
            note!("nothing to rewind");
            return;
        }
        let back = if arg.is_empty() && picker::available() && self.asked.len() > 1 {
            let items: Vec<picker::Item> = self
                .asked
                .iter()
                .enumerate()
                .rev()
                .map(|(i, (_, line))| {
                    picker::Item::new(line.replace('\n', " "), (self.asked.len() - i).to_string())
                })
                .collect();
            let picked = picker::Picker::new("rewind to> ")
                .reverse()
                .select_one()
                .pick(items);
            match picked.and_then(|p| p.values.into_iter().next()) {
                Some(back) => back.parse().unwrap_or(1),
                None => return,
            }
        } else if arg.is_empty() {
            1
        } else {
            match arg.parse::<usize>() {
                Ok(n) if n > 0 => n,
                _ => {
                    note!("usage: uz agent rewind [N], N the lines back, 1 the last");
                    return;
                }
            }
        };
        let line = self.rewind_to(back);
        note!(
            "rewound {back} line{}: {} messages",
            if back == 1 { "" } else { "s" },
            self.messages.len()
        );
        *PREFILL.lock().unwrap_or_else(|e| e.into_inner()) = Some(line);
    }

    /// Drops the line typed `back` lines ago (at most all of them) and
    /// everything after it; the line.
    fn rewind_to(&mut self, back: usize) -> String {
        let back = back.min(self.asked.len());
        let (at, line) = self.asked[self.asked.len() - back].clone();
        self.asked.truncate(self.asked.len() - back);
        self.messages.truncate(at.max(1));
        // AGENTS.md files handed on in what is gone are handed on again when
        // they apply.
        let messages = &self.messages;
        self.instructed.retain(|f| {
            let name = f.display().to_string();
            messages.iter().any(|m| {
                m["content"]
                    .as_str()
                    .is_some_and(|c| c.contains("[uz: instructions from") && c.contains(&name))
            })
        });
        for file in &self.prompted {
            if !self.instructed.contains(file) {
                self.instructed.push(file.clone());
            }
        }
        self.instructed.sort_by_key(|f| f.components().count());
        // The counts were of the longer conversation.
        self.last_usage = None;
        self.tokens.last = None;
        line
    }

    /// `uz agent effort [LEVEL]`: sets how hard the model thinks, for this
    /// session and, saved as `effort:` in `agent.yaml`, the ones to come.
    /// Without a level the picker picks it, starting on the current one;
    /// without a terminal it lists them.
    fn pick_effort(&mut self, arg: &str) {
        let level = if arg.is_empty() && picker::available() {
            let mut order: Vec<&str> = EFFORTS.to_vec();
            order.sort_by_key(|e| *e != self.effort);
            let items = order.iter().map(|e| picker::Item::line(*e)).collect();
            let picked = picker::Picker::new("effort> ")
                .reverse()
                .select_one()
                .pick(items);
            match picked.and_then(|p| p.values.into_iter().next()) {
                Some(level) => level,
                None => return,
            }
        } else if arg.is_empty() {
            out::raw(&efforts_list(&self.effort));
            return;
        } else {
            arg.to_lowercase()
        };
        if self.set_effort(&level).is_err() {
            return;
        }
        match save_effort(&self.effort) {
            Ok(path) => note!("saved in {} for new `uz` sessions", path.display()),
            Err(err) => note!("not saved: {err:#}"),
        }
    }

    /// Sets the effort for this session, as `uz agent effort` and chat
    /// `effort` do; the line printed, or an error for a level there isn't.
    fn set_effort(&mut self, level: &str) -> Result<String> {
        let level = level.trim().to_lowercase();
        if !EFFORTS.contains(&level.as_str()) {
            let line = format!("no effort {level}: one of {}", EFFORTS.join(", "));
            note!("{line}");
            bail!(line);
        }
        self.effort = level;
        let line = format!("effort {}", self.effort);
        note!("{line}");
        Ok(line)
    }

    /// `uz agent skill [NAME...]`: turns skills on and off, for this session
    /// and, saved as `skills:` in `agent.yaml`, the ones to come. Without a
    /// name the picker shows the skills there are, the ones on marked, and
    /// turns the lines taken (Tab takes more than one) on if they are off
    /// and off if they are on; without a terminal it lists them.
    fn pick_skills(&mut self, arg: &str) {
        let found = skills::here();
        if arg.is_empty() && (!picker::available() || found.is_empty()) {
            out::raw(&skills::list(&found, &self.skills));
            return;
        }
        let before = self.skills.clone();
        if arg.is_empty() {
            let Some(said) = skill_picker(&found, &mut self.skills) else {
                return;
            };
            for line in said {
                note!("{line}");
            }
            self.refresh();
        } else if self.set_skills(arg).is_err() {
            return;
        }
        if self.skills == before {
            return;
        }
        match save_skills(&self.skills) {
            Ok(path) => note!("saved in {} for new `uz` sessions", path.display()),
            Err(err) => note!("not saved: {err:#}"),
        }
    }

    /// Turns skills on and off as `words` say (see [`skills::change`]), as
    /// `uz agent skill NAME...` and the `skill` tool do; what changed, or an
    /// error for a skill there isn't. The system prompt changes with them,
    /// so the provider reads it again in full on the next request.
    fn set_skills(&mut self, words: &str) -> Result<String> {
        let words: Vec<&str> = words.split_whitespace().collect();
        let said = skills::change(&mut self.skills, &words, &skills::here()).map_err(|err| {
            note!("{err}");
            anyhow!(err)
        })?;
        if said.is_empty() {
            let on = skills::on(&skills::here(), &self.skills);
            let line = match on.is_empty() {
                true => "no skills on".to_string(),
                false => format!("skills {} on already", on.join(", ")),
            };
            note!("{line}");
            return Ok(line);
        }
        for line in &said {
            note!("{line}");
        }
        self.refresh();
        Ok(said.join("\n"))
    }

    /// `uz agent export [FILE]`: writes the conversation, with the model it
    /// was on, to `FILE`, or to a new file in the sessions directory (see
    /// [`sessions_dir`]); the path written.
    fn export(&self, arg: &str) -> Result<PathBuf> {
        if self.asked.is_empty() {
            bail!("nothing to export yet");
        }
        let path = if arg.is_empty() {
            let name = chrono::Local::now().format("%Y%m%d-%H%M%S");
            sessions_dir()
                .ok_or_else(|| anyhow!("no home directory to export to"))?
                .join(format!("{name}.json"))
        } else {
            expand_home(arg)
        };
        let mut exported = self.exported();
        exported.updated = Some(chrono::Local::now().to_rfc3339());
        write_session(&path, &exported)?;
        Ok(path)
    }

    /// This session for the work package its turn was on (#229): saved,
    /// its name and its export; `None` before its first line.
    fn trail(&mut self) -> Option<drive::Trail> {
        self.save();
        let session = match &self.saved_as {
            Some(path) => session_name(path),
            None => self.started?.format("%Y%m%d-%H%M%S").to_string(),
        };
        let export = serde_json::to_value(self.exported()).ok()?;
        Some(drive::Trail { session, export })
    }

    /// The conversation as a session file holds it. A tool call still
    /// waiting for its answer (the model left uz with `chat exit`) is
    /// answered in it, so the conversation can carry on from the file.
    fn exported(&self) -> Exported {
        let mut messages: Vec<Value> = self.messages.iter().skip(1).cloned().collect();
        if let Some(at) = messages.iter().rposition(|m| m["role"] == "assistant") {
            let answered: Vec<Value> = messages[at + 1..]
                .iter()
                .map(|m| m["tool_call_id"].clone())
                .collect();
            let calls = messages[at]["tool_calls"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            for call in calls.iter().filter(|c| !answered.contains(&c["id"])) {
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "content": "the session ended here",
                }));
            }
        }
        Exported {
            uzcode_session: 1,
            provider: self.provider.clone(),
            model: self.model.clone(),
            effort: self.effort.clone(),
            dir: std::env::current_dir().ok(),
            started: self.started.map(|t| t.to_rfc3339()),
            updated: None,
            messages,
            asked: self
                .asked
                .iter()
                .map(|(at, line)| (at.saturating_sub(1), line.clone()))
                .collect(),
            prompts: self.prompts.clone(),
            stats: self.stats.clone(),
        }
    }

    /// Saves the conversation in its file in the sessions directory, a new
    /// one named by when its first line was typed if it has none yet, for
    /// `uz agent session` to check out again. Nothing is written before the
    /// first line, or when nothing changed since the last save.
    fn autosave(&mut self) -> Result<()> {
        if self.asked.is_empty() {
            return Ok(());
        }
        let mut exported = self.exported();
        let hash = {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            serde_json::to_string(&exported)?.hash(&mut hasher);
            hasher.finish()
        };
        if hash == self.saved && self.saved_as.is_some() {
            return self.save_transcripts();
        }
        let path = match &self.saved_as {
            Some(path) => path.clone(),
            None => {
                let dir = sessions_dir().ok_or_else(|| anyhow!("no home directory to save in"))?;
                let started = *self.started.get_or_insert_with(chrono::Local::now);
                exported.started = Some(started.to_rfc3339());
                let name = started.format("%Y%m%d-%H%M%S").to_string();
                let mut path = dir.join(format!("{name}.json"));
                for n in 2.. {
                    if !path.exists() {
                        break;
                    }
                    path = dir.join(format!("{name}-{n}.json"));
                }
                path
            }
        };
        exported.updated = Some(chrono::Local::now().to_rfc3339());
        write_session(&path, &exported)?;
        if self.saved_as.is_none() {
            announce_saved(&path);
        }
        self.saved_as = Some(path);
        self.saved = hash;
        self.save_transcripts()
    }

    /// Writes the subagents' conversations not saved yet beside the
    /// session's file: `20261112-104800.subagents/01-explore.json` and on.
    fn save_transcripts(&mut self) -> Result<()> {
        let Some(path) = self
            .saved_as
            .as_ref()
            .filter(|_| !self.transcripts.is_empty())
        else {
            return Ok(());
        };
        let dir = path.with_extension("subagents");
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let mut n = std::fs::read_dir(&dir).map(|d| d.count()).unwrap_or(0);
        for transcript in std::mem::take(&mut self.transcripts) {
            n += 1;
            let kind = transcript["kind"].as_str().unwrap_or("task");
            let file = dir.join(format!("{n:02}-{kind}.json"));
            std::fs::write(&file, serde_json::to_string_pretty(&transcript)?)
                .with_context(|| format!("writing {}", file.display()))?;
        }
        Ok(())
    }

    /// [`autosave`](Self::autosave), saying so when it fails.
    fn save(&mut self) {
        if let Err(err) = self.autosave() {
            note!("session not saved: {err:#}");
        }
    }

    /// `uz agent session [N|NAME]` at the prompt: saves this conversation
    /// and checks out a saved one in its place, the picker picking it
    /// without an argument (the list without a terminal). The session goes
    /// back to the directory it was in, and to its model and effort if they
    /// are there; what is said from now on is saved in its file.
    fn checkout(&mut self, arg: &str) -> Result<()> {
        self.save();
        let current = self.saved_as.clone();
        let Some(path) = pick_session(arg, current.as_deref())? else {
            return Ok(());
        };
        if current.as_deref() == Some(path.as_path()) {
            note!("on session {} already", session_name(&path));
            return Ok(());
        }
        let exported = read_session(&path)?;
        if let Some(dir) = &exported.dir {
            match std::env::set_current_dir(dir) {
                Ok(()) => {}
                Err(err) => note!("cd {}: {err}", dir.display()),
            }
        }
        let started = exported
            .started
            .as_deref()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&chrono::Local));
        let choice = Choice::new(&exported.provider, &exported.model);
        let usable =
            self.pool.contains(&choice) && named(&self.providers, &choice.provider).is_some();
        let effort = exported.effort.clone();
        let lines = exported.asked.len();
        self.import(exported);
        // A tab of `uz --tui` reopening it shows what was said before.
        if headless::on() {
            headless::replay(&self.messages, &self.asked);
        }
        if usable {
            self.set_model(choice);
        }
        if !effort.is_empty() {
            self.effort = effort;
        }
        self.started = started;
        announce_saved(&path);
        self.saved_as = Some(path.clone());
        self.saved = 0;
        let here = std::env::current_dir()
            .map(|d| tilde(&d))
            .unwrap_or_default();
        note!(
            "session {}: {lines} line{}, in {here}, {}",
            session_name(&path),
            if lines == 1 { "" } else { "s" },
            self.models()
        );
        Ok(())
    }

    /// `uz agent import [FILE]`: the conversation of an exported file, picked
    /// from the sessions directory without one (the latest without a
    /// terminal). It goes on as a new session.
    fn import_picked(&mut self, arg: &str) -> Result<()> {
        let path = if arg.is_empty() {
            let saved = saved_sessions();
            if saved.is_empty() {
                bail!("no saved sessions yet");
            }
            if picker::available() && saved.len() > 1 {
                match pick_saved(&saved, "import> ", "", None) {
                    Some(path) => path,
                    None => return Ok(()),
                }
            } else {
                saved[0].path.clone()
            }
        } else {
            let path = expand_home(arg);
            match sessions_dir() {
                Some(dir) if !path.exists() && !arg.contains('/') => {
                    let named = dir.join(arg);
                    if named.exists() {
                        named
                    } else {
                        dir.join(format!("{arg}.json"))
                    }
                }
                _ => path,
            }
        };
        let exported = read_session(&path)?;
        let (lines, model) = (exported.asked.len(), exported.model.clone());
        self.import(exported);
        // A session of its own from here on: what the other took is its.
        self.stats = stats::Stats::default();
        note!(
            "imported {lines} line{} from {}, the conversation was on {model}",
            if lines == 1 { "" } else { "s" },
            path.display()
        );
        Ok(())
    }

    /// Puts an exported conversation in place of this one, after the system
    /// prompt of this session. The model and effort stay what they are.
    fn import(&mut self, exported: Exported) {
        self.forget();
        self.prompts = exported.prompts();
        self.stats = exported.stats;
        self.messages.extend(
            exported
                .messages
                .into_iter()
                .filter(|m| m["role"] != "system"),
        );
        self.asked = exported
            .asked
            .into_iter()
            .map(|(at, line)| (at + 1, line))
            .filter(|(at, _)| *at < self.messages.len())
            .collect();
        self.last_usage = None;
        self.tokens.last = None;
    }

    /// `uz agent model` without a name it knows: picks the model with the picker, starting
    /// on the current one and filtered by `query`; one match is taken
    /// straight away and Esc keeps the model. Without a terminal it is `switch`.
    fn pick_model(&mut self, query: &str) {
        let current = Choice::new(&self.provider, &self.model);
        let mut order: Vec<usize> = (0..self.pool.len()).collect();
        order.sort_by_key(|i| self.pool[*i] != current);
        let items: Vec<picker::Item> = order
            .iter()
            .map(|i| picker::Item::new(label(&self.pool, &self.pool[*i]), (i + 1).to_string()))
            .collect();
        if !picker::available() {
            self.switch(query);
            return;
        }
        let picked = picker::Picker::new("model> ")
            .reverse()
            .select_one()
            .query(query)
            .pick(items);
        if let Some(number) = picked.and_then(|p| p.values.into_iter().next()) {
            self.switch(&number);
        }
    }

    /// `uz agent model-update`: fetches every provider's model list again, keeps it
    /// in the cache and makes it the list `uz agent model` offers.
    async fn update_models(&mut self) -> String {
        note!("fetching the model lists");
        self.pool = pool(&self.providers, true).await;
        let line = format!("{} models", self.pool.len());
        note!("{line}");
        line
    }

    /// `uz agent model` and chat `model`: list with no name; otherwise switch to the
    /// named model, on the provider named after it if more than one serves
    /// it. The same lines go to the terminal and back to whoever asked.
    /// Every model of every provider with a key, numbered, the current one
    /// marked with `*`.
    fn model_list(&self) -> String {
        let current = Choice::new(&self.provider, &self.model);
        let mut lines = String::new();
        for (i, choice) in self.pool.iter().enumerate() {
            let mark = if *choice == current { "*" } else { " " };
            lines.push_str(&format!("{mark} {} {}\n", i + 1, label(&self.pool, choice)));
        }
        lines
    }

    /// The `chat model` tool. Asked for the list, the model gets it but the
    /// terminal only gets a line: the list runs to hundreds of models, and
    /// the user didn't ask to read it. A switch is said as at the prompt.
    fn switch_tool(&mut self, name: &str) -> String {
        if !name.is_empty() {
            return self.switch(name);
        }
        let list = self.model_list();
        note!("looked at the {} models", self.pool.len());
        list
    }

    fn switch(&mut self, name: &str) -> String {
        let say = |line: String| {
            out::raw(&line);
            line
        };
        if name.is_empty() {
            return say(self.model_list());
        }
        match choice_named(&self.pool, name, &self.prefer, &self.provider) {
            Some(choice) if named(&self.providers, &choice.provider).is_none() => say(format!(
                "· {} has no key for {} in {}, so it is off\n",
                choice.provider,
                providers::label(&choice.provider),
                providers::path().display()
            )),
            Some(choice) => {
                self.set_model(choice);
                say(format!("· {}\n", self.models()))
            }
            None => say(format!("· no model {name}; `uz agent model` lists them\n")),
        }
    }

    /// `uz agent model <name>` typed at the prompt: switch to the named
    /// model, and save it as the one new `uz` sessions start on, so the
    /// sessions on the machine follow the one choice. A model on a provider
    /// with no key switches nowhere and saves nothing.
    fn switch_and_save(&mut self, name: &str) {
        let saved = choice_named(&self.pool, name, &self.prefer, &self.provider)
            .filter(|c| named(&self.providers, &c.provider).is_some());
        drop(self.switch(name));
        let Some(choice) = saved else {
            return;
        };
        match save_model_choice(&choice) {
            Ok(path) => {
                note!("saved in {} for new `uz` sessions", path.display());
            }
            Err(err) => note!("not saved: {err:#}"),
        }
    }

    /// Clears the screen and the conversation's context, like Ctrl-L at the
    /// prompt: what was said is gone, and the next line starts fresh. Called
    /// in the middle of a turn, the messages wait until the turn has ended —
    /// its tool calls have to be answered in the same context — and then the
    /// prompt loop drops them, as CLEARED says.
    fn clear(&mut self) -> String {
        out::clear();
        CLEARED.store(true, Ordering::Relaxed);
        note!("context cleared");
        "context cleared".into()
    }

    /// Leaves uz: stops the jobs, puts the terminal back as it was and exits.
    fn exit(&mut self) -> Result<String> {
        self.save();
        stop_jobs();
        restore_terminal(&mut saved());
        note!("leaving uz");
        std::process::exit(0);
    }

    /// The doer's last request filled `COMPACT_AT` of its window.
    async fn near_window(&self) -> bool {
        let Some(prompt) = self
            .last_usage
            .as_ref()
            .and_then(|u| u["prompt_tokens"].as_u64())
        else {
            return false;
        };
        let window = match model_info(&self.model).await {
            Ok(Some(Some(window))) => window,
            _ => return false,
        };
        prompt as f64 >= COMPACT_AT * window as f64
    }

    /// `uz agent compact`: cuts old tool output, then, if the conversation has earlier
    /// turns, replaces them with a summary. The latest turn stays as it is.
    async fn compact(&mut self) -> Result<String> {
        let before = self.messages.len();
        prune_tool_output(&mut self.messages);
        // The turns before the last line the user typed; a tool call and its
        // answers are never split.
        let last_user = self.messages.iter().rposition(|m| m["role"] == "user");
        if let Some(last_user) = last_user.filter(|i| *i > 1) {
            let older: Vec<Value> = self.messages[1..last_user].to_vec();
            let summary = self.summarize(&older).await?;
            let tail = self.messages.split_off(last_user);
            self.messages.truncate(1);
            self.messages.push(json!({
                "role": "user",
                "content": format!("Summary of our conversation so far, written to carry on from:\n\n{summary}"),
            }));
            self.messages.push(json!({"role": "assistant", "content": "Understood, carrying on from the summary."}));
            self.messages.extend(tail);
            // The lines before the summary are gone; the ones after it moved.
            let kept = 3;
            self.asked.retain(|(at, _)| *at >= last_user);
            for (at, _) in &mut self.asked {
                *at = *at - last_user + kept;
            }
        }
        // The conversation is read in full once more anyway: the place to
        // take the instructions learned since into the system prompt.
        self.settle();
        self.stats.compactions += 1;
        // The count was of the longer conversation.
        self.last_usage = None;
        self.tokens.last = None;
        let line = format!(
            "compacted the context: {} messages, was {before}",
            self.messages.len()
        );
        note!("{line}");
        Ok(line)
    }

    /// What the model makes of `messages`, in a few paragraphs.
    async fn summarize(&mut self, messages: &[Value]) -> Result<String> {
        // A faster model sums up as well, for less; with subagents off the
        // session's own does.
        let (provider, model) = match subagents() {
            true => sub::summarizer(&self.parent())?,
            false => (self.current()?.clone(), self.model.clone()),
        };
        let body = json!({
            "model": model,
            "messages": [
                {"role": "system", "content": SUMMARY_PROMPT},
                {"role": "user", "content": transcript(messages)},
            ],
            "reasoning": {"effort": "low"},
        });
        let _clock = clock(self.who(), self.since);
        let value = send_on(&provider, &body).await?;
        self.stats.bill(value.get("usage"));
        if provider.name == self.provider && model == self.model {
            self.tokens.add(&value["usage"]);
        } else {
            let mut tokens = Tokens::default();
            tokens.add(&value["usage"]);
            self.count(vec![sub::Used {
                who: format!("compact on {}", sub::short_model(&model)),
                tokens,
                transcript: Value::Null,
                stats: None,
            }]);
        }
        value["choices"][0]["message"]["content"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .ok_or_else(|| anyhow!("the model wrote no summary"))
    }

    /// `uz agent status`: the model, the effort, the mode and the directory,
    /// then how much of the model's context the conversation has taken. The
    /// real count is from the last reply's `usage`, an estimate from the
    /// bytes before that, and the window is the model's `context_length` on
    /// OpenRouter. The lines are printed and given back, for chat `status`.
    async fn status(&self) -> String {
        let mut lines: Vec<String> = Vec::new();
        // Each line goes to the terminal and into what is given back.
        macro_rules! note {
            ($($arg:tt)*) => {{
                let line = format!($($arg)*);
                out::note(&line);
                lines.push(line);
            }};
        }
        note!("{}", self.models());
        note!("effort {}", self.effort);
        match skills::on(&skills::here(), &self.skills) {
            on if on.is_empty() => note!("no skills on"),
            on => note!("skills {}", on.join(", ")),
        }
        note!(
            "{}",
            if self.ask {
                "ask mode: deletions and risky commands are confirmed first"
            } else {
                "auto mode: nothing asks"
            }
        );
        if let Ok(dir) = std::env::current_dir() {
            note!("in {}", dir.display());
        }
        if self.asked.is_empty() {
            note!("no lines typed for the model yet");
        } else {
            note!("{} lines typed for the model", self.asked.len());
        }
        // About 4 characters a token: a rough count until the model has
        // said what the last turn took.
        let bytes: usize = self
            .messages
            .iter()
            .map(|m| content(m).map(str::len).unwrap_or_default())
            .sum();
        note!(
            "{} messages, about {} tokens",
            self.messages.len(),
            bytes / 4
        );
        let tokens = self
            .last_usage
            .as_ref()
            .and_then(|u| u["total_tokens"].as_u64());
        let info = model_info(&self.model).await;
        if self.tokens.turn.requests > 0 {
            note!("{}", self.tokens.turn.line());
        } else {
            note!("no turn yet, so no token count; that comes with the first reply");
        }
        if let Some(line) = self.tokens.cache_line() {
            note!("{line}");
        }
        if subagents() {
            note!("subagents: {}", sub::plan(&self.parent()));
        } else {
            note!("subagents off (--no-subagents)");
        }
        for (who, tokens) in &self.subs {
            note!("subagents: {who}, {}", tokens.sub_line());
        }
        match info {
            Ok(Some(window)) => {
                if let (Some(window), Some(total)) = (window, tokens) {
                    let pct = 100.0 * total as f64 / window as f64;
                    note!(
                        "model {}'s window is {} tokens, {:.1}% of it used",
                        self.model,
                        window,
                        pct
                    );
                }
            }
            Ok(None) => note!("model {}'s window isn't on OpenRouter's list", self.model),
            Err(err) => note!("OpenRouter's model list: {err:#}"),
        }
        lines.join("\n")
    }

    /// Asks the model until it answers without calling a tool; returns that
    /// answer.
    async fn turn(&mut self) -> Result<String> {
        loop {
            // A `cd`, by the model or the user, may have moved into other rules.
            if let Ok(dir) = std::env::current_dir() {
                let new = self.learn(&dir);
                if !new.is_empty() {
                    self.hand_on(&new);
                }
            }
            if self.near_window().await
                && let Err(err) = self.compact().await
            {
                note!("could not compact the context: {err:#}");
            }
            let asked = Instant::now();
            let message = self.complete().await?;
            self.stats.model_ms += stats::ms(asked);
            self.stats.tick(self.since);
            let text = message["content"]
                .as_str()
                .unwrap_or_default()
                .trim()
                .to_string();
            let calls = message["tool_calls"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            self.messages.push(message);
            if calls.is_empty() {
                return Ok(text);
            }
            // Looking around changes nothing, so a batch of it runs at once.
            // Subagents leave the session's files and shell as they are (but
            // `run`'s, which has the shell), so they run beside each other too.
            let ran = Instant::now();
            if calls.len() > 1
                && calls
                    .iter()
                    .all(|c| is_reading(&name_of(c)) && !sub::in_session(c))
            {
                let tasks = calls.iter().filter(|c| name_of(c) == "task").count();
                let clock = (tasks > 0).then(|| clock(sub::at_work(tasks), self.since));
                let outputs =
                    futures_util::future::join_all(calls.iter().map(|call| self.look(call))).await;
                drop(clock);
                self.stats.tool_ms += stats::ms(ran);
                self.stats.tick(self.since);
                for (call, (output, used)) in calls.iter().zip(outputs) {
                    self.count(used);
                    self.stats.tool(&name_of(call), &output);
                    let output = self.touched(call, truncate(output));
                    self.messages.push(json!({
                        "role": "tool",
                        "tool_call_id": call["id"],
                        "content": output,
                    }));
                }
                continue;
            }
            for call in calls {
                let output = self.call(&call).await;
                self.stats.tool(&name_of(&call), &output);
                let output = self.touched(&call, truncate(output));
                self.messages.push(json!({
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "content": output,
                }));
            }
            self.stats.tool_ms += stats::ms(ran);
            self.stats.tick(self.since);
        }
    }

    /// Runs a tool call that leaves the session as it is: one of the looking
    /// tools, or a subagent but `run`, with what that one's requests took.
    async fn look(&self, call: &Value) -> (String, Vec<sub::Used>) {
        if name_of(call) != "task" {
            return (read_only(&self.search, call).await, Vec::new());
        }
        let (answer, used) = sub::run(&self.parent(), &sub::Task::of(call)).await;
        (answer.unwrap_or_else(|err| format!("error: {err:#}")), used)
    }

    /// What a subagent needs of the session.
    fn parent(&self) -> sub::Parent<'_> {
        sub::Parent {
            providers: &self.providers,
            pool: &self.pool,
            prefer: &self.prefer,
            choice: Choice::new(&self.provider, &self.model),
            cache_key: &self.cache_key,
            search: &self.search,
            sub_model: &self.sub_model,
            sub_models: &self.sub_models,
            allow_all: true,
        }
    }

    /// Adds what subagents' requests took to the session's count and to
    /// their own lines in `uz agent status`, and keeps their conversations
    /// to save.
    fn count(&mut self, used: Vec<sub::Used>) {
        for used in used {
            self.tokens.absorb(&used.tokens);
            self.subs.entry(used.who).or_default().absorb(&used.tokens);
            self.stats.subagents.extend(used.stats);
            if !used.transcript.is_null() {
                self.transcripts.push(used.transcript);
            }
        }
    }

    /// `uz agent model --sub [NAME]`, and the chat tool's model action for
    /// subagents: the model they run on, switched and saved for new sessions
    /// when one is named. `default` goes back to each kind's own.
    fn switch_sub(&mut self, name: &str) -> String {
        let say = |line: String| {
            out::raw(&line);
            line
        };
        if !subagents() {
            return say("· subagents are off (--no-subagents)\n".into());
        }
        let name = name.trim();
        if name.is_empty() {
            return say(format!("· subagents: {}\n", sub::plan(&self.parent())));
        }
        let pairs = match kind_args(name) {
            Ok(pairs) => pairs,
            Err(err) => return say(format!("· {err:#}\n")),
        };
        if let Some(pairs) = pairs {
            let set = match checked_kind_models(&self.parent(), &pairs) {
                Ok(set) => set,
                Err(err) => return say(format!("· {err:#}\n")),
            };
            let saved = save_kind_models(&mut self.sub_models, &set);
            return say(format!(
                "· subagents: {}{saved}\n",
                sub::plan(&self.parent())
            ));
        }
        let value = if name.eq_ignore_ascii_case("default") {
            None
        } else {
            match sub::named_model(&self.parent(), name) {
                Ok(value) => Some(value),
                Err(err) => return say(format!("· {err:#}\n")),
            }
        };
        self.sub_model = value.clone().unwrap_or_default();
        let saved = match providers::save_subagent_model(value.as_deref()) {
            Ok(path) => format!(", saved in {} for new `uz` sessions", path.display()),
            Err(err) => format!(" (not saved: {err:#})"),
        };
        if env("UZ_SUBAGENT_MODEL").is_some() {
            note!("UZ_SUBAGENT_MODEL is set in this environment and wins over it in new sessions");
        }
        say(format!(
            "· subagents: {}{saved}\n",
            sub::plan(&self.parent())
        ))
    }

    /// One request to the model; its text is printed as it arrives.
    async fn complete(&mut self) -> Result<Value> {
        let messages = for_provider(self.kind(), &self.model, &self.messages);
        let mut body = json!({
            "model": self.model,
            "messages": messages,
            "tools": tools(),
            "reasoning": {"effort": self.effort},
            "stream": true,
            "usage": {"include": true},
        });
        // OpenAI's cache finds the prompt by it, and OpenRouter keeps the
        // session on the provider that holds its cache. Other OpenAI-style
        // servers may turn a field they don't know away, so they go without.
        if self.current().is_ok_and(takes_cache_key) {
            body["prompt_cache_key"] = json!(self.cache_key);
        }
        let mut clock = clock(self.who(), self.since);
        let stream = self.stream(&body).await?;
        let mut shown = false;
        let reply = read_reply(stream, |text| {
            let text = if shown { text } else { text.trim_start() };
            if text.is_empty() {
                return;
            }
            clock = None;
            shown = true;
            out::text(text);
        })
        .await?;
        drop(clock);
        if shown {
            out::reply_end();
        }
        // What the last turn took: the token counts the provider says the
        // messages came to.
        self.stats.reply(reply.usage.as_ref());
        if let Some(usage) = reply.usage.clone() {
            self.tokens.add(&usage);
            self.last_usage = Some(usage);
        }
        if self.tokens.window.is_none()
            && let Ok(Some(window)) = model_info(&self.model).await
        {
            self.tokens.window = window;
        }
        self.stats.context.window = self.tokens.window;
        let message = reply.message();
        if message["content"].is_null() && message.get("tool_calls").is_none() {
            bail!("{} sent no message", providers::label(&self.provider));
        }
        Ok(message)
    }

    /// Runs one tool call; failures go back to the model as its output.
    async fn call(&mut self, call: &Value) -> String {
        let name = call["function"]["name"].as_str().unwrap_or_default();
        let args: Value = call["function"]["arguments"]
            .as_str()
            .and_then(|a| serde_json::from_str(a).ok())
            .unwrap_or(Value::Null);
        let arg = |k: &str| args[k].as_str().unwrap_or_default().to_string();
        let flag = |k: &str| args[k].as_bool().unwrap_or(false);
        let number = |k: &str| args[k].as_u64();
        let job = number("job").unwrap_or_default() as usize;
        let result = match name {
            "bash" => {
                let timeout = number("timeout").unwrap_or(DEFAULT_TIMEOUT);
                let (command, title) = (arg("command"), arg("title"));
                self.bash(&command, &title, timeout, flag("background"), flag("ask"))
                    .await
            }
            "job_output" => self.job_output(job, number("wait").unwrap_or(0)).await,
            "job_kill" => self.job_kill(job).await,
            "ask_user" => {
                let options: Vec<String> = args["options"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|o| o.as_str().map(|o| o.trim().to_string()))
                    .filter(|o| !o.is_empty())
                    .collect();
                if drive::alone() {
                    note!("nobody is at the terminal: the model decides or parks the package");
                    Ok(drive::unattended(&arg("question"), &options))
                } else {
                    let answer = ask_user(&arg("question"), &options);
                    if let Ok(answer) = &answer {
                        drive::asked(&arg("question"), &options, answer);
                    }
                    answer
                }
            }
            "drive" => drive::tool(&args).await,
            "web_search" | "fetch_url" | "src" | "read_file" | "grep" | "glob" => {
                return read_only(&self.search, call).await;
            }
            "task" => {
                let (output, used) = if sub::in_session(call) {
                    // It runs commands, which show and ask as the session's
                    // own do: no spinner over them.
                    sub::run_here(self, &sub::Task::of(call)).await
                } else {
                    let _clock = clock(sub::at_work(1), self.since);
                    let (answer, used) = sub::run(&self.parent(), &sub::Task::of(call)).await;
                    (answer, used)
                };
                self.count(used);
                return output.unwrap_or_else(|err| format!("error: {err:#}"));
            }
            "write_file" => self.write_file(&arg("path"), &arg("content")),
            "skill" => match arg("skills").trim() {
                "" => {
                    note!("looked at the skills");
                    Ok(skills::catalog(&skills::here(), &self.skills))
                }
                words => self.set_skills(words),
            },
            "edit_file" => self.edit_file(&arg("path"), &arg("old_text"), &arg("new_text")),
            "chat" => match arg("action").trim() {
                "model" if arg("for").trim() == "subagents" => {
                    Ok(self.switch_sub(format!("{} {}", arg("model"), arg("provider")).trim()))
                }
                "model" => {
                    Ok(self.switch_tool(format!("{} {}", arg("model"), arg("provider")).trim()))
                }
                "model-update" => Ok(self.update_models().await),
                "effort" => match arg("effort").trim() {
                    "" => Ok(efforts_list(&self.effort)),
                    level => self.set_effort(level),
                },
                "status" => Ok(self.status().await),
                "compact" => self.compact().await,
                "export" => self
                    .export(arg("path").trim())
                    .map(|path| format!("exported to {}", path.display())),
                "clear" => Ok(self.clear()),
                "exit" => self.exit(),
                other => Err(anyhow!(
                    "there is no chat action '{other}'; one of {}",
                    CHAT_ACTIONS.join(", ")
                )),
            },
            other => Err(anyhow!("there is no tool called '{other}'")),
        };
        result.unwrap_or_else(|err| format!("error: {err:#}"))
    }

    async fn bash(
        &mut self,
        command: &str,
        title: &str,
        timeout: u64,
        background: bool,
        ask: bool,
    ) -> Result<String> {
        if let Some(refused) = drive::refuses(command).await {
            bail!(refused);
        }
        let asks = self.ask && (ask || deletes(command));
        let title = title.trim();
        let line = if self.show_commands || title.is_empty() || asks {
            eprintln!("{}{}", prompt(), color_program(command));
            None
        } else {
            Some(out::call(title))
        };
        self.confirm("run it?", asks)?;
        if on_terminal(command) {
            if drive::alone() {
                bail!(
                    "nobody is at the terminal to type a passphrase: uz drives on its own. \
                     Take a way that needs none (an https remote with the forge's token, a \
                     key already in the agent, a secret from the keyring), or drive park the \
                     package with what it needs"
                );
            }
            return self.run_on_terminal(command).await;
        }
        let id = self.start(command, !background && self.show_output)?;
        if background {
            // What a job leaves behind isn't taken on: it ran beside the
            // commands after it, not before them.
            self.jobs.get_mut(&id).map(|job| job.state.take());
            self.stats.jobs.background += 1;
            self.count_running();
            note!("job {id} started");
            return Ok(format!("started job {id}"));
        }
        self.waiting = Some(id);
        self.wait(id, timeout).await;
        self.waiting = None;
        let job = self.jobs.get_mut(&id).context("the job is gone")?;
        job.echo.store(false, Ordering::Relaxed);
        let state = job.state.take();
        let outlived = job.status.is_none();
        match (job.status, line) {
            (None, _) => note!("still running after {timeout}s, as job {id}"),
            (Some(status), Some(line)) => line.done(status),
            (Some(_), None) => {}
        }
        let moved = match (job.status.is_some(), state) {
            (true, Some(state)) => take_state(state)
                .await
                .map(|dir| format!("\nthe working directory is now {}", dir.display())),
            _ => None,
        };
        if outlived {
            self.stats.jobs.outlived += 1;
            self.count_running();
        }
        let (status, text) = self.take(id);
        Ok(format!(
            "{status}{}\noutput:\n{text}",
            moved.unwrap_or_default()
        ))
    }

    /// Runs a command in the foreground with the terminal as its stdin and
    /// output, so the user can type a passphrase into it.
    async fn run_on_terminal(&mut self, command: &str) -> Result<String> {
        let status = on_terminal_status(command).await?;
        Ok(format!(
            "{status}\noutput: (it ran on the user's terminal, not captured)"
        ))
    }

    /// A command the user typed: it runs on their terminal like in a shell,
    /// after the same confirmations as the model's, with their aliases,
    /// functions and variables, and what it changes stays for the next one:
    /// the directory, the environment, the definitions. The model hears
    /// nothing about it, except where it left the working directory, which
    /// everything the model does afterwards happens in.
    async fn run_typed(&mut self, command: &str) -> Result<()> {
        let shell = user_shell();
        self.confirm("run it?", deletes(&shell.expand(command)))?;
        FAILED.store(true, Ordering::Relaxed);
        let bash = shell::Bash::new(
            shell::Mode::Typed,
            command,
            &shell.definitions.script(),
            &[],
        )?;
        let (status, started) = on_terminal_bash(bash).await?;
        FAILED.store(!status.success(), Ordering::Relaxed);
        if !status.success() {
            note!("{status}");
        }
        let Some(state) = tokio::task::spawn_blocking(move || started.state())
            .await
            .ok()
            .flatten()
        else {
            return Ok(());
        };
        if let Some(definitions) = state.definitions.clone() {
            update_user_shell(definitions);
        }
        if let Some(dir) = shell::take(&state) {
            self.messages.push(json!({"role": "user",
                       "content": format!(
                           "I changed the working directory to {}.", dir.display())}));
        }
        Ok(())
    }

    fn start(&mut self, command: &str, echo: bool) -> Result<usize> {
        let shell = shell::Bash::new(shell::Mode::Model, command, "", &[])?;
        let (mut bash, shell) = shell.into_tokio();
        bash.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Its own session, so job_kill stops a whole pipeline, and ssh can't
        // open the terminal to ask for a passphrase: it fails instead of
        // stopping on SIGTTIN and hanging.
        // SAFETY: setsid is async-signal-safe and touches no memory.
        unsafe {
            bash.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = bash.spawn();
        let state = shell.started();
        let mut child = child.context("starting bash")?;
        let group = child.id().context("bash has no pid")? as i32;
        GROUPS.lock().unwrap().insert(group);
        let output = Arc::new(Mutex::new(Output::default()));
        let echo = Arc::new(AtomicBool::new(echo));
        let id = self.next_job;
        self.next_job += 1;
        let readers = vec![
            pump(id, child.stdout.take(), output.clone(), echo.clone()),
            pump(id, child.stderr.take(), output.clone(), echo.clone()),
        ];
        self.jobs.insert(
            id,
            Job {
                child,
                group,
                output,
                seen: 0,
                echo,
                readers,
                status: None,
                state: Some(state),
            },
        );
        Ok(id)
    }

    /// Waits up to `secs` for a job to finish, the spinner turning.
    async fn wait(&mut self, id: usize, secs: u64) {
        let (who, since) = (self.who(), self.since);
        let Some(job) = self.jobs.get_mut(&id) else {
            return;
        };
        if job.status.is_some() {
            return;
        }
        // Without its output on screen, a long wait would look like uz hung.
        let quiet = !job.echo.load(Ordering::Relaxed) && out::tty();
        let clock = quiet.then(|| clock(who, since)).flatten();
        let waited = tokio::time::timeout(Duration::from_secs(secs), job.child.wait()).await;
        drop(clock);
        if let Ok(Ok(status)) = waited {
            job.status = Some(status);
            GROUPS.lock().unwrap().remove(&job.group);
            // Let the pipes drain, unless something it left running holds them.
            for reader in job.readers.drain(..) {
                let _ = tokio::time::timeout(Duration::from_secs(1), reader).await;
            }
        }
    }

    /// A job's status and its output since last time; a finished job is
    /// forgotten once this has been said.
    fn take(&mut self, id: usize) -> (String, String) {
        let Some(job) = self.jobs.get_mut(&id) else {
            return (format!("there is no job {id}"), String::new());
        };
        let (text, seen) = job.output.lock().unwrap().since(job.seen);
        job.seen = seen;
        let status = match job.status {
            Some(status) => status.to_string(),
            None => format!("still running as job {id}"),
        };
        if job.status.is_some() {
            self.jobs.remove(&id);
        }
        (status, text)
    }

    /// Another job runs beside the conversation: how many do now, if that's
    /// the most so far.
    fn count_running(&mut self) {
        let running = self
            .jobs
            .values_mut()
            .filter_map(|job| match job.status {
                None => job.child.try_wait().ok(),
                Some(_) => None,
            })
            .filter(Option::is_none)
            .count() as u64;
        let most = &mut self.stats.jobs.at_once;
        *most = running.max(*most);
    }

    async fn job_output(&mut self, id: usize, wait: u64) -> Result<String> {
        if !self.jobs.contains_key(&id) {
            bail!("there is no job {id}");
        }
        self.wait(id, wait).await;
        let (status, text) = self.take(id);
        self.stats.jobs.failed += u64::from(stats::bad_status(&status));
        if self.show_output {
            out::output(id, text.as_bytes());
        }
        note!("job {id}: {status}");
        Ok(format!("{status}\noutput:\n{text}"))
    }

    async fn job_kill(&mut self, id: usize) -> Result<String> {
        let job = self
            .jobs
            .get(&id)
            .ok_or_else(|| anyhow!("there is no job {id}"))?;
        let group = job.group;
        // bash exiting isn't enough: the rest of the pipeline may still run.
        for signal in [libc::SIGTERM, libc::SIGKILL] {
            signal_group(group, signal);
            self.wait(id, 3).await;
            if group_gone(group, 3).await {
                break;
            }
        }
        self.stats.jobs.killed += 1;
        note!("job {id} stopped");
        let (status, text) = self.take(id);
        Ok(format!("{status}\noutput:\n{text}"))
    }

    fn write_file(&mut self, path: &str, content: &str) -> Result<String> {
        note!("write {path} ({} lines)", content.lines().count());
        // Over a file that is there, what changes is worth seeing.
        if let Ok(before) = std::fs::read_to_string(path) {
            out::diff(path, &before, content);
        }
        if let Some(dir) = std::path::Path::new(path).parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir).context("creating the directory")?;
        }
        std::fs::write(path, content).context("writing the file")?;
        Ok(format!("wrote {path}"))
    }

    fn edit_file(&mut self, path: &str, old: &str, new: &str) -> Result<String> {
        let text = std::fs::read_to_string(path).context("reading the file")?;
        match text.matches(old).count() {
            1 => {}
            0 => bail!("old_text is not in {path}"),
            n => bail!("old_text occurs {n} times in {path}; give more context"),
        }
        let edited = text.replacen(old, new, 1);
        note!("edit {path}");
        out::diff(path, &text, &edited);
        std::fs::write(path, edited).context("writing the file")?;
        Ok(format!("edited {path}"))
    }

    /// Once a turn is over: back to `dir`, the directory its prompt was sent
    /// in, if the model left it; the model is told, so the next turn starts
    /// from there.
    fn back_to(&mut self, dir: &Path) {
        if std::env::current_dir().ok().as_deref() == Some(dir) {
            return;
        }
        if let Err(err) = std::env::set_current_dir(dir) {
            note!("cd {}: {err}", dir.display());
            return;
        }
        self.messages.push(json!({"role": "user",
                   "content": format!(
                       "[uz: the turn is over; the working directory is back at {}, \
                        where the prompt was sent]", dir.display())}));
    }

    /// After Esc, see [`Session::stopped_by`].
    fn stopped(&mut self) {
        self.stopped_by(
            "the user pressed Esc",
            "I pressed Esc and stopped you there.",
        );
    }

    /// The turn was stopped halfway: the command bash was waiting on is
    /// stopped, and the model is told by whom, for the tool calls it was left
    /// with and as the last word.
    fn stopped_by(&mut self, who: &str, last: &str) {
        if let Some(job) = self.waiting.take().and_then(|id| self.jobs.remove(&id)) {
            signal_group(job.group, libc::SIGKILL);
            GROUPS.lock().unwrap().remove(&job.group);
        }
        if let Some(at) = self.messages.iter().rposition(|m| m["role"] == "assistant") {
            let answered: Vec<Value> = self.messages[at + 1..]
                .iter()
                .map(|m| m["tool_call_id"].clone())
                .collect();
            let calls = self.messages[at]["tool_calls"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            for call in calls.iter().filter(|c| !answered.contains(&c["id"])) {
                self.messages.push(json!({
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "content": format!("stopped: {who}"),
                }));
            }
        }
        self.messages.push(json!({"role": "user", "content": last}));
    }

    /// Ok to go ahead; an error tells the model the user said no. Only
    /// with `--ask`, and only for a `risky` one (a deletion, an `ask: true`
    /// command), is the user asked; else nothing asks.
    fn confirm(&self, question: &str, risky: bool) -> Result<()> {
        if !(self.ask && risky) {
            return Ok(());
        }
        if drive::alone() {
            bail!(
                "the user said yes is theirs to give (--ask), and nobody is at the terminal: \
                 uz drives on its own. If this step can't be undone, drive park the package with \
                 the question; else take a way that deletes nothing"
            );
        }
        let answer = read_line(&format!("{question} [y/N] "))?.unwrap_or_default();
        match answer.trim().to_lowercase().as_str() {
            "y" | "yes" => Ok(()),
            _ => bail!("the user declined"),
        }
    }
}

/// Runs a command with the terminal as its stdin and output; Ctrl-C goes to it.
async fn on_terminal_status(command: &str) -> Result<ExitStatus> {
    let bash = shell::Bash::new(shell::Mode::Model, command, "", &[])?;
    let (status, started) = on_terminal_bash(bash).await?;
    if let Some(state) = tokio::task::spawn_blocking(move || started.state())
        .await
        .ok()
        .flatten()
    {
        shell::take(&state);
    }
    Ok(status)
}

/// Runs a bash with the terminal as its stdin and output; Ctrl-C goes to it.
async fn on_terminal_bash(bash: shell::Bash) -> Result<(ExitStatus, shell::Started)> {
    let _lent = lend_terminal();
    let _foreground = Foreground::take();
    let (mut command, bash) = bash.into_tokio();
    // Stopped with Esc, the command goes too rather than staying on the
    // terminal next to the prompt.
    let child = command.kill_on_drop(true).spawn();
    let started = bash.started();
    let status = child
        .context("starting bash")?
        .wait()
        .await
        .context("waiting for bash")?;
    Ok((status, started))
}

/// Takes on where a command's bash ended up; the new directory, if it moved.
async fn take_state(state: shell::Started) -> Option<PathBuf> {
    let state = tokio::task::spawn_blocking(move || state.state())
        .await
        .ok()
        .flatten()?;
    shell::take(&state)
}

/// Ctrl-C goes to the command on the terminal until dropped, even when the
/// wait for it is.
struct Foreground;

impl Foreground {
    fn take() -> Self {
        FOREGROUND.store(true, Ordering::Relaxed);
        Foreground
    }
}

impl Drop for Foreground {
    fn drop(&mut self) {
        FOREGROUND.store(false, Ordering::Relaxed);
    }
}

/// The running clock of a wait, cleared away when dropped. The spinner draws
/// only while holding `stopped` and not stopped, so a draw already under way
/// on another thread can't land after the clear and leave its line for the
/// next output to run into.
struct Clock {
    task: JoinHandle<()>,
    stopped: Arc<Mutex<bool>>,
}

impl Drop for Clock {
    fn drop(&mut self) {
        let mut stopped = self.stopped.lock().unwrap_or_else(|e| e.into_inner());
        *stopped = true;
        self.task.abort();
        eprint!("\r\x1b[2K");
    }
}

/// Resolves when Esc is pressed on the terminal; never without one. Until it
/// is dropped, keys typed meanwhile aren't echoed and are dropped.
async fn escape() {
    if !std::io::stdin().is_terminal() {
        return std::future::pending().await;
    }
    let (pressed, rx) = tokio::sync::oneshot::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let thread = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            if watch_escape(&stop) {
                let _ = pressed.send(());
            }
        })
    };
    let _watching = Watching(stop, Some(thread));
    if rx.await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Stops the Esc watcher and waits for it to put the terminal back, so the
/// next prompt finds it as it was.
struct Watching(Arc<AtomicBool>, Option<std::thread::JoinHandle<()>>);

impl Drop for Watching {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
        if let Some(thread) = self.1.take() {
            let _ = thread.join();
        }
    }
}

/// Reads the terminal a key at a time, without echo, until Esc or `stop`;
/// whether it was Esc. It lets go while a prompt or command has the terminal.
fn watch_escape(stop: &AtomicBool) -> bool {
    let pressed = loop {
        if stop.load(Ordering::Relaxed) {
            break false;
        }
        if LENT.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        // Put the terminal in cbreak with `SAVED` locked only that long:
        // after this the lock is left free for whoever hands the terminal
        // back (Ctrl-C, `chat exit`), while `LENT` says whether it was.
        // `LENT` is looked at again under the lock `lend_terminal` sets it
        // under, so the terminal isn't put in cbreak just after it was lent.
        {
            let mut saved = saved();
            if LENT.load(Ordering::Relaxed) {
                continue;
            }
            if saved.is_none() {
                let old = cbreak();
                if old.is_none() {
                    break false;
                }
                *saved = old;
            }
        }
        let mut fd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one pollfd, and it is valid for the call.
        let ready = unsafe { libc::poll(&mut fd, 1, 50) };
        if ready < 0 {
            continue;
        }
        if ready == 0 {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        // Lent while it polled: the keys are the prompt's or the command's.
        if LENT.load(Ordering::Relaxed) {
            continue;
        }
        let mut buf = [0u8; 64];
        // SAFETY: reads at most buf.len() bytes into buf.
        let n = unsafe { libc::read(0, buf.as_mut_ptr().cast(), buf.len()) };
        // Arrow keys start with Esc too, but come with the rest in one read.
        if n == 1 && buf[0] == 0x1b {
            break true;
        }
        // Ctrl-D stops the model like Esc, and closes the session after.
        if n == 1 && buf[0] == 0x04 {
            QUIT.store(true, Ordering::Relaxed);
            break true;
        }
        if n <= 0 {
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    restore_terminal(&mut saved());
    pressed
}

/// Turns off line buffering and echo on the terminal, keeping Ctrl-C and the
/// output as they are; the settings from before, None if it isn't one.
fn cbreak() -> Option<libc::termios> {
    // SAFETY: termios is plain data, filled in by tcgetattr before it is used.
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: both calls only read or write the termios passed to them.
    unsafe {
        if libc::tcgetattr(0, &mut old) != 0 {
            return None;
        }
        let mut new = old;
        new.c_lflag &= !(libc::ICANON | libc::ECHO);
        new.c_cc[libc::VMIN] = 1;
        new.c_cc[libc::VTIME] = 0;
        if libc::tcsetattr(0, libc::TCSANOW, &new) != 0 {
            return None;
        }
    }
    Some(old)
}

fn restore_terminal(saved: &mut Option<libc::termios>) {
    if let Some(old) = saved.take() {
        // SAFETY: only reads the termios passed to it.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &old) };
    }
}

/// Gives the terminal to a prompt or a command that reads it, as it was before
/// the Esc watcher, until dropped.
struct Lent;

fn lend_terminal() -> Lent {
    let mut saved = saved();
    LENT.store(true, Ordering::Relaxed);
    restore_terminal(&mut saved);
    Lent
}

impl Drop for Lent {
    fn drop(&mut self) {
        LENT.store(false, Ordering::Relaxed);
    }
}

/// The braille dots that fill and empty while uz waits, a step every 100ms.
const SPINNER: [char; 8] = ['⣾', '⣽', '⣻', '⢿', '⡿', '⣟', '⣯', '⣷'];

/// The spinner, in the accent color, next to the time since the task
/// began and who is at work, dimmed, until aborted. The line
/// is cut to the terminal's width so it never wraps.
async fn spin(who: String, since: Instant, stopped: Arc<Mutex<bool>>) {
    for dot in SPINNER.into_iter().cycle() {
        let line = format!(
            "\x1b[38;2;220;151;35m{dot}\x1b[0m {}{who}",
            elapsed(since.elapsed().as_secs())
        );
        {
            let stopped = stopped.lock().unwrap_or_else(|e| e.into_inner());
            if *stopped {
                return;
            }
            eprint!("\r\x1b[2K{}", fit(&line, columns()));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Starts the spinner, when there is a terminal to turn on.
fn clock(who: String, since: Instant) -> Option<Clock> {
    out::tty().then(|| {
        let stopped = Arc::new(Mutex::new(false));
        let task = tokio::spawn(spin(who, since, stopped.clone()));
        Clock { task, stopped }
    })
}

/// Seconds the way a clock says them: 9s, 1m 07s, 1h 02m.
pub(crate) fn elapsed(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m {:02}s", secs / 60, secs % 60),
        _ => format!("{}h {:02}m", secs / 3600, secs % 3600 / 60),
    }
}

/// The terminal's width, 80 when it can't be told.
fn columns() -> usize {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ only writes a winsize into `size`.
    let got = unsafe { libc::ioctl(2, libc::TIOCGWINSZ, &mut size) };
    if got == 0 && size.ws_col > 0 {
        size.ws_col as usize
    } else {
        80
    }
}

/// `line` cut to fit in `width` columns, a … where it was cut; its color
/// codes take no room and are kept.
fn fit(line: &str, width: usize) -> String {
    let visible = |s: &str| {
        let mut n = 0;
        let mut code = false;
        for c in s.chars() {
            match (code, c) {
                (false, '\x1b') => code = true,
                (true, 'm') => code = false,
                (false, _) => n += 1,
                _ => {}
            }
        }
        n
    };
    if visible(line) < width {
        return line.to_string();
    }
    let room = width.saturating_sub(2);
    let (mut out, mut n, mut code) = (String::new(), 0, false);
    for c in line.chars() {
        match (code, c) {
            (false, '\x1b') => code = true,
            (true, 'm') => code = false,
            (false, _) if n == room => break,
            (false, _) => n += 1,
            _ => {}
        }
        out.push(c);
    }
    out + "…\x1b[0m"
}

/// The tokens the session's requests were billed for, summed over every
/// request: `input` is the prompt read in full, `cached` read from the
/// provider's cache, `written` put into it, `output` what the model wrote.
#[derive(Default, Debug, PartialEq)]
struct Tokens {
    input: u64,
    cached: u64,
    written: u64,
    output: u64,
    /// The last request: its whole prompt (the context), the part of it not
    /// read from the cache, and what the model wrote.
    last: Option<Last>,
    /// The model's context window, when OpenRouter's list says it.
    window: Option<u64>,
    /// The line being worked on, or the last one: every request it made.
    turn: Turn,
}

/// What one typed line took, summed over all its requests (every tool call
/// is one more): the same counts Claude Code shows for a turn.
#[derive(Default, Debug, PartialEq, Clone, Copy)]
struct Turn {
    requests: u64,
    input: u64,
    cached: u64,
    written: u64,
    output: u64,
}

impl Turn {
    /// `520 in, 3.9k out, 293k cache read, 28.5k cache write, 14 requests`.
    fn line(&self) -> String {
        let line = format!(
            "last turn {} in, {} out, {} cache read, {} cache write",
            short(self.input),
            short(self.output),
            short(self.cached),
            short(self.written)
        );
        let s = if self.requests == 1 { "" } else { "s" };
        line + &format!(", {} request{s}", self.requests)
    }
}

/// One request's tokens, as the spinner shows them.
#[derive(Default, Debug, PartialEq, Clone, Copy)]
struct Last {
    context: u64,
    new: u64,
    output: u64,
}

impl Tokens {
    /// Adds one reply's OpenAI-style `usage`, whose prompt count takes in the
    /// cached and written tokens.
    fn add(&mut self, usage: &Value) {
        let n = |v: &Value| v.as_u64().unwrap_or_default();
        let details = &usage["prompt_tokens_details"];
        let cached = n(&details["cached_tokens"]);
        let written = n(&details["cache_write_tokens"]);
        let prompt = n(&usage["prompt_tokens"]);
        let output = n(&usage["completion_tokens"]);
        self.input += prompt.saturating_sub(cached + written);
        self.cached += cached;
        self.written += written;
        self.output += output;
        let input = prompt.saturating_sub(cached + written);
        self.turn.requests += 1;
        self.turn.input += input;
        self.turn.cached += cached;
        self.turn.written += written;
        self.turn.output += output;
        self.last = Some(Last {
            context: prompt,
            new: prompt.saturating_sub(cached),
            output,
        });
    }

    /// Adds `other`'s requests, a subagent's, to these and to the turn's;
    /// `last` and `window` stay this conversation's own.
    fn absorb(&mut self, other: &Tokens) {
        self.input += other.input;
        self.cached += other.cached;
        self.written += other.written;
        self.output += other.output;
        self.turn.requests += other.turn.requests;
        self.turn.input += other.input;
        self.turn.cached += other.cached;
        self.turn.written += other.written;
        self.turn.output += other.output;
    }

    /// A subagent's requests, for `uz agent status`: `9 requests, 310k in,
    /// 84% from the cache, 41k written, 3k out`.
    fn sub_line(&self) -> String {
        let total = self.input + self.cached + self.written;
        let pct = |n: u64| 100.0 * n as f64 / total.max(1) as f64;
        let s = if self.turn.requests == 1 { "" } else { "s" };
        format!(
            "{} request{s}, {} in, {:.0}% from the cache, {} written, {} out",
            self.turn.requests,
            short(total),
            pct(self.cached),
            short(self.written),
            short(self.output)
        )
    }

    /// How the session's prompts were read, for `uz agent status`: `362k
    /// tokens in, 91% read from the cache, 8% written to it`, or nothing
    /// before the first reply.
    fn cache_line(&self) -> Option<String> {
        let total = self.input + self.cached + self.written;
        if total == 0 {
            return None;
        }
        let pct = |n: u64| 100.0 * n as f64 / total as f64;
        let mut line = format!(
            "this session {} tokens in, {:.0}% read from the cache",
            short(total),
            pct(self.cached)
        );
        if self.written > 0 {
            line += &format!(", {:.0}% written to it", pct(self.written));
        }
        Some(line + &format!(", {} out", short(self.output)))
    }

    /// What the line just worked on took, printed when it is done: `done in
    /// 1m 07s · 14 requests · 520 in, 3.9k out, 293k cache read, 28k cache
    /// write · 113k ctx, 11%`; nothing when no request was made.
    fn done(&self, secs: u64) -> Option<String> {
        let turn = &self.turn;
        if turn.requests == 0 {
            return None;
        }
        let s = if turn.requests == 1 { "" } else { "s" };
        let mut line = format!(
            "done in {} · {} request{s} · {} in, {} out, {} cache read, {} cache write",
            elapsed(secs),
            turn.requests,
            short(turn.input),
            short(turn.output),
            short(turn.cached),
            short(turn.written)
        );
        if let Some(last) = self.last {
            line += &format!(" · {} ctx", short(last.context));
            if let Some(window) = self.window.filter(|w| *w > 0) {
                line += &format!(", {:.0}%", 100.0 * last.context as f64 / window as f64);
            }
        }
        Some(line)
    }

    /// ` · 113k ctx, 11% · 1.2k new, 771 out` for the last request: how big
    /// the context is and how full the window, then what was read at full
    /// price or written to the cache, and what came out; nothing before the
    /// first reply. A small `new` is the cache at work, a jump a miss.
    fn line(&self) -> String {
        let Some(last) = self.last else {
            return String::new();
        };
        let full = match self.window.filter(|w| *w > 0) {
            Some(window) => format!(", {:.0}%", 100.0 * last.context as f64 / window as f64),
            None => String::new(),
        };
        format!(
            " · {} ctx{full} · {} new, {} out",
            short(last.context),
            short(last.new),
            short(last.output)
        )
    }
}

/// A token count the way a glance takes it: 950, 12k, 2.1k, 1.3M.
pub(crate) fn short(n: u64) -> String {
    match n {
        0..1_000 => n.to_string(),
        1_000..10_000 => format!("{:.1}k", n as f64 / 1e3),
        10_000..1_000_000 => format!("{}k", n / 1_000),
        _ => format!("{:.1}M", n as f64 / 1e6),
    }
}

/// `user@host dir ₿ `: user and host in the text color, the directory in the
/// theme's bright blue, and the ₿ in the icon's amber.
fn prompt() -> String {
    let user = ["USER", "LOGNAME"]
        .into_iter()
        .find_map(|v| std::env::var(v).ok().filter(|u| !u.is_empty()))
        .unwrap_or_else(|| "?".to_string());
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let host = host.trim().split('.').next().unwrap_or_default();
    let cwd = std::env::current_dir().unwrap_or_default();
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let dir = if home.as_deref() == Some(cwd.as_path()) {
        "~".to_string()
    } else {
        cwd.file_name()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_else(|| cwd.display().to_string())
    };
    // The icon's amber (#DC9723) for the mark, red once the last command failed.
    let mark = if FAILED.load(Ordering::Relaxed) {
        "1;91"
    } else {
        "38;2;220;151;35"
    };
    format!("{user}@{host} \x1b[1;94m{dir} \x1b[{mark}m₿\x1b[0m ")
}

/// The line editor every prompt reads through, so arrow keys edit the line.
static EDITOR: Mutex<Option<Editor<Completion, DefaultHistory>>> = Mutex::new(None);

/// How many earlier lines Up and Down go through: all of them, in practice.
const HISTORY_SIZE: usize = 1_000_000;

/// uz's own directory for what it keeps: `~/.local/state/uzcode`.
fn state_dir() -> Option<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(state.join("uzcode"))
}

/// The commands typed at the main prompt before uz kept them in bash's
/// history, the ones of the old `chat_history` (see [`move_old_history`]).
fn history_path() -> Option<PathBuf> {
    state_dir().map(|d| d.join("command_history"))
}

/// Where uz used to keep every line typed at the main prompt, prompts and
/// commands alike.
fn old_history_path() -> Option<PathBuf> {
    state_dir().map(|d| d.join("chat_history"))
}

/// Where bash keeps what the user typed in it; `~/.bash_history` if bash
/// can't tell.
fn bash_history_path() -> Option<PathBuf> {
    user_shell().history.clone().or_else(|| {
        std::env::var_os("HISTFILE")
            .filter(|f| !f.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".bash_history")))
    })
}

/// The entries of a history file kept the way bash keeps it, oldest first,
/// each with the time on the `#1700000000` line before it. One without a
/// time has the time of the one before.
fn timed_lines(text: &str) -> Vec<(u64, String)> {
    let mut time = 0;
    let mut lines = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        match line.strip_prefix('#').and_then(|t| t.parse().ok()) {
            Some(t) => time = t,
            None => lines.push((time, line.to_string())),
        }
    }
    lines
}

/// The commands, bash's and uz's older ones, and the prompts of the session
/// on now, in the order they were typed, oldest first, so Up in uz goes back
/// through what was typed in bash as well.
fn merged_lines(bash: &str, uz: &str, prompts: &[(u64, String)]) -> Vec<String> {
    let mut lines = timed_lines(bash);
    lines.extend(timed_lines(uz));
    lines.extend(prompts.iter().cloned());
    // Stable: lines typed in the same second keep their order.
    lines.sort_by_key(|(time, _)| *time);
    lines.into_iter().map(|(_, line)| line).collect()
}

/// Every earlier line Up and Ctrl-R find, oldest first: every command, typed
/// in bash or in uz, and the prompts of this session, not another's.
fn past_lines() -> Vec<String> {
    let read = |path: Option<PathBuf>| {
        let text = path.and_then(|p| std::fs::read(p).ok()).unwrap_or_default();
        String::from_utf8_lossy(&text).into_owned()
    };
    let prompts = PROMPTS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    merged_lines(&read(bash_history_path()), &read(history_path()), &prompts)
}

/// Now, in seconds since 1970, the way bash's history keeps the time.
fn epoch_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A command typed at the main prompt, kept in bash's history the way bash
/// keeps one, after a `#` line with the time: it is there in bash too, and
/// in every uz session after. One write, so it doesn't mix with a line a
/// bash appends meanwhile.
fn keep_command(time: u64, line: &str) -> std::io::Result<()> {
    let path = bash_history_path().ok_or(std::io::ErrorKind::NotFound)?;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    file.write_all(format!("#{time}\n{}\n", line.replace('\n', " ")).as_bytes())
}

/// uz kept every line typed at the main prompt in `chat_history`, prompts
/// too, so they came up in every session. Its commands move to
/// `command_history`, the prompts stay only in their sessions' files; the
/// old file is kept beside it as `chat_history.old`. Once.
fn move_old_history() -> std::io::Result<()> {
    let (Some(old), Some(new)) = (old_history_path(), history_path()) else {
        return Ok(());
    };
    if new.exists() || !old.exists() {
        return Ok(());
    }
    let text = std::fs::read_to_string(&old)?;
    std::fs::write(&new, old_commands(&text, |l| typed_command(l).is_some()))?;
    std::fs::rename(&old, old.with_extension("old"))
}

/// The lines of an old `chat_history` that `is_command` takes for commands,
/// the way bash keeps them. The rustyline `#V2` one from before uz kept the
/// time has none: they come first.
fn old_commands(text: &str, is_command: impl Fn(&str) -> bool) -> String {
    let lines = if text.starts_with("#V2\n") {
        history_lines(text).into_iter().map(|l| (0, l)).collect()
    } else {
        timed_lines(text)
    };
    lines
        .into_iter()
        .filter(|(_, line)| is_command(line))
        .map(|(time, line)| format!("#{time}\n{}\n", line.replace('\n', " ")))
        .collect()
}

/// A line typed at the main prompt; Up and Down go through the earlier ones,
/// this session's and the ones before. None at end of input.
fn read_prompt(prompt: &str) -> Result<Option<String>> {
    if headless::on() {
        return headless::read(headless::ready(prompt));
    }
    let line = read_line(prompt)?;
    if let Some(line) = line.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
        let mut editor = EDITOR.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(editor) = editor.as_mut() {
            let _ = editor.add_history_entry(line);
        }
        TYPED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(line.to_string());
    }
    Ok(line)
}

/// The prompts typed in the session on now, with when: Up and Ctrl-R find
/// them beside the commands, but not another session's.
static PROMPTS: Mutex<Vec<(u64, String)>> = Mutex::new(Vec::new());

/// The line editor's history is another session's: it is read again before
/// the next line.
static STALE: AtomicBool = AtomicBool::new(false);

/// Up and Ctrl-R go through the prompts of the session with `prompts` from
/// the next line on: after one is checked out, imported or cleared.
fn follow_session(prompts: &[(u64, String)]) {
    let mut current = PROMPTS.lock().unwrap_or_else(|e| e.into_inner());
    if *current != prompts {
        *current = prompts.to_vec();
        STALE.store(true, Ordering::Relaxed);
    }
}

/// A line typed at the main prompt, kept in the history once it is known
/// what it is: a command, unless it goes to the model. One that isn't taken
/// for a prompt is kept as a command when it goes.
struct TypedLine(Option<(u64, String)>);

impl TypedLine {
    fn new(line: &str) -> Self {
        Self(Some((epoch_now(), line.trim().to_string())).filter(|(_, l)| !l.is_empty()))
    }

    /// It is a command: into bash's history now, before it runs.
    fn command(&mut self) {
        if let Some((time, line)) = self.0.take() {
            let _ = keep_command(time, &line);
        }
    }

    /// It is a prompt: kept by the session, and for Up in it.
    fn prompt(&mut self, session: &mut Session) {
        if let Some(prompt) = self.0.take() {
            PROMPTS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(prompt.clone());
            session.prompts.push(prompt);
        }
    }
}

impl Drop for TypedLine {
    fn drop(&mut self) {
        self.command();
    }
}

/// Ctrl-R picks an earlier line with the picker, newest first, like fzf does
/// in bash.
/// Without a terminal it is the usual reverse search.
struct PickHistory;

impl ConditionalEventHandler for PickHistory {
    fn handle(&self, _: &Event, _: RepeatCount, _: bool, ctx: &EventContext) -> Option<Cmd> {
        let mut seen = BTreeSet::new();
        let mut lines = Vec::new();
        for line in past_lines().into_iter().rev() {
            if seen.insert(line.clone()) {
                lines.push(line);
            }
        }
        if !picker::available() {
            return None;
        }
        let picked = picker::Picker::new("> ")
            .query(ctx.line())
            .pick(lines.into_iter().map(picker::Item::line).collect());
        match picked.and_then(|p| p.values.into_iter().next()) {
            None => Some(Cmd::Repaint),
            Some(line) => Some(Cmd::Replace(Movement::WholeBuffer, Some(line))),
        }
    }
}

/// Every earlier line, bash's and uz's, to tell one Up put there from one
/// typed.
static TYPED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Up or Down went to the previous or next line without a prefix, and the
/// next one should too.
static BROWSING: AtomicBool = AtomicBool::new(false);

/// Up and Down find the earlier lines that start with what is typed before
/// the cursor, like bash's `history-search-backward`. On an empty line they
/// go through every earlier line, as rustyline's search finds nothing for an
/// empty prefix. Inside a line of several, they move between its lines
/// first.
struct PrefixHistory(SearchDirection);

impl ConditionalEventHandler for PrefixHistory {
    fn handle(&self, _: &Event, _: RepeatCount, _: bool, ctx: &EventContext) -> Option<Cmd> {
        let (before, after) = ctx.line().split_at(ctx.pos());
        // A line an earlier Up put there, not edited since: the cursor is
        // at its end, so `before` is all of it, not a prefix.
        let browsing = BROWSING.load(Ordering::Relaxed)
            && after.is_empty()
            && TYPED
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(before);
        let plain = before.is_empty() || browsing;
        BROWSING.store(plain, Ordering::Relaxed);
        match self.0 {
            SearchDirection::Reverse if plain => Some(Cmd::PreviousHistory),
            SearchDirection::Forward if plain => Some(Cmd::NextHistory),
            SearchDirection::Reverse if !before.contains('\n') => Some(Cmd::HistorySearchBackward),
            SearchDirection::Forward if !after.contains('\n') => Some(Cmd::HistorySearchForward),
            _ => None,
        }
    }
}

/// The entries of a rustyline history file, the one uz kept before it kept
/// the time, oldest first; `#V2` files escape
/// newlines and backslashes.
fn history_lines(text: &str) -> Vec<String> {
    let mut lines = text.lines();
    let v2 = text.starts_with("#V2\n");
    if v2 {
        lines.next();
    }
    lines
        .filter(|l| !l.is_empty())
        .map(|l| {
            if !v2 {
                return l.to_string();
            }
            let mut out = String::with_capacity(l.len());
            let mut chars = l.chars();
            while let Some(c) = chars.next() {
                match (c, chars.clone().next()) {
                    ('\\', Some('n')) => {
                        chars.next();
                        out.push('\n');
                    }
                    ('\\', Some(_)) => out.extend(chars.next()),
                    (c, _) => out.push(c),
                }
            }
            out
        })
        .collect()
}

/// Ctrl-C at a question the model asked: it stops the model, like Esc.
#[derive(Debug)]
struct Stopped;

/// Ctrl-L at the prompt: clears the screen, and the model's context with it,
/// the way a fresh uz would start. The line being typed is kept.
struct ClearScreen;

impl ConditionalEventHandler for ClearScreen {
    fn handle(&self, _: &Event, _: RepeatCount, _: bool, _: &EventContext) -> Option<Cmd> {
        CLEARED.store(true, Ordering::Relaxed);
        print!("\x1b[H\x1b[2J\x1b[3J");
        let _ = std::io::stdout().flush();
        Some(Cmd::Repaint)
    }
}

/// Ctrl-D at the prompt or a question: closes the session, whatever is typed
/// on the line. At a question the model asked it stops the model first.
struct CloseSession;

impl ConditionalEventHandler for CloseSession {
    fn handle(&self, _: &Event, _: RepeatCount, _: bool, _: &EventContext) -> Option<Cmd> {
        QUIT.store(true, Ordering::Relaxed);
        Some(Cmd::Interrupt)
    }
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("stopped")
    }
}

impl std::error::Error for Stopped {}

/// The reasoning efforts `uz agent effort` takes, least first. OpenRouter
/// passes them on as the model takes them, Claude gets them as
/// `output_config.effort` (see [`claude::request`]).
const EFFORTS: &[&str] = &["minimal", "low", "medium", "high", "xhigh", "max"];

/// The efforts, one a line, `current` marked.
fn efforts_list(current: &str) -> String {
    EFFORTS
        .iter()
        .map(|e| format!("{} {e}\n", if *e == current { "*" } else { " " }))
        .collect()
}

/// The effort new sessions start on: `UZ_EFFORT`, else `effort:` in
/// `agent.yaml`, else [`DEFAULT_EFFORT`].
fn start_effort() -> String {
    env("UZ_EFFORT")
        .or_else(|| providers::settings().effort.clone())
        .unwrap_or_else(|| DEFAULT_EFFORT.to_string())
}

/// Saves `effort` as the one new sessions start on.
fn save_effort(effort: &str) -> Result<PathBuf> {
    let path = providers::save_effort(effort)?;
    if env("UZ_EFFORT").is_some() {
        note!("UZ_EFFORT is set in this environment and wins over it; unset it");
    }
    Ok(path)
}

/// The skills new sessions start with on: `UZ_SKILLS` (names split by
/// commas or spaces), else `skills:` in `agent.yaml`.
fn start_skills() -> Vec<String> {
    match env("UZ_SKILLS") {
        Some(names) => names
            .split([',', ' '])
            .filter(|n| !n.is_empty())
            .map(String::from)
            .collect(),
        None => providers::settings().skills.clone(),
    }
}

/// Saves `skills` as the ones new sessions start with on.
fn save_skills(skills: &[String]) -> Result<PathBuf> {
    let path = providers::save_skills(skills)?;
    if env("UZ_SKILLS").is_some() {
        note!("UZ_SKILLS is set in this environment and wins over it; unset it");
    }
    Ok(path)
}

/// `uz agent skill [NAME...]` in a shell: turns the named skills on (and
/// `-NAME` off, `none` all off) for new sessions; without a name the picker
/// turns them on and off, the ones new sessions start with marked, and
/// without a terminal they are listed.
pub(crate) fn agent_skill(words: &[String]) -> Result<()> {
    let found = skills::here();
    let mut on = start_skills();
    let said = if words.is_empty() {
        if !picker::available() || found.is_empty() {
            out::raw(&skills::list(&found, &on));
            return Ok(());
        }
        let Some(said) = skill_picker(&found, &mut on) else {
            return Ok(());
        };
        said
    } else {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        skills::change(&mut on, &words, &found).map_err(|err| anyhow!(err))?
    };
    if said.is_empty() {
        println!("· nothing to change");
        return Ok(());
    }
    let path = save_skills(&on)?;
    println!(
        "· {}, saved in {} for new `uz` sessions",
        said.join(", "),
        path.display()
    );
    Ok(())
}

/// The picker of `uz agent skill`: the skills `found`, the ones in `on`
/// marked; the lines taken (Tab takes more than one) are turned on if they
/// are off and off if they are on. What changed, or `None` for Esc.
fn skill_picker(found: &[skills::Skill], on: &mut Vec<String>) -> Option<Vec<String>> {
    let items = skills::list(found, on)
        .lines()
        .zip(found)
        .map(|(line, s)| picker::Item::new(line, s.name.clone()))
        .collect();
    let picked = picker::Picker::new("skill> ")
        .header("Enter turns a skill on or off, Tab picks more than one")
        .reverse()
        .multi()
        .pick(items)?;
    (!picked.values.is_empty()).then(|| skills::toggle(on, &picked.values))
}

/// A conversation as a session file holds it, the ones uz saves as it goes
/// and the ones `uz agent export` writes: the messages after the system
/// prompt, and the lines typed with where each sits among them.
#[derive(serde::Serialize, serde::Deserialize)]
struct Exported {
    uzcode_session: u32,
    provider: String,
    model: String,
    effort: String,
    #[serde(default)]
    dir: Option<PathBuf>,
    /// When its first line was typed, RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    started: Option<String>,
    /// When it was saved, RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    updated: Option<String>,
    messages: Vec<Value>,
    #[serde(default)]
    asked: Vec<(usize, String)>,
    /// Every line typed for the model, with when (seconds since 1970): what
    /// Up finds in the session. Files from before it have only `asked`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    prompts: Vec<(u64, String)>,
    /// What it took so far; files from before it have none.
    #[serde(default)]
    stats: stats::Stats,
}

impl Exported {
    /// The prompts Up finds in the session: `prompts`, or in a file from
    /// before it the lines of `asked`, at the time the session started.
    fn prompts(&self) -> Vec<(u64, String)> {
        if !self.prompts.is_empty() {
            return self.prompts.clone();
        }
        let started = self
            .started
            .as_deref()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
            .map_or(0, |t| t.timestamp().max(0) as u64);
        self.asked
            .iter()
            .map(|(_, line)| (started, line.clone()))
            .collect()
    }
}

/// Reads a session file.
fn read_session(path: &std::path::Path) -> Result<Exported> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("{} is not a saved uz session", path.display()))
}

/// Writes a session file, only for the user to read: through a file beside
/// it, so a reader never sees half of one.
fn write_session(path: &std::path::Path, exported: &Exported) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let part = path.with_extension("json.part");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&part)
        .with_context(|| format!("writing {}", part.display()))?;
    file.write_all(serde_json::to_string_pretty(exported)?.as_bytes())
        .with_context(|| format!("writing {}", part.display()))?;
    drop(file);
    std::fs::rename(&part, path).with_context(|| format!("writing {}", path.display()))
}

/// Where uz saves its sessions, and `uz agent export` puts a conversation
/// without a file named: `~/.local/state/uzcode/sessions`.
fn sessions_dir() -> Option<PathBuf> {
    state_dir().map(|d| d.join("sessions"))
}

/// Tells `uz --remote` the file this session is saved in, for a TUI to
/// reopen it by once it's closed.
fn announce_saved(path: &std::path::Path) {
    if headless::on() {
        headless::emit(json!({"type": "saved", "path": path.display().to_string()}));
    }
}

/// A session's name: its file's, without `.json`.
fn session_name(path: &std::path::Path) -> String {
    path.file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// `path` with the home directory as `~`.
fn tilde(path: &std::path::Path) -> String {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    match home.as_deref().and_then(|h| path.strip_prefix(h).ok()) {
        Some(rest) if rest.as_os_str().is_empty() => "~".into(),
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

/// What the list of sessions shows of one, read without its messages.
#[derive(serde::Deserialize)]
struct Summary {
    #[serde(default)]
    model: String,
    #[serde(default)]
    dir: Option<PathBuf>,
    #[serde(default)]
    updated: Option<String>,
    #[serde(default)]
    asked: Vec<(usize, String)>,
}

/// A saved session, as `uz agent session` lists it.
struct Saved {
    path: PathBuf,
    /// When it was saved last.
    when: chrono::DateTime<chrono::Local>,
    model: String,
    dir: Option<PathBuf>,
    /// The lines typed in it, oldest first.
    lines: Vec<String>,
}

impl Saved {
    /// One line: when, where, how many lines and the first of them.
    fn shown(&self) -> String {
        let dir = self.dir.as_deref().map(tilde).unwrap_or_else(|| "?".into());
        let first = self
            .lines
            .first()
            .map(|l| l.replace('\n', " "))
            .unwrap_or_default();
        format!(
            "{}  {dir}  ({})  {first}",
            self.when.format("%a %Y-%m-%d %H:%M"),
            self.lines.len()
        )
    }

    /// What the picker shows beside it: the session, and the lines typed.
    fn preview(&self) -> String {
        let model = self.model.rsplit('/').next().unwrap_or(&self.model);
        let dir = self.dir.as_deref().map(tilde).unwrap_or_else(|| "?".into());
        let mut text = format!(
            "{}  {}\n{dir}  {model}\n\n",
            session_name(&self.path),
            self.when.format("%a %Y-%m-%d %H:%M")
        );
        for line in &self.lines {
            text.push_str(&format!("> {}\n", line.replace('\n', "\n  ")));
        }
        text
    }
}

/// The saved sessions, the last saved first.
fn saved_sessions() -> Vec<Saved> {
    let Some(dir) = sessions_dir() else {
        return Vec::new();
    };
    let mut found: Vec<Saved> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| {
            let path = e.path();
            let summary: Summary =
                serde_json::from_str(&std::fs::read_to_string(&path).ok()?).ok()?;
            let modified = e.metadata().and_then(|m| m.modified()).ok();
            let when = summary
                .updated
                .as_deref()
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                .map(|t| t.with_timezone(&chrono::Local))
                .or_else(|| modified.map(chrono::DateTime::from))
                .unwrap_or_default();
            Some(Saved {
                path,
                when,
                model: summary.model,
                dir: summary.dir,
                lines: summary.asked.into_iter().map(|(_, line)| line).collect(),
            })
        })
        .collect();
    found.sort_by_key(|s| std::cmp::Reverse(s.when));
    found
}

/// The picker over `saved`, starting on `query`, the `current` one marked;
/// the path picked.
fn pick_saved(
    saved: &[Saved],
    prompt: &str,
    query: &str,
    current: Option<&std::path::Path>,
) -> Option<PathBuf> {
    let previews: std::collections::HashMap<String, String> = saved
        .iter()
        .map(|s| (s.path.display().to_string(), s.preview()))
        .collect();
    let items = saved
        .iter()
        .map(|s| {
            let mark = if current == Some(s.path.as_path()) {
                "* "
            } else {
                "  "
            };
            picker::Item::new(format!("{mark}{}", s.shown()), s.path.display().to_string())
        })
        .collect();
    let picked = picker::Picker::new(prompt)
        .reverse()
        .query(query)
        .preview(move |path| previews.get(path).cloned().unwrap_or_default())
        .pick(items)?;
    picked.values.into_iter().next().map(PathBuf::from)
}

/// The numbered list of `saved`, the newest 1, the `current` one marked.
fn session_list(saved: &[Saved], current: Option<&std::path::Path>) -> String {
    let mut lines = String::new();
    for (i, s) in saved.iter().enumerate() {
        let mark = if current == Some(s.path.as_path()) {
            "*"
        } else {
            " "
        };
        lines.push_str(&format!("{mark} {} {}\n", i + 1, s.shown()));
    }
    lines
}

/// The session `arg` names: a number in the list, a session's name, a
/// file, or with a terminal what the picker picks, starting on `arg` (all
/// of them without one). Without a terminal and without `arg`, the list
/// is printed and none is picked.
fn pick_session(arg: &str, current: Option<&std::path::Path>) -> Result<Option<PathBuf>> {
    let saved = saved_sessions();
    if saved.is_empty() {
        bail!("no saved sessions yet: uz saves one once a line has gone to the model");
    }
    if let Ok(n) = arg.parse::<usize>() {
        return match saved.get(n.wrapping_sub(1)) {
            Some(s) => Ok(Some(s.path.clone())),
            None => bail!("no session {n}: there are {}", saved.len()),
        };
    }
    if !arg.is_empty() {
        if let Some(s) = saved.iter().find(|s| session_name(&s.path) == arg) {
            return Ok(Some(s.path.clone()));
        }
        let path = expand_home(arg);
        if path.is_file() {
            return Ok(Some(path));
        }
    }
    if picker::available() {
        return Ok(pick_saved(&saved, "session> ", arg, current));
    }
    let wanted = arg.to_lowercase();
    let matching: Vec<&Saved> = saved
        .iter()
        .filter(|s| s.shown().to_lowercase().contains(&wanted))
        .collect();
    match matching.as_slice() {
        [one] if !arg.is_empty() => Ok(Some(one.path.clone())),
        [] => bail!("no session {arg}; `uz agent session` lists them"),
        _ => {
            out::raw(&session_list(&saved, current));
            Ok(None)
        }
    }
}

/// `path` with a leading `~/` as the home directory.
pub(crate) fn expand_home(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(path),
    }
}

/// What a session started from a shell begins with.
enum Start {
    /// `uz agent import`: a copy of an exported conversation, as a new session.
    Import(String),
    /// `uz agent session`: a saved session, checked out to carry on in it.
    Checkout(PathBuf),
}

/// The session `uz agent import` or `uz agent session` typed in a shell
/// starts with.
static START: Mutex<Option<Start>> = Mutex::new(None);

/// `uz agent import [FILE]` in a shell: a new uz session that carries on
/// from an exported one. Its flags come from `UZ_*` and the user config.
pub fn resume(file: String) -> ExitCode {
    start_with(Start::Import(file))
}

/// `uz agent session [N|NAME]` in a shell: uz on a saved session, in the
/// directory it was in; the picker picks it without an argument, and
/// without a terminal the sessions are listed.
pub fn agent_session(arg: &str) -> ExitCode {
    match pick_session(arg, None) {
        Ok(Some(path)) => {
            let dir = read_session(&path).ok().and_then(|e| e.dir);
            if let Some(dir) = dir
                && let Err(err) = std::env::set_current_dir(&dir)
            {
                eprintln!("· cd {}: {err}", dir.display());
            }
            start_with(Start::Checkout(path))
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("uz agent session: {err:#}");
            ExitCode::FAILURE
        }
    }
}

/// uz, with the flags from `UZ_*` and the user config, beginning with `start`.
fn start_with(start: Start) -> ExitCode {
    *START.lock().unwrap_or_else(|e| e.into_inner()) = Some(start);
    let has = |flag: &str| crate::flag::on(&[], flag);
    crate::claude::LONG_CACHE.store(has("--long-cache"), Ordering::Relaxed);
    NO_SUBAGENTS.store(has("--no-subagents"), Ordering::Relaxed);
    DRIVE.store(has("--drive"), Ordering::Relaxed);
    SILENT.store(has("--silent"), Ordering::Relaxed);
    EPHEMERAL.store(has("--ephemeral"), Ordering::Relaxed);
    let search = [
        ("--parallel", Search::Parallel),
        ("--exa", Search::Exa),
        ("--duckduckgo", Search::DuckDuckGo),
    ]
    .into_iter()
    .find(|(f, _)| has(f))
    .map(|(_, s)| s);
    main(
        has("--ask"),
        has("--output"),
        has("--commands"),
        !has("--no-shell"),
        search,
    )
}

/// `uz agent effort [LEVEL]` in a shell: lists the efforts, the one new
/// sessions start on marked, or saves the one named for them.
pub(crate) fn agent_effort(level: Option<&str>) -> Result<()> {
    let Some(level) = level else {
        out::raw(&efforts_list(&start_effort()));
        return Ok(());
    };
    let level = level.to_lowercase();
    if !EFFORTS.contains(&level.as_str()) {
        bail!("no effort {level}: one of {}", EFFORTS.join(", "));
    }
    let path = save_effort(&level)?;
    println!(
        "· effort {level}, saved in {} for new `uz` sessions",
        path.display()
    );
    Ok(())
}

/// The line the next prompt starts with, to edit: the one `uz agent rewind`
/// went back to.
static PREFILL: Mutex<Option<String>> = Mutex::new(None);

/// Puts every earlier line Up finds in the editor's history, in place of
/// what was there: the commands and the prompts of the session on now.
fn fill_history(editor: &mut Editor<Completion, DefaultHistory>) {
    let _ = editor.clear_history();
    let mut typed = TYPED.lock().unwrap_or_else(|e| e.into_inner());
    typed.clear();
    for line in past_lines() {
        let _ = editor.add_history_entry(line.as_str());
        typed.insert(line);
    }
}

/// A line from stdin after `prompt`; None at end of input. Ctrl-C quits uz,
/// or stops the model when it is working on a line.
fn read_line(prompt: &str) -> Result<Option<String>> {
    if headless::on() {
        let prompt = headless::plain(prompt);
        return headless::read(json!({"type": "ask", "prompt": prompt.trim()}));
    }
    let _lent = lend_terminal();
    let mut editor = EDITOR.lock().unwrap_or_else(|e| e.into_inner());
    if editor.is_none() {
        let config = Config::builder()
            .max_history_size(HISTORY_SIZE)?
            .completion_type(CompletionType::List)
            .build();
        let mut new = Editor::with_config(config).context("opening the terminal")?;
        new.set_helper(Some(Completion));
        let _ = move_old_history();
        STALE.store(true, Ordering::Relaxed);
        new.bind_sequence(
            KeyEvent::ctrl('R'),
            EventHandler::Conditional(Box::new(PickHistory)),
        );
        new.bind_sequence(
            KeyEvent(KeyCode::Up, Modifiers::NONE),
            EventHandler::Conditional(Box::new(PrefixHistory(SearchDirection::Reverse))),
        );
        new.bind_sequence(
            KeyEvent(KeyCode::Down, Modifiers::NONE),
            EventHandler::Conditional(Box::new(PrefixHistory(SearchDirection::Forward))),
        );
        new.bind_sequence(
            KeyEvent::ctrl('L'),
            EventHandler::Conditional(Box::new(ClearScreen)),
        );
        new.bind_sequence(
            KeyEvent::ctrl('D'),
            EventHandler::Conditional(Box::new(CloseSession)),
        );
        new.bind_sequence(
            KeyEvent::new(' ', Modifiers::NONE),
            EventHandler::Conditional(Box::new(voice::HoldToTalk)),
        );
        *editor = Some(new);
    }
    if let Some(editor) = editor
        .as_mut()
        .filter(|_| STALE.swap(false, Ordering::Relaxed))
    {
        fill_history(editor);
    }
    BROWSING.store(false, Ordering::Relaxed);
    let prefill = PREFILL.lock().unwrap_or_else(|e| e.into_inner()).take();
    let read = |e: &mut Editor<Completion, DefaultHistory>| match &prefill {
        Some(line) => e.readline_with_initial(prompt, (line, "")),
        None => e.readline(prompt),
    };
    match editor.as_mut().map(read) {
        Some(Ok(line)) => match voice::SAID.lock().unwrap_or_else(|e| e.into_inner()).take() {
            // Shown where it would have been typed, the line above.
            Some(said) => {
                let prompt = prompt.rsplit('\n').next().unwrap_or(prompt);
                println!("\x1b[1A\r\x1b[2K{prompt}{said}");
                Ok(Some(said))
            }
            None => Ok(Some(line)),
        },
        Some(Err(ReadlineError::Eof)) => Ok(None),
        // Ctrl-D: the session closes once the model, if it works, is stopped.
        Some(Err(ReadlineError::Interrupted))
            if QUIT.load(Ordering::Relaxed) && !BUSY.load(Ordering::Relaxed) =>
        {
            Ok(None)
        }
        Some(Err(ReadlineError::Interrupted)) if BUSY.load(Ordering::Relaxed) => {
            Err(Stopped.into())
        }
        Some(Err(ReadlineError::Interrupted)) => {
            stop_jobs();
            std::process::exit(130);
        }
        Some(Err(err)) => Err(err).context("reading stdin"),
        None => Ok(None),
    }
}

/// How `uz agent model` shows `choice`: its id, with the provider beside it.
pub(crate) fn label(_pool: &[Choice], choice: &Choice) -> String {
    format!("{} ({})", choice.model, providers::label(&choice.provider))
}

/// The model `uz agent model <name> [provider]` means: its number in `pool`, the one
/// listed there whose id has `name` in it, or `name` itself when it is an id
/// (it has a `/`, or a provider is named); an alias of `prefer`'s as the
/// model it means. A model more than one provider
/// serves is taken on the provider named, else as `prefer` ranks them, with
/// `session` the session's provider (see [`Prefer::best`]). An id that
/// isn't listed is taken on `session`.
pub(crate) fn choice_named(
    pool: &[Choice],
    name: &str,
    prefer: &Prefer,
    session: &str,
) -> Option<Choice> {
    // `opus copilot` and `opus (Copilot)`, as the list shows it, both name one,
    // quoted or not.
    let name = name.trim().trim_matches(|c| c == '"' || c == '\'');
    let mut words: Vec<&str> = name.split_whitespace().collect();
    let only: Option<String> = match words[..] {
        [_, .., last] => {
            let last = last.trim_matches(|c| c == '(' || c == ')');
            pool.iter()
                .map(|c| c.provider.as_str())
                .find(|p| p.eq_ignore_ascii_case(last) || providers::label(p) == last)
                .map(String::from)
        }
        _ => None,
    };
    if only.is_some() {
        words.pop();
    }
    // `opus` may mean `claude-opus-5.5`: the aliases first.
    let name = prefer.resolve(&words.join(" "));
    if let Ok(n) = name.parse::<usize>() {
        return pool.get(n.checked_sub(1)?).cloned();
    }
    let lower = name.to_lowercase();
    let listed: Vec<&Choice> = pool
        .iter()
        .filter(|c| only.as_ref().is_none_or(|p| c.provider == *p))
        .collect();
    let found: Vec<&Choice> = listed
        .iter()
        .copied()
        // `claude-opus-5.5` is also Copilot's `claude-opus-5-5`.
        .filter(|c| {
            c.model.to_lowercase().contains(&lower)
                || (!lower.contains('/') && common_name(&c.model).contains(&common_name(&lower)))
        })
        .collect();
    // One model on several providers is still one model.
    let best = |of: Vec<&Choice>| prefer.best(of, session);
    let names: BTreeSet<String> = found.iter().map(|c| common_name(&c.model)).collect();
    if names.len() == 1 {
        return best(found);
    }
    // `opus` and `claude-opus` are the newest Claude Opus anyone serves.
    if let Some(newest) = newest(&found, &lower).and_then(best) {
        return Some(newest);
    }
    // `opus` is the picked Opus, not every Opus OpenRouter has ever served.
    let picked: Vec<&Choice> = found.iter().copied().filter(|c| !c.extra).collect();
    if picked.len() < found.len()
        && picked
            .iter()
            .map(|c| common_name(&c.model))
            .collect::<BTreeSet<_>>()
            .len()
            == 1
    {
        return best(picked);
    }
    if name.contains('/') || (only.is_some() && found.is_empty() && !name.is_empty()) {
        return Some(Choice::new(only.as_deref().unwrap_or(session), &name));
    }
    // `glm` is GLM Flash and GLM 5.3: the exact name after the vendor wins.
    best(
        found
            .into_iter()
            .filter(|c| common_name(&c.model) == common_name(&lower))
            .collect(),
    )
}

/// A model's family and version: `anthropic/claude-opus-5.5` and Copilot's
/// `claude-opus-5-5` are `claude-opus` 5.5, `claude-opus-4-20250514` is
/// `claude-opus` 4 (a date is no version), and `glm-5.3-flash` has none:
/// only a version at the end counts.
fn family(model: &str) -> (String, Vec<u64>) {
    let common = common_name(model);
    let version = |v: &str| {
        !v.is_empty()
            && v.split('.')
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    };
    match common.rsplit_once('-') {
        Some((family, v)) if !family.is_empty() && version(v) => {
            let numbers = v
                .split('.')
                .filter(|p| p.len() < 6)
                .filter_map(|p| p.parse().ok())
                .collect();
            (family.to_string(), numbers)
        }
        _ => (common, Vec::new()),
    }
}

/// The newest of `found` when `query` names a family, not a version:
/// `glm` is the family `glm`, else `opus` the one family with versions that
/// ends in it, `claude-opus`. Every provider's newest, for
/// [`Prefer::best`] to pick one of; `None` when `query` has a version or
/// names no one family.
fn newest<'c>(found: &[&'c Choice], query: &str) -> Option<Vec<&'c Choice>> {
    let (query, version) = family(query);
    if !version.is_empty() {
        return None;
    }
    let of = |pick: &dyn Fn(&str) -> bool| -> Vec<&'c Choice> {
        found
            .iter()
            .copied()
            .filter(|c| pick(&family(&c.model).0))
            .collect()
    };
    let mut of_family = of(&|f| f == query);
    if of_family.is_empty() {
        let near: BTreeSet<String> = found
            .iter()
            .map(|c| family(&c.model))
            .filter(|(f, v)| {
                // Not a family it starts: `gemini-` is many families.
                !v.is_empty() && f.ends_with(&format!("-{query}"))
            })
            .map(|(f, _)| f)
            .collect();
        if near.len() != 1 {
            return None;
        }
        let only = near.into_iter().next()?;
        of_family = of(&|f| f == only);
    }
    let top = of_family.iter().map(|c| family(&c.model).1).max()?;
    Some(
        of_family
            .into_iter()
            .filter(|c| family(&c.model).1 == top)
            .collect(),
    )
}

/// What the user means by a model's name and which provider it is taken
/// from when more than one serves it: `model_aliases:` says what a name
/// means, `model_providers:` pins a model to one provider, `provider_order:`
/// ranks them; see [`crate::providers`].
#[derive(Clone, Debug, Default)]
pub(crate) struct Prefer {
    /// The providers to take a model from, first first.
    pub(crate) order: Vec<String>,
    /// A model, by any name or alias, and the one provider it is taken from.
    pub(crate) pins: Vec<(String, String)>,
    /// A name and the model, or another alias, it means.
    pub(crate) aliases: Vec<(String, String)>,
}

/// The most aliases one name goes through, so a loop ends.
const ALIAS_DEPTH: usize = 16;

impl Prefer {
    /// From `--provider-order` (`UZ_PROVIDER_ORDER`) and `agent.yaml`.
    pub(crate) fn load() -> Prefer {
        let settings = providers::settings();
        Prefer {
            aliases: settings.model_aliases.clone(),
            ..Prefer::new(
                providers::provider_order(),
                settings.model_providers.clone(),
            )
        }
    }

    pub(crate) fn new(order: Vec<String>, pins: Vec<(String, String)>) -> Prefer {
        Prefer {
            order,
            pins,
            aliases: Vec::new(),
        }
    }

    /// The names `name` goes through, itself first: `opus`, `claude-opus`,
    /// `claude-opus-5.5`. A loop ends at the name before it comes back.
    fn chain(&self, name: &str) -> Vec<String> {
        let mut names = vec![name.trim().to_string()];
        while names.len() <= ALIAS_DEPTH {
            let last = names.last().map(String::as_str).unwrap_or_default();
            let Some((_, to)) = self
                .aliases
                .iter()
                .find(|(f, _)| f.eq_ignore_ascii_case(last))
            else {
                break;
            };
            if names.iter().any(|n| n.eq_ignore_ascii_case(to)) {
                break;
            }
            names.push(to.trim().to_string());
        }
        names
    }

    /// What `name` means, its aliases followed: `opus` is `claude-opus-5.5`.
    pub(crate) fn resolve(&self, name: &str) -> String {
        self.chain(name).pop().unwrap_or_default()
    }

    /// The provider `model` is pinned to, by any of its names or aliases.
    fn pinned(&self, model: &str) -> Option<&str> {
        let name = common_name(model);
        self.pins
            .iter()
            .find(|(m, _)| common_name(&self.resolve(m)) == name)
            .map(|(_, p)| p.as_str())
    }

    /// How far down `provider` comes: the ones in the order by their place
    /// in it, then the session's, then the rest.
    pub(crate) fn rank(&self, provider: &str, session: &str) -> usize {
        self.order
            .iter()
            .position(|o| o.eq_ignore_ascii_case(provider))
            .unwrap_or(if provider.eq_ignore_ascii_case(session) {
                self.order.len()
            } else {
                self.order.len() + 1
            })
    }

    /// `of` without the models taken from another provider than the one
    /// they are pinned to, when that one has them too.
    pub(crate) fn keep_pinned<'c>(&self, of: Vec<&'c Choice>) -> Vec<&'c Choice> {
        let on = |provider: &str, model: &str| {
            of.iter().any(|o| {
                o.provider.eq_ignore_ascii_case(provider)
                    && common_name(&o.model) == common_name(model)
            })
        };
        of.iter()
            .copied()
            .filter(|c| match self.pinned(&c.model) {
                Some(p) if !c.provider.eq_ignore_ascii_case(p) => !on(p, &c.model),
                _ => true,
            })
            .collect()
    }

    /// The one of `of`, one model on several providers, to take: on the
    /// provider it is pinned to, else the first by [`Prefer::rank`], else
    /// the first in `of`.
    pub(crate) fn best(&self, of: Vec<&Choice>, session: &str) -> Option<Choice> {
        self.keep_pinned(of)
            .into_iter()
            .min_by_key(|c| self.rank(&c.provider, session))
            .cloned()
    }

    /// What in the order, the pins and the aliases can't be followed: a
    /// provider that isn't in the file (`known`), a pinned model its
    /// provider doesn't list, an alias that loops or means no model listed.
    pub(crate) fn problems(&self, known: &[String], pool: &[Choice]) -> Vec<String> {
        let path = providers::path();
        let known = |p: &str| known.iter().any(|k| k.eq_ignore_ascii_case(p));
        let mut lines: Vec<String> = self
            .order
            .iter()
            .filter(|p| !known(p))
            .map(|p| {
                format!(
                    "provider_order: {p} is not under providers: in {}",
                    path.display()
                )
            })
            .collect();
        for (model, provider) in &self.pins {
            let model = self.resolve(model);
            if !known(provider) {
                lines.push(format!(
                    "model_providers: {model} is on {provider}, which is not under providers: in {}",
                    path.display()
                ));
            } else if !pool.iter().any(|c| {
                c.provider.eq_ignore_ascii_case(provider)
                    && common_name(&c.model) == common_name(&model)
            }) {
                lines.push(format!(
                    "model_providers: {provider} has no {model} (or no key), so it comes \
                     from the provider_order instead"
                ));
            }
        }
        for (name, _) in &self.aliases {
            let chain = self.chain(name);
            let last = chain.last().map(String::as_str).unwrap_or_default();
            let looped = self
                .aliases
                .iter()
                .any(|(f, _)| f.eq_ignore_ascii_case(last));
            if looped {
                lines.push(format!("model_aliases: {} loops", chain.join(" → ")));
            } else if choice_named(pool, last, self, "").is_none() {
                lines.push(format!(
                    "model_aliases: {name} means {last}, which no provider with a key lists"
                ));
            }
        }
        lines
    }
}

/// The text of a message, be it a plain string or what OpenRouter sends as
/// parts.
fn content(message: &Value) -> Option<&str> {
    match &message["content"] {
        Value::String(text) => Some(text),
        Value::Array(parts) => parts
            .iter()
            .find_map(|p| p["text"].as_str())
            .or_else(|| parts.first().and_then(|p| p["content"].as_str())),
        _ => None,
    }
}

/// Where the model lists are kept between runs, so starting `uz` does not
/// wait on the providers: `$XDG_CACHE_HOME/uzcode/models.json`, else
/// `~/.cache/uzcode/models.json`. `uz agent model-update` fetches them again.
fn cache_path() -> Option<PathBuf> {
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))?;
    Some(cache.join("uzcode/models.json"))
}

/// What the cache keeps under `key`, if it is there.
fn cache_get(key: &str) -> Option<Value> {
    let text = std::fs::read_to_string(cache_path()?).ok()?;
    let mut cache: Value = serde_json::from_str(&text).ok()?;
    match cache[key].take() {
        Value::Null => None,
        value => Some(value),
    }
}

/// How old a model list in the cache may get before it is fetched again,
/// so a new model shows up, and `opus` finds the newest Opus, within a day.
const MODELS_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// The seconds since the epoch.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// The cache keeps `key` fetched less than [`MODELS_MAX_AGE`] ago: when it
/// was is kept beside it, under `key@`. One kept before that was is stale.
fn cache_fresh(key: &str) -> bool {
    cache_get(&format!("{key}@"))
        .and_then(|at| at.as_u64())
        .is_some_and(|at| now_secs().saturating_sub(at) < MODELS_MAX_AGE.as_secs())
}

/// Keeps `value` in the cache under `key`, next to the rest, and when, under
/// `key@`. A cache that can't be written is no loss: the next run fetches
/// again.
fn cache_set(key: &str, value: Value) {
    let Some(path) = cache_path() else { return };
    let mut cache = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    cache[key] = value;
    cache[format!("{key}@")] = json!(now_secs());
    let write = || -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, cache.to_string())?;
        std::fs::rename(&tmp, &path)
    };
    if let Err(err) = write() {
        note!("can't write {}: {err}", path.display());
    }
}

/// OpenRouter's model list as the session holds it.
static OPENROUTER_LIST: Mutex<Option<Arc<Vec<Value>>>> = Mutex::new(None);

/// The models' context windows, read off OpenRouter's list: from
/// the cache if it has one fetched in the last day, else fetched and
/// cached; when that fails, the stale one. `model_info` takes the
/// field of the `model` whose `id` or `canonical_slug` matches, if it is in
/// the list.
async fn models() -> Result<Arc<Vec<Value>>> {
    if let Some(list) = OPENROUTER_LIST.lock().unwrap().clone() {
        return Ok(list);
    }
    let cached = cache_get("openrouter").and_then(|v| match v {
        Value::Array(list) if !list.is_empty() => Some(list),
        _ => None,
    });
    let keep = |list: Vec<Value>| {
        let list = Arc::new(list);
        *OPENROUTER_LIST.lock().unwrap() = Some(list.clone());
        list
    };
    match cached {
        Some(list) if cache_fresh("openrouter") => Ok(keep(list)),
        Some(list) => match refresh_models().await {
            Ok(fresh) => Ok(fresh),
            Err(err) => {
                note!("OpenRouter's models: {err:#}; taking the list from before");
                Ok(keep(list))
            }
        },
        None => refresh_models().await,
    }
}

/// Fetches OpenRouter's list again, and keeps it in the session and the
/// cache. When the fetch fails, what was there stays.
async fn refresh_models() -> Result<Arc<Vec<Value>>> {
    let list: Value = client()
        .get("https://openrouter.ai/api/v1/models")
        .timeout(Duration::from_secs(20))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
        .context("reading OpenRouter's model list")?;
    // Only what the session reads of each, to keep the cache small.
    let models: Vec<Value> = list["data"]
        .as_array()
        .ok_or_else(|| anyhow!("OpenRouter's model list came without models"))?
        .iter()
        .map(|m| {
            json!({
                "id": m["id"],
                "canonical_slug": m["canonical_slug"],
                "context_length": m["context_length"],
                "architecture": {"output_modalities": m["architecture"]["output_modalities"]},
            })
        })
        .collect();
    cache_set("openrouter", Value::Array(models.clone()));
    let models = Arc::new(models);
    *OPENROUTER_LIST.lock().unwrap() = Some(models.clone());
    Ok(models)
}

/// The id of an entry of OpenRouter's list when the model answers in text
/// (image and embedding models can't run a chat).
fn chat_model_id(entry: &Value) -> Option<&str> {
    let id = entry["id"].as_str()?;
    let text = match entry["architecture"]["output_modalities"].as_array() {
        Some(out) => out.iter().any(|m| m == "text"),
        None => true,
    };
    text.then_some(id)
}

/// The `model`'s context window, off the list OpenRouter serves; None when
/// the model isn't there.
async fn model_info(model: &str) -> Result<Option<Option<u64>>> {
    let models = models().await?;
    let Some(entry) = models
        .iter()
        .find(|m| m["id"] == model || m["canonical_slug"] == model)
        // Copilot's ids have no vendor: `claude-opus-5.5` is Anthropic's.
        .or_else(|| {
            (!model.contains('/')).then(|| {
                models
                    .iter()
                    .find(|m| m["id"].as_str().map(common_name) == Some(common_name(model)))
            })?
        })
    else {
        return Ok(None);
    };
    Ok(Some(entry["context_length"].as_u64()))
}

/// An environment variable, if it is set to something.
fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// The engine's results for `query`; DuckDuckGo's when it is the engine or
/// the other fails, read off its HTML page: no key needed, up to 10 results,
/// the first page.
async fn web_search(engine: &Engine, query: &str, count: u64) -> Result<String> {
    note!("search {query}");
    let searched = match engine {
        Engine::Parallel(key) => Some(("Parallel", parallel_search(query, count, key).await)),
        Engine::Exa(key) => Some(("Exa", exa_search(query, count, key).await)),
        Engine::DuckDuckGo => None,
    };
    let note = match searched {
        Some((_, Ok(results))) => return Ok(results),
        Some((name, Err(err))) => format!("[{name} failed, {err:#}; searched DuckDuckGo]\n\n"),
        None => String::new(),
    };
    let response = client()
        .get(DUCKDUCKGO)
        .header("User-Agent", "Mozilla/5.0")
        .query(&[("q", query)])
        .timeout(WEB_TIMEOUT)
        .send()
        .await
        .context("calling DuckDuckGo")?;
    let status = response.status();
    let page = response.text().await.context("reading DuckDuckGo's page")?;
    // A busy IP gets a challenge page instead of results, with a 202.
    if page.contains("anomaly-modal") {
        bail!("DuckDuckGo is limiting this IP for now; try again in a few minutes");
    }
    if status != reqwest::StatusCode::OK {
        bail!("DuckDuckGo: {status}");
    }
    Ok(note + &search_results(&page, count as usize))
}

/// Exa's results for `query`, each with its most relevant sentences.
async fn exa_search(query: &str, count: u64, key: &str) -> Result<String> {
    let response = client()
        .post(EXA)
        .header("x-api-key", key)
        .json(&json!({
            "query": query,
            "numResults": count,
            "contents": {"highlights": {"numSentences": 3, "highlightsPerUrl": 1}},
        }))
        .timeout(WEB_TIMEOUT)
        .send()
        .await
        .context("calling Exa")?;
    let status = response.status();
    let value: Value = response.json().await.context("reading Exa's reply")?;
    if !status.is_success() {
        let msg = value["error"].as_str().unwrap_or("no message");
        bail!("Exa: {status}: {msg}");
    }
    Ok(api_results(&value, "highlights"))
}

/// Parallel's results for `query`, each with excerpts picked for it.
async fn parallel_search(query: &str, count: u64, key: &str) -> Result<String> {
    let response = client()
        .post(PARALLEL)
        .header("x-api-key", key)
        .header("parallel-beta", "search-extract-2025-10-10")
        .json(&json!({
            "objective": query,
            "search_queries": [query],
            "max_results": count,
            "excerpts": {"max_chars_per_result": 1500},
        }))
        .timeout(WEB_TIMEOUT)
        .send()
        .await
        .context("calling Parallel")?;
    let status = response.status();
    let value: Value = response.json().await.context("reading Parallel's reply")?;
    if !status.is_success() {
        let msg = value["error"]["message"]
            .as_str()
            .or_else(|| value["error"].as_str())
            .unwrap_or("no message");
        bail!("Parallel: {status}: {msg}");
    }
    Ok(api_results(&value, "excerpts"))
}

/// Exa's or Parallel's results as text, the same shape as DuckDuckGo's: the
/// snippet is the strings in each result's `snippets` list.
fn api_results(value: &Value, snippets: &str) -> String {
    let results: Vec<String> = value["results"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|result| {
            let url = result["url"].as_str()?;
            let title = result["title"].as_str().unwrap_or(url);
            let snippet = result[snippets]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ");
            let snippet = snippet.split_whitespace().collect::<Vec<_>>().join(" ");
            Some(format!("{title}\n{url}\n{snippet}"))
        })
        .collect();
    if results.is_empty() {
        return "no results".to_string();
    }
    results.join("\n\n")
}

/// The results on DuckDuckGo's HTML page as text, ads left out.
fn search_results(page: &str, count: usize) -> String {
    let results: Vec<String> = page
        .split(r#"class="result__a""#)
        .skip(1)
        .filter_map(|result| {
            let href = between(result, r#"href=""#, "\"")?;
            let url = result_url(href)?;
            let title = between(result, ">", "</a>")?;
            let snippet = between(result, r#"class="result__snippet""#, "</a>")
                .and_then(|s| s.split_once('>'))
                .map_or("", |(_, s)| s);
            Some(format!(
                "{}\n{url}\n{}",
                html_text(title),
                html_text(snippet)
            ))
        })
        .take(count)
        .collect();
    if results.is_empty() {
        return "no results".to_string();
    }
    results.join("\n\n")
}

/// The text between the first `start` and the `end` after it.
fn between<'a>(s: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let (_, rest) = s.split_once(start)?;
    rest.split_once(end).map(|(inner, _)| inner)
}

/// Where a result's link goes: DuckDuckGo sends it through `/l/?uddg=`; ads
/// go through `y.js` and are left out.
fn result_url(href: &str) -> Option<String> {
    let href = href.replace("&amp;", "&");
    let url = reqwest::Url::parse(&href)
        .or_else(|_| reqwest::Url::parse(&format!("https:{href}")))
        .ok()?;
    if url.path().ends_with("y.js") {
        return None;
    }
    match url.query_pairs().find(|(k, _)| k == "uddg") {
        Some((_, target)) => Some(target.into_owned()),
        None => Some(url.to_string()),
    }
}

/// An HTML fragment as plain text: tags gone, entities decoded.
fn html_text(html: &str) -> String {
    html2text::config::plain_no_decorate()
        .string_from_read(html.as_bytes(), usize::MAX)
        .unwrap_or_else(|_| html.to_string())
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The page as markdown from Cloudflare's headless browser when `fetch:
/// cloudflare:` in `agent.yaml` has an account and a token, else fetched and turned into
/// text here, without running its JavaScript.
async fn fetch_url(url: &str) -> Result<String> {
    note!("fetch {url}");
    if !url.starts_with("http://") && !url.starts_with("https://") {
        bail!("only http and https URLs can be fetched");
    }
    let mut note = String::new();
    let settings = providers::settings();
    if let (Some(account), Some(token)) = (
        settings.cloudflare_account.as_deref(),
        settings.cloudflare_token.as_deref(),
    ) {
        match render(url, account, token).await {
            Ok(markdown) => return Ok(markdown),
            Err(err) => note = format!("[not rendered, {err:#}; fetched without JavaScript]\n\n"),
        }
    }
    let response = client()
        .get(url)
        .header("User-Agent", "Mozilla/5.0 (compatible; uz)")
        .timeout(WEB_TIMEOUT)
        .send()
        .await
        .context("fetching the page")?;
    let status = response.status();
    let html = response
        .headers()
        .get("content-type")
        .and_then(|t| t.to_str().ok())
        .is_none_or(|t| t.contains("html"));
    let body = response.bytes().await.context("reading the page")?;
    if !status.is_success() {
        note.push_str(&format!("[HTTP {status}]\n\n"));
    }
    let text = if html {
        html2text::from_read(&body[..], 100).context("reading the page's HTML")?
    } else {
        String::from_utf8_lossy(&body).into_owned()
    };
    Ok(note + &text)
}

/// Cloudflare Browser Rendering's markdown of the page.
async fn render(url: &str, account: &str, token: &str) -> Result<String> {
    let response = client()
        .post(format!(
            "https://api.cloudflare.com/client/v4/accounts/{account}/browser-rendering/markdown"
        ))
        .bearer_auth(token)
        .json(&json!({"url": url}))
        .timeout(WEB_TIMEOUT)
        .send()
        .await
        .context("calling Cloudflare")?;
    let status = response.status();
    let value: Value = response
        .json()
        .await
        .context("reading Cloudflare's reply")?;
    match value["result"].as_str() {
        Some(markdown) if value["success"] == true => Ok(markdown.to_string()),
        _ => {
            let msg = value["errors"][0]["message"]
                .as_str()
                .unwrap_or("no message");
            bail!("Cloudflare: {status}: {msg}")
        }
    }
}

/// The git repositories under `prefix` (`~/src` when empty), each relative to
/// it, sorted. A repository is not looked into, so its submodules and vendored
/// checkouts are not listed apart.
fn src(prefix: &str) -> Result<String> {
    let home = || std::env::var_os("HOME").map(PathBuf::from);
    let prefix = match prefix.trim() {
        "" => home().context("HOME is not set")?.join("src"),
        "~" => home().context("HOME is not set")?,
        p => match p.strip_prefix("~/") {
            Some(rest) => home().context("HOME is not set")?.join(rest),
            None => PathBuf::from(p),
        },
    };
    note!("src {}", prefix.display());
    let prefix = prefix
        .canonicalize()
        .with_context(|| format!("reading {}", prefix.display()))?;
    let mut repos = Vec::new();
    let mut dirs = vec![prefix.clone()];
    while let Some(dir) = dirs.pop() {
        if dir.join(".git").exists() {
            repos.push(match dir.strip_prefix(&prefix) {
                Ok(p) if p.as_os_str().is_empty() => ".".to_string(),
                Ok(p) => p.display().to_string(),
                Err(_) => dir.display().to_string(),
            });
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        // Symlinks are not followed, so a link back up can't loop.
        dirs.extend(
            entries
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.path()),
        );
    }
    repos.sort();
    if repos.is_empty() {
        return Ok(format!("no git repositories under {}", prefix.display()));
    }
    Ok(format!("under {}:\n{}", prefix.display(), repos.join("\n")))
}

fn truncate(mut output: String) -> String {
    if output.len() > MAX_OUTPUT {
        let mut end = MAX_OUTPUT;
        while !output.is_char_boundary(end) {
            end -= 1;
        }
        output.truncate(end);
        output.push_str("\n[output cut]");
    }
    output
}

// ------------------------------------------------------- uz agent model ----

/// Saves `choice` as `provider:` and `model:` in `agent.yaml`, the model new
/// `uz` sessions start on, and returns the file's path. `UZ_PROVIDER` and
/// `UZ_MODEL` still win over it where they are set.
fn save_model_choice(choice: &Choice) -> Result<PathBuf> {
    let path = providers::save_choice(&choice.provider, &choice.model)?;
    if env("UZ_MODEL").is_some() || env("UZ_PROVIDER").is_some() {
        note!("UZ_MODEL or UZ_PROVIDER is set in this environment and wins over it; unset them");
    }
    Ok(path)
}

/// `uz agent model` in a shell, when a session is not there to take it:
/// with no model named it lists the models of every provider with a key,
/// marking the one a new `uz` starts on; with one named (`uz agent model
/// opus claude`) it makes that the one new sessions start on, saved as
/// `provider:` and `model:` in `agent.yaml`. Typed at the
/// prompt of a running session the same words switch that session too; the
/// other sessions running keep theirs.
pub(crate) async fn agent_model(args: &[OsString]) -> Result<()> {
    let args: Vec<String> = args
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("usage: uz agent model [<number|name|id> [provider]]");
        println!("       uz agent model --sub [fast|balanced|strong|same|default|<name>]");
        println!("       uz agent model --sub KIND=MODEL [KIND=MODEL ...]\n");
        println!("With no model named: the models of every provider with a key, the");
        println!("current one marked, as typing `uz agent model` in the chat lists them.");
        println!("With one named: makes it the model new `uz` sessions start on, saved");
        println!(
            "as provider: and model: in {}. The name is a number from the list, part of",
            providers::path().display()
        );
        println!("a listed id or any id of the provider. A session already running keeps");
        println!("its model: type `uz agent model` at that session's prompt to switch it.");
        println!("With --sub: the model the subagents run on instead, saved as");
        println!("subagent_model:. fast, balanced and strong are taken on the first");
        println!("provider that has one: by provider_order:, then the session's, then the");
        println!("rest; same is the session's own model; default is each kind's own (fast");
        println!("to explore and run, balanced to research, edit and try). UZ_SUBAGENT_MODEL (or");
        println!("--subagent-model) wins over it.");
        println!(
            "With --sub KIND=MODEL: one kind's own (explore, research, run, edit or try), over"
        );
        println!("the one for all, saved under subagent_models:; KIND=default takes it out.");
        println!("UZ_SUBAGENT_MODEL_<KIND> (or --subagent-model-<kind>) wins over it.");
        println!("A model more than one provider serves comes from the provider named after");
        println!("it, else the one model_providers: names for it, else the first of");
        println!("provider_order: that has it, else the session's. In the same file:");
        println!("  provider_order: [claude, copilot, openrouter]");
        println!("  model_providers: {{claude-opus-5.5: copilot}}");
        println!("UZ_PROVIDER_ORDER=claude,openrouter (or --provider-order) wins over the order.");
        println!("model_aliases: says what a name means wherever a model is named, an alias");
        println!("may name another: {{opus: claude-opus, claude-opus: claude-opus-5.5}}.");
        return Ok(());
    }
    let providers = providers::usable();
    let Some(start) = start_provider(&providers) else {
        bail!("{}", no_provider());
    };
    let pool = pool(&providers, false).await;
    let prefer = Prefer::load();
    let current = Choice::new(&start.name, &start_model(start, &pool, &prefer));
    let name = args.join(" ");
    if let Some(sub) = sub_model_arg(&name) {
        let search = Engine::DuckDuckGo;
        let saved = providers::settings()
            .subagent_model
            .clone()
            .unwrap_or_default();
        let kinds = start_sub_models();
        let changed: Vec<(String, String)>;
        let mut parent = sub::Parent {
            providers: &providers,
            pool: &pool,
            prefer: &prefer,
            choice: current.clone(),
            cache_key: "",
            search: &search,
            sub_model: &saved,
            sub_models: &kinds,
            allow_all: false,
        };
        if sub.is_empty() {
            println!("· subagents: {}", sub::plan(&parent));
            return Ok(());
        }
        if let Some(pairs) = kind_args(sub)? {
            let set = checked_kind_models(&parent, &pairs)?;
            let said = {
                let mut updated = kinds.clone();
                let said = save_kind_models(&mut updated, &set);
                changed = updated;
                said
            };
            parent.sub_models = &changed;
            println!("· subagents: {}{said}", sub::plan(&parent));
            return Ok(());
        }
        let value = match sub.eq_ignore_ascii_case("default") {
            true => None,
            false => Some(sub::named_model(&parent, sub)?),
        };
        let path = providers::save_subagent_model(value.as_deref())?;
        let value = value.unwrap_or_default();
        parent.sub_model = &value;
        println!(
            "· subagents: {}, saved in {} for new `uz` sessions",
            sub::plan(&parent),
            path.display()
        );
        return Ok(());
    }
    if name.is_empty() {
        for (i, choice) in pool.iter().enumerate() {
            let mark = if *choice == current { "*" } else { " " };
            println!("{mark} {} {}", i + 1, label(&pool, choice));
        }
        return Ok(());
    }
    let choice = choice_named(&pool, &name, &prefer, &start.name)
        .ok_or_else(|| anyhow!("no model {name}; `uz agent model` lists them"))?;
    if named(&providers, &choice.provider).is_none() {
        bail!(
            "{} has no key for {} in {}, so it is off",
            choice.provider,
            providers::label(&choice.provider),
            providers::path().display()
        );
    }
    let path = save_model_choice(&choice)?;
    println!(
        "· {} on {}, saved in {} for new `uz` sessions",
        choice.model,
        providers::label(&choice.provider),
        path.display()
    );
    Ok(())
}

/// `uz agent model-update` in a shell: fetches every provider's model list
/// again and keeps it in the cache, what `uz agent model-update` typed at a
/// session's prompt does for that session.
pub(crate) async fn agent_model_update() -> Result<()> {
    let providers = providers::usable();
    if providers.is_empty() {
        bail!("{}", no_provider());
    }
    eprintln!("· fetching the model lists");
    let pool = pool(&providers, true).await;
    eprintln!("· {} models", pool.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn src_lists_repositories_but_not_inside_them() {
        let root = std::env::temp_dir().join(format!("uz-src-{}", std::process::id()));
        for dir in [
            "a/one/.git",
            "a/one/vendor/two/.git",
            "b/three/.git",
            "c/empty",
        ] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        let listed = src(root.to_str().unwrap()).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        let lines: Vec<&str> = listed.lines().skip(1).collect();
        assert_eq!(lines, ["a/one", "b/three"]);
    }

    #[test]
    fn reads_a_file_in_numbered_pieces() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f.txt");
        std::fs::write(&file, "a\nb\nc\nd\n").unwrap();
        let path = file.to_str().unwrap();
        assert_eq!(
            read_file(path, None, None).unwrap(),
            "     1\ta\n     2\tb\n     3\tc\n     4\td\n"
        );
        let piece = read_file(path, Some(2), Some(2)).unwrap();
        assert!(piece.starts_with("     2\tb\n     3\tc\n"));
        assert!(piece.contains("[1 more lines; read from offset 4]"));
    }

    #[test]
    fn instructions_follow_the_repository_and_where_they_sit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let put = |path: &str| {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, format!("rules of {path}")).unwrap();
            file
        };
        let outer = put("AGENTS.md");
        std::fs::create_dir(root.join(".git")).unwrap();
        let daemon = put("lib/daemon/AGENTS.md");
        let nested = put("third_party/vim/AGENTS.md");
        std::fs::create_dir_all(root.join("third_party/vim/.git")).unwrap();
        let deep = root.join("lib/daemon/src");
        std::fs::create_dir_all(&deep).unwrap();
        // From the root of the repository down, outermost first.
        assert_eq!(instruction_files(&deep), [outer.clone(), daemon.clone()]);
        assert_eq!(instruction_files(&root), std::slice::from_ref(&outer));
        // A repository inside another has its own rules only.
        assert_eq!(instruction_files(&root.join("third_party/vim")), [nested]);
        let block = instructions_block(&[outer, daemon.clone()]);
        assert!(block.contains("rules of lib/daemon/AGENTS.md"));
        assert!(block.contains(&format!(
            "applies to {}",
            daemon.parent().unwrap().display()
        )));
        assert_eq!(instructions_block(&[]), "");
    }

    #[test]
    fn instructions_outside_a_repository_are_only_the_directorys_own() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("AGENTS.md"), "stray").unwrap();
        let sub = root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(instruction_files(&sub), Vec::<PathBuf>::new());
        assert_eq!(instruction_files(&root), [root.join("AGENTS.md")]);
    }

    #[test]
    fn a_tool_working_in_a_subdirectory_brings_its_instructions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join("lib/x")).unwrap();
        std::fs::write(root.join("AGENTS.md"), "top").unwrap();
        std::fs::write(root.join("lib/x/AGENTS.md"), "about x").unwrap();
        let mut s = session();
        s.messages.push(json!({"role": "system", "content": ""}));
        s.learn(&root);
        assert_eq!(s.instructed.len(), 1);
        let call = json!({"function": {"name": "read_file", "arguments":
            json!({"path": root.join("lib/x/new.rs")}).to_string()}});
        let out = s.touched(&call, "text".into());
        assert!(out.contains("lib/x/AGENTS.md") && out.contains("about x"));
        assert_eq!(s.instructed.len(), 2);
        // The cached system prompt stays as it was until a compaction.
        assert_eq!(s.messages[0]["content"], "");
        // Said once.
        assert_eq!(s.touched(&call, "text".into()), "text");
        s.settle();
        assert!(
            s.messages[0]["content"]
                .as_str()
                .unwrap()
                .contains("about x")
        );
    }

    #[test]
    fn greps_and_globs_skip_what_gitignore_ignores() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        std::fs::write(root.join(".gitignore"), "skip.rs\n").unwrap();
        std::fs::write(root.join("a.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("skip.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("b.md"), "fn main\n").unwrap();
        let path = root.to_str().unwrap();
        let hits = grep("fn main", path, "*.rs", None).unwrap();
        assert!(hits.contains("a.rs:1:") && !hits.contains("skip.rs") && !hits.contains("b.md"));
        assert_eq!(grep("zzz", path, "", None).unwrap(), "no matches\n");
        let files = glob("*.md", path).unwrap();
        assert!(files.contains("b.md") && !files.contains("a.rs"));
    }

    #[test]
    fn prune_cuts_old_tool_output_only() {
        let long = "x".repeat(PRUNED * 3);
        let mut messages: Vec<Value> = vec![json!({"role": "tool", "content": long.clone()})];
        messages.extend((0..KEEP_RECENT).map(|_| json!({"role": "tool", "content": long.clone()})));
        prune_tool_output(&mut messages);
        assert!(messages[0]["content"].as_str().unwrap().len() < PRUNED + 60);
        assert_eq!(messages[1]["content"].as_str().unwrap().len(), long.len());
    }

    #[test]
    fn transcript_shows_text_and_tool_calls() {
        let messages = vec![
            json!({"role": "user", "content": "build it"}),
            json!({"role": "assistant", "content": null, "tool_calls": [
                {"function": {"name": "bash", "arguments": "{\"command\":\"make\"}"}}]}),
        ];
        let text = transcript(&messages);
        assert!(text.contains("[user] build it") && text.contains("[tool call] bash"));
    }

    #[test]
    fn a_streamed_reply_becomes_a_message() {
        let mut reply = Reply::default();
        let chunks = [
            json!({"choices": [{"delta": {"content": "Hel"}}]}),
            json!({"choices": [{"delta": {"content": "lo", "reasoning_details": [
                {"index": 0, "type": "reasoning.text", "text": "th"}]}}]}),
            json!({"choices": [{"delta": {"reasoning_details": [
                {"index": 0, "type": "reasoning.text", "text": "ink", "signature": "s"}],
                "tool_calls": [{"index": 0, "id": "c1", "function": {"name": "bash", "arguments": "{\"co"}}]}}]}),
            json!({"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": "mmand\":\"ls\"}"}}]}}]}),
            json!({"choices": [], "usage": {"prompt_tokens": 7}}),
        ];
        let text: String = chunks.iter().map(|c| reply.add(c).unwrap()).collect();
        assert_eq!(text, "Hello");
        assert_eq!(reply.usage.as_ref().unwrap()["prompt_tokens"], 7);
        let message = reply.message();
        assert_eq!(message["content"], "Hello");
        assert_eq!(message["tool_calls"][0]["id"], "c1");
        assert_eq!(
            message["tool_calls"][0]["function"]["arguments"],
            "{\"command\":\"ls\"}"
        );
        assert_eq!(message["reasoning_details"][0]["text"], "think");
        assert_eq!(message["reasoning_details"][0]["signature"], "s");
        assert!(
            Reply::default()
                .add(&json!({"error": {"message": "no"}}))
                .is_err()
        );
    }

    #[test]
    fn cache_breakpoints_go_on_the_system_prompt_and_last_message() {
        let messages = vec![
            json!({"role": "system", "content": "s"}),
            json!({"role": "user", "content": "u"}),
            json!({"role": "user", "content": "last"}),
        ];
        let marked = cached("anthropic/claude-haiku-5.5", &messages);
        assert_eq!(
            marked[0]["content"][0]["cache_control"]["type"],
            "ephemeral"
        );
        assert_eq!(marked[1]["content"], "u");
        assert_eq!(marked[2]["content"][0]["text"], "last");
        assert_eq!(cached("z-ai/glm-5.3", &messages), messages);
        // Where the request before ended is marked as well.
        let messages = vec![
            json!({"role": "system", "content": "s"}),
            json!({"role": "user", "content": "a"}),
            json!({"role": "user", "content": "b"}),
            json!({"role": "assistant", "content": null, "tool_calls": []}),
            json!({"role": "tool", "content": "c"}),
            json!({"role": "tool", "content": "d"}),
        ];
        let marked = cached("anthropic/claude-haiku-5.5", &messages);
        let mark = |i: usize| marked[i]["content"][0].get("cache_control").is_some();
        assert!(mark(0) && mark(2) && mark(5));
        assert!(!mark(1) && !mark(4));
        // The system prompt's shared part and its session's part are cached
        // apart, so a new session reads the first from the cache.
        let messages = vec![
            json!({"role": "system", "content": format!("shared{}cwd", claude::SESSION)}),
            json!({"role": "user", "content": format!("a{}b", claude::SESSION)}),
        ];
        let marked = cached("anthropic/claude-haiku-5.5", &messages);
        assert_eq!(marked[0]["content"][0]["text"], "shared");
        assert!(
            marked[0]["content"][1]["text"]
                .as_str()
                .unwrap()
                .ends_with("cwd")
        );
        assert!(marked[0]["content"][1].get("cache_control").is_some());
        assert_eq!(marked[1]["content"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn the_system_prompt_starts_with_what_every_session_shares() {
        let a = system_prompt("m1", true, false, &[], &[]);
        let b = system_prompt("m2", false, true, &[], &[]);
        let (sa, sb) = (claude::split(&a), claude::split(&b));
        assert_eq!(sa.len(), 2);
        assert_eq!(sa[0], sb[0]);
        assert!(sa[1].contains("m1") && !sa[0].contains("m1"));
        // The tab's title is this session's business, not every one's.
        assert!(!sa[0].contains(TITLE));
        assert_eq!(sa[1].contains(TITLE), in_tmux());
    }

    #[test]
    fn truncates_on_a_char_boundary() {
        let long = "é".repeat(MAX_OUTPUT);
        let cut = truncate(long);
        assert!(cut.ends_with("[output cut]"));
        assert!(cut.len() <= MAX_OUTPUT + "\n[output cut]".len());
        assert_eq!(truncate("short".into()), "short");
    }

    #[test]
    fn lists_search_results_as_text() {
        let page = r#"<div class="result">
            <a rel="nofollow" class="result__a" href="//duckduckgo.com/y.js?ad_domain=x.com&amp;u3=1">Ad</a>
            <a class="result__snippet" href="//duckduckgo.com/y.js">Buy</a>
          </div><div class="result">
            <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.rust%2Dlang.org%2F&amp;rut=e4">Rust</a>
            <a class="result__url" href="//duckduckgo.com/l/?uddg=x">rust-lang.org</a>
            <a class="result__snippet" href="//duckduckgo.com/l/?uddg=x">A language empowering <b>everyone</b> &amp; more</a>
          </div><div class="result">
            <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdoc.rust-lang.org%2Fbook%2F">The Book</a>
          </div>"#;
        assert_eq!(
            search_results(page, 10),
            "Rust\nhttps://www.rust-lang.org/\nA language empowering everyone & more\n\n\
             The Book\nhttps://doc.rust-lang.org/book/\n"
        );
        assert_eq!(
            search_results(page, 1),
            "Rust\nhttps://www.rust-lang.org/\nA language empowering everyone & more"
        );
        assert_eq!(search_results("<html></html>", 10), "no results");
    }

    #[test]
    fn lists_api_results_as_text() {
        let reply = json!({"results": [
            {"title": "Rust", "url": "https://rust-lang.org/", "highlights": ["A language\n empowering everyone."]},
            {"url": "https://example.com/"},
        ]});
        assert_eq!(
            api_results(&reply, "highlights"),
            "Rust\nhttps://rust-lang.org/\nA language empowering everyone.\n\n\
             https://example.com/\nhttps://example.com/\n"
        );
        assert_eq!(
            api_results(&json!({"results": []}), "excerpts"),
            "no results"
        );
    }

    #[test]
    fn reads_the_bash_history() {
        assert_eq!(
            timed_lines("ls\n#1700000000\ngit status\n\n# a note\npwd\n"),
            [
                (0, "ls".into()),
                (1700000000, "git status".into()),
                (1700000000, "# a note".into()),
                (1700000000, "pwd".into()),
            ]
        );
    }

    #[test]
    fn merges_bash_and_uz_by_time() {
        let bash = "old\n#100\nls\n#300\ngit push\n";
        let uz = "#200\nmake\n#300\ncargo test\n";
        let prompts = [
            (150, "fix the tests".into()),
            (300, "make it faster".into()),
        ];
        assert_eq!(
            merged_lines(bash, uz, &prompts),
            [
                "old",
                "ls",
                "fix the tests",
                "make",
                "git push",
                "cargo test",
                "make it faster"
            ]
        );
    }

    #[test]
    fn the_old_history_keeps_only_commands() {
        let is_command = |l: &str| l.starts_with("git") || l.starts_with("ls");
        assert_eq!(
            old_commands("#100\ngit status\n#200\nfix the tests\nls\n", is_command),
            "#100\ngit status\n#200\nls\n"
        );
        assert_eq!(
            old_commands("#V2\nls\nmake it\\nfaster\n", is_command),
            "#0\nls\n"
        );
    }

    #[test]
    fn an_old_session_has_its_asked_lines_for_prompts() {
        let mut exported: Exported = serde_json::from_value(json!({
            "uzcode_session": 1, "provider": "p", "model": "m", "effort": "",
            "started": "2026-01-01T00:00:00+00:00",
            "messages": [], "asked": [[0, "hi"]],
        }))
        .unwrap();
        assert_eq!(exported.prompts(), [(1767225600, "hi".to_string())]);
        exported.prompts = vec![(5, "hello".into())];
        assert_eq!(exported.prompts(), [(5, "hello".to_string())]);
    }

    #[test]
    fn reads_the_history_file() {
        assert_eq!(history_lines("#V2\nls\n\na\\nb\\\\c\n"), ["ls", "a\nb\\c"]);
        assert_eq!(history_lines("ls\npwd\n"), ["ls", "pwd"]);
    }

    #[test]
    fn without_ask_nothing_asks() {
        // Not even a deletion or an `ask: true` command: confirm would read
        // stdin otherwise, and the test would get end-of-file, a no.
        let s = session();
        assert!(s.confirm("run it?", true).is_ok());
        assert!(s.confirm("run it?", false).is_ok());
    }

    #[test]
    fn a_line_starting_with_a_program_runs_and_a_space_sends_it_to_the_model() {
        for line in [
            "ls -al",
            "git status",
            "cd ..",
            "git commit -m 'fix the bug'",
            "source ~/.bashrc.d/crawler.sh",
            ". ~/.profile",
            "export KEY=value",
            "make all",
            "make it faster",
            "yes",
        ] {
            assert!(typed_command(line).is_some(), "{line}");
        }
        for line in [
            " make it faster",
            " ls -al",
            "fix the tests",
            "why is it slow",
            "!ls",
            "",
        ] {
            assert!(typed_command(line).is_none(), "{line}");
        }
    }

    #[test]
    fn aliases_and_functions_come_from_the_users_bash() {
        let definitions = shell::Definitions {
            aliases: "alias ..='cd ..'\nalias say='echo '\\''hi'\\'''".into(),
            names: "mkcd\n".into(),
            ..Default::default()
        };
        let shell = UserShell::new(definitions, String::new(), None);
        assert!(shell.knows("..") && shell.knows("mkcd") && !shell.knows("hi"));
        assert_eq!(shell.aliases["say"], "echo 'hi'");
        assert_eq!(shell.expand(".."), "cd ..");
        assert_eq!(shell.expand("say there"), "echo 'hi' there");
        assert_eq!(shell.expand("ls -l"), "ls -l");
    }

    #[test]
    fn tab_completes_like_bash() {
        let (start, words) = Completion::candidates("ech");
        assert_eq!(start, 0);
        assert!(words.iter().any(|w| w.trim_end() == "echo"), "{words:?}");
        let (start, words) = Completion::candidates("ls Carg");
        assert_eq!((start, words), (3, vec!["Cargo.toml ".to_string()]));
        let (start, words) = Completion::candidates("look at sr");
        assert_eq!((start, words), (8, vec!["src/".to_string()]));
    }

    fn openrouter_pool() -> Vec<Choice> {
        MODELS
            .iter()
            .map(|m| Choice::new("openrouter", m))
            .collect()
    }

    /// OpenRouter's pool, the Claude subscription's and two of Copilot's.
    fn every_pool() -> Vec<Choice> {
        let mut pool = openrouter_pool();
        pool.extend(CLAUDE_MODELS.iter().map(|m| Choice::new("claude", m)));
        pool.push(Choice::new("copilot", "gpt-4.1"));
        pool.push(Choice::new("copilot", "claude-opus-5-5"));
        pool
    }

    #[test]
    fn model_named_takes_a_number_part_of_an_id_or_an_id() {
        let pool = openrouter_pool();
        let none = Prefer::default();
        let named = |name: &str| choice_named(&pool, name, &none, "openrouter").map(|c| c.model);
        assert_eq!(named("2").as_deref(), Some("anthropic/claude-haiku-5.5"));
        assert_eq!(named("0"), None);
        assert_eq!(named("9"), None);
        assert_eq!(
            named("haiku").as_deref(),
            Some("anthropic/claude-haiku-5.5")
        );
        assert_eq!(named("glm-5.3").as_deref(), Some("z-ai/glm-5.3"));
        assert_eq!(named("glm").as_deref(), Some("z-ai/glm-5.3"));
        assert_eq!(named("opus").as_deref(), Some("anthropic/claude-opus-5.6"));
        assert_eq!(named("luna").as_deref(), Some("openai/gpt-6-luna"));
        assert_eq!(named("openai/gpt-5").as_deref(), Some("openai/gpt-5"));
        assert_eq!(named("nope"), None);
    }

    #[test]
    fn a_model_on_several_providers_is_taken_on_the_one_named_or_preferred() {
        let pool = every_pool();
        let none = Prefer::default();
        let named = |name: &str, session| choice_named(&pool, name, &none, session);
        let opus = |provider, model: &str| Some(Choice::new(provider, model));
        assert_eq!(
            named("opus", "openrouter"),
            opus("openrouter", "anthropic/claude-opus-5.6")
        );
        assert_eq!(
            named("\"anthropic/claude-opus-5.5 (Claude)\"", "openrouter"),
            opus("claude", "anthropic/claude-opus-5.5")
        );
        assert_eq!(
            named("opus", "claude"),
            opus("claude", "anthropic/claude-opus-5.6")
        );
        assert_eq!(
            named("opus copilot", "claude"),
            opus("copilot", "claude-opus-5-5")
        );
        assert_eq!(
            named("anthropic/claude-opus-5.5 (Claude)", "openrouter"),
            opus("claude", "anthropic/claude-opus-5.5")
        );
        assert_eq!(named("gpt-4.1", "openrouter"), opus("copilot", "gpt-4.1"));
        assert_eq!(named("o3 copilot", "openrouter"), opus("copilot", "o3"));
        assert_eq!(
            named("8", "openrouter"),
            opus("claude", DEFAULT_CLAUDE_MODEL)
        );
    }

    #[test]
    fn the_provider_order_beats_the_sessions_and_a_pin_beats_the_order() {
        let mut pool = every_pool();
        pool.push(Choice::new("copilot", "claude-opus-5-6"));
        let order = |o: &[&str]| o.iter().map(|p| p.to_string()).collect::<Vec<_>>();
        let pin = |m: &str, p: &str| vec![(m.to_string(), p.to_string())];
        let opus = |prefer: &Prefer, name: &str, session: &str| {
            choice_named(&pool, name, prefer, session).map(|c| c.provider)
        };
        let ordered = Prefer::new(order(&["copilot", "claude"]), Vec::new());
        assert_eq!(
            opus(&ordered, "opus", "openrouter").as_deref(),
            Some("copilot")
        );
        let claude_first = Prefer::new(order(&["claude"]), Vec::new());
        assert_eq!(
            opus(&claude_first, "opus", "copilot").as_deref(),
            Some("claude")
        );
        // Not in the order: the session's provider comes next.
        let elsewhere = Prefer::new(order(&["groq"]), Vec::new());
        assert_eq!(
            opus(&elsewhere, "opus", "claude").as_deref(),
            Some("claude")
        );
        // Copilot's `claude-opus-5-6` is the pinned `anthropic/claude-opus-5.6`.
        let pinned = Prefer::new(
            order(&["claude", "openrouter"]),
            pin("anthropic/claude-opus-5.6", "copilot"),
        );
        assert_eq!(opus(&pinned, "opus", "claude").as_deref(), Some("copilot"));
        assert_eq!(
            opus(&pinned, "claude-opus-5.6", "claude").as_deref(),
            Some("copilot")
        );
        // A pin is for the one version: the older one is not pinned.
        assert_eq!(
            opus(&pinned, "claude-opus-5.5", "claude").as_deref(),
            Some("claude")
        );
        // The provider named still wins over the pin.
        assert_eq!(
            opus(&pinned, "opus openrouter", "claude").as_deref(),
            Some("openrouter")
        );
        // A pin to a provider without the model falls back to the order.
        let nowhere = Prefer::new(order(&["openrouter"]), pin("claude-opus-5.6", "groq"));
        assert_eq!(
            opus(&nowhere, "opus", "claude").as_deref(),
            Some("openrouter")
        );
        let known = order(&["openrouter", "claude", "copilot", "groq"]);
        let problems = nowhere.problems(&known, &pool);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("groq has no claude-opus-5.6"));
        let unknown = Prefer::new(order(&["nope"]), pin("glm-5.3", "gone"));
        assert_eq!(unknown.problems(&known, &pool).len(), 2);
        assert!(pinned.problems(&known, &pool).is_empty());
    }

    #[test]
    fn sub_takes_a_model_for_each_kind() {
        let pairs = |arg: &str| kind_args(arg).unwrap();
        assert_eq!(pairs("opus"), None);
        assert_eq!(pairs("opus copilot"), None);
        assert_eq!(
            pairs("edit=opus copilot Explore=haiku"),
            Some(vec![
                ("edit".into(), "opus copilot".into()),
                ("explore".into(), "haiku".into())
            ])
        );
        assert_eq!(
            pairs("run=default"),
            Some(vec![("run".into(), "default".into())])
        );
        assert!(kind_args("build=opus").is_err());
        assert!(kind_args("edit=opus x=y").is_err());
    }

    #[test]
    fn a_family_is_the_newest_of_it_anyone_serves() {
        assert_eq!(
            family("anthropic/claude-opus-5.5"),
            ("claude-opus".into(), vec![5, 5])
        );
        assert_eq!(
            family("claude-opus-5-5"),
            ("claude-opus".into(), vec![5, 5])
        );
        assert_eq!(
            family("claude-opus-4-20250514"),
            ("claude-opus".into(), vec![4])
        );
        assert_eq!(
            family("z-ai/glm-5.3-flash"),
            ("glm-5.3-flash".into(), vec![])
        );
        assert_eq!(
            family("anthropic/claude-3-opus"),
            ("claude-3-opus".into(), vec![])
        );
        let mut pool = every_pool();
        for old in [
            "anthropic/claude-3-opus",
            "anthropic/claude-opus-4",
            "anthropic/claude-opus-4.1",
        ] {
            pool.push(Choice::extra("openrouter", old));
        }
        pool.push(Choice::new("copilot", "claude-opus-4-20250514"));
        let none = Prefer::default();
        let named = |pool: &[Choice], name: &str| choice_named(pool, name, &none, "claude");
        let opus55 = Some(Choice::new("claude", "anthropic/claude-opus-5.5"));
        let opus56 = Some(Choice::new("claude", "anthropic/claude-opus-5.6"));
        assert_eq!(named(&pool, "opus"), opus56);
        assert_eq!(named(&pool, "claude-opus"), opus56);
        assert_eq!(named(&pool, "Claude-Opus"), opus56);
        // A newer one, even only in OpenRouter's whole list, wins.
        pool.push(Choice::extra("openrouter", "anthropic/claude-opus-5.7"));
        let opus57 = Some(Choice::new("openrouter", "anthropic/claude-opus-5.7"));
        assert_eq!(named(&pool, "opus"), opus57);
        assert_eq!(named(&pool, "anthropic/claude-opus"), opus57);
        // A version named is that one.
        assert_eq!(named(&pool, "claude-opus-5.5"), opus55);
        assert_eq!(
            named(&pool, "opus-4.1").map(|c| c.model),
            Some("anthropic/claude-opus-4.1".into())
        );
        // An alias to a family is its newest too.
        let aliased = Prefer {
            aliases: vec![("big".into(), "claude-opus".into())],
            ..Prefer::default()
        };
        assert_eq!(choice_named(&pool, "big", &aliased, "claude"), opus57);
        // `glm` is GLM, not GLM Flash; `claude` is no one family.
        assert_eq!(
            named(&pool, "glm").map(|c| c.model),
            Some("z-ai/glm-5.3".into())
        );
        assert_eq!(named(&pool, "claude"), None);
        pool.push(Choice::extra("openrouter", "google/gemini-nano-banana-2.1"));
        pool.push(Choice::extra("openrouter", "google/gemini-3-pro"));
        assert_eq!(named(&pool, "gemini"), None);
    }

    #[test]
    fn an_alias_is_the_model_it_means_through_other_aliases() {
        let mut pool = every_pool();
        pool.push(Choice::new("copilot", "claude-opus-5-6"));
        let alias = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect()
        };
        let prefer = Prefer {
            aliases: alias(&[
                ("opus", "claude-opus"),
                ("Claude-Opus", "claude-opus-5.6"),
                ("fav", "glm-5.3"),
            ]),
            ..Prefer::new(Vec::new(), alias(&[("opus", "copilot")]))
        };
        assert_eq!(prefer.resolve("OPUS"), "claude-opus-5.6");
        assert_eq!(prefer.resolve("haiku"), "haiku");
        let named = |name: &str| choice_named(&pool, name, &prefer, "openrouter");
        // The pin on the alias is the pin on the model it means.
        assert_eq!(
            named("opus"),
            Some(Choice::new("copilot", "claude-opus-5-6"))
        );
        assert_eq!(
            named("claude-opus"),
            Some(Choice::new("copilot", "claude-opus-5-6"))
        );
        assert_eq!(
            named("opus openrouter"),
            Some(Choice::new("openrouter", "anthropic/claude-opus-5.6"))
        );
        assert_eq!(
            named("fav"),
            Some(Choice::new("openrouter", "z-ai/glm-5.3"))
        );
        let known: Vec<String> = ["openrouter", "claude", "copilot"]
            .iter()
            .map(|p| p.to_string())
            .collect();
        assert!(prefer.problems(&known, &pool).is_empty());
        let looped = Prefer {
            aliases: alias(&[("a", "b"), ("b", "a"), ("x", "no-such-model")]),
            ..Prefer::default()
        };
        assert_eq!(looped.resolve("a"), "b");
        let problems = looped.problems(&known, &pool);
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(problems[0].contains("a → b loops"), "{problems:?}");
        assert!(
            problems[2].contains("x means no-such-model"),
            "{problems:?}"
        );
    }

    #[test]
    fn the_provider_is_shown_beside_every_model() {
        let pool = every_pool();
        assert_eq!(label(&pool, &pool[0]), "z-ai/glm-5.3-flash (OpenRouter)");
        assert_eq!(
            label(&pool, &pool[5]),
            "anthropic/claude-opus-5.6 (OpenRouter)"
        );
        assert_eq!(label(&pool, &pool[8]), "anthropic/claude-opus-5.6 (Claude)");
        assert_eq!(label(&pool, &pool[9]), "anthropic/claude-opus-5.5 (Claude)");
        assert_eq!(label(&pool, &pool[10]), "gpt-4.1 (Copilot)");
        assert_eq!(label(&pool, &pool[11]), "claude-opus-5-5 (Copilot)");
        assert_eq!(
            label(&openrouter_pool(), &pool[5]),
            "anthropic/claude-opus-5.6 (OpenRouter)"
        );
        assert_eq!(common_name("claude-opus-5-5"), "claude-opus-5.5");
        assert_eq!(common_name("openai/gpt-6-luna"), "gpt-6-luna");
    }

    #[test]
    fn picks_an_option_by_number() {
        let options = ["push it".to_string(), "commit first".to_string()];
        assert_eq!(pick(" 2 ", &options), Pick::Option("commit first".into()));
        assert_eq!(pick("3", &options), Pick::Own);
        assert_eq!(pick("4", &options), Pick::Typed);
        assert_eq!(pick("just push", &options), Pick::Typed);
        assert_eq!(pick("1", &[]), Pick::Typed);
    }

    #[test]
    fn deleting_always_counts() {
        for command in [
            "rm -rf target",
            "ls && sudo rm x",
            "find . -name '*.o' -delete",
            "bash -c 'rm x'",
            "/bin/rm x",
            "\\rm x",
            "echo $(rmdir d)",
            "xargs unlink",
        ] {
            assert!(deletes(command), "{command}");
        }
        for command in [
            "ls -l",
            "cargo fmt",
            "echo firmware",
            "npm run rmx",
            "rsync a b",
        ] {
            assert!(!deletes(command), "{command}");
        }
    }

    #[test]
    fn output_keeps_the_end() {
        let mut output = Output::default();
        output.push(b"hello ");
        let (text, seen) = output.since(0);
        assert_eq!((text.as_str(), seen), ("hello ", 6));
        output.push(&vec![b'x'; MAX_KEPT + 1]);
        let (text, seen) = output.since(seen);
        assert!(text.starts_with("[earlier output dropped]"));
        assert_eq!(seen, 7 + MAX_KEPT);
        assert_eq!(output.since(seen).0, "");
    }

    fn provider(name: &str) -> Provider {
        let kind = match name {
            "openrouter" => Kind::OpenRouter,
            "claude" => Kind::Claude,
            "copilot" => Kind::Copilot,
            _ => Kind::OpenAi,
        };
        Provider::new(name, kind)
    }

    fn session() -> Session {
        Session {
            providers: vec![provider("openrouter")],
            provider: "openrouter".into(),
            model: String::new(),
            pool: openrouter_pool(),
            prefer: Prefer::default(),
            ask: false,
            effort: String::new(),
            messages: Vec::new(),
            show_output: false,
            show_commands: false,
            jobs: BTreeMap::new(),
            next_job: 1,
            search: Engine::DuckDuckGo,
            waiting: None,
            last_usage: None,
            tokens: Tokens::default(),
            stats: stats::Stats::default(),
            subs: BTreeMap::new(),
            sub_model: String::new(),
            sub_models: Vec::new(),
            transcripts: Vec::new(),
            since: Instant::now(),
            instructed: Vec::new(),
            prompted: Vec::new(),
            cache_key: "uz-test".into(),
            asked: Vec::new(),
            prompts: Vec::new(),
            skills: Vec::new(),
            started: None,
            saved_as: None,
            saved: 0,
        }
    }

    #[test]
    fn the_spinner_sums_the_tokens_billed() {
        let mut tokens = Tokens::default();
        assert_eq!(tokens.line(), "");
        let usage = json!({"prompt_tokens": 1500, "completion_tokens": 40,
            "prompt_tokens_details": {"cached_tokens": 1000, "cache_write_tokens": 300}});
        tokens.add(&usage);
        tokens.add(&usage);
        assert_eq!(
            (tokens.input, tokens.cached, tokens.written, tokens.output),
            (400, 2000, 600, 80)
        );
        assert_eq!(tokens.line(), " · 1.5k ctx · 500 new, 40 out");
        tokens.window = Some(10_000);
        assert_eq!(tokens.line(), " · 1.5k ctx, 15% · 500 new, 40 out");
        assert_eq!(
            tokens.cache_line().unwrap(),
            "this session 3.0k tokens in, 67% read from the cache, 20% written to it, 80 out"
        );
        assert_eq!(Tokens::default().cache_line(), None);
        assert_eq!(
            tokens.turn.line(),
            "last turn 400 in, 80 out, 2.0k cache read, 600 cache write, 2 requests"
        );
        assert_eq!(
            tokens.done(67).unwrap(),
            "done in 1m 07s · 2 requests · 400 in, 80 out, 2.0k cache read, 600 cache write · 1.5k ctx, 15%"
        );
        assert_eq!(Tokens::default().done(3), None);
        assert_eq!(short(25_400), "25k");
        assert_eq!(short(1_250_000), "1.2M");
    }

    #[test]
    fn a_saved_session_answers_the_call_it_left_on() {
        let mut session = session();
        session.messages = vec![
            json!({"role": "system", "content": "prompt"}),
            json!({"role": "user", "content": "bye"}),
            json!({"role": "assistant", "content": "", "tool_calls": [
                {"id": "a", "type": "function", "function": {"name": "chat", "arguments": "{}"}}]}),
        ];
        session.asked = vec![(1, "bye".into())];
        let exported = session.exported();
        assert_eq!(
            exported.messages.len(),
            3,
            "no system prompt, the call answered"
        );
        assert_eq!(exported.messages[2]["tool_call_id"], "a");
        assert_eq!(exported.asked, [(0, "bye".to_string())]);
        let text = serde_json::to_string(&exported).unwrap();
        let summary: Summary = serde_json::from_str(&text).unwrap();
        assert_eq!(summary.asked.len(), 1);
        // Taken up again, it counts on; a fresh one counts from nothing.
        session.stats.requests = 3;
        let saved = session.exported();
        session.forget();
        assert!(session.saved_as.is_none() && session.started.is_none());
        assert_eq!(session.stats.requests, 0);
        session.import(saved);
        assert_eq!(session.stats.requests, 3);
    }

    #[test]
    fn the_spinner_says_which_model_and_provider_are_at_work() {
        let session = Session {
            provider: "claude".into(),
            model: "anthropic/claude-opus-5.5".into(),
            ..session()
        };
        assert_eq!(session.who(), " \x1b[2m· claude-opus-5.5 on Claude\x1b[0m");
    }

    #[test]
    fn the_spinner_line_fits_the_terminal() {
        assert_eq!(elapsed(9), "9s");
        assert_eq!(elapsed(67), "1m 07s");
        assert_eq!(elapsed(3720), "1h 02m");
        assert_eq!(
            fit("\x1b[94m⣾\x1b[0m writing", 20),
            "\x1b[94m⣾\x1b[0m writing"
        );
        assert_eq!(fit("⣾ writing 1m 07s", 10), "⣾ writin…\x1b[0m");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn esc_stops_the_command_and_answers_the_calls_left() {
        let mut session = session();
        let id = session.start("sleep 30", false).unwrap();
        let group = session.jobs[&id].group;
        session.waiting = Some(id);
        session
            .messages
            .push(json!({"role": "assistant", "tool_calls": [
                {"id": "a", "function": {"name": "bash"}},
                {"id": "b", "function": {"name": "bash"}},
            ]}));
        session
            .messages
            .push(json!({"role": "tool", "tool_call_id": "a", "content": "ok"}));
        session.stopped();
        assert!(session.jobs.is_empty());
        let answers: Vec<_> = session
            .messages
            .iter()
            .filter(|m| m["role"] == "tool")
            .collect();
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[1]["tool_call_id"], "b");
        tokio::time::sleep(Duration::from_millis(200)).await;
        // SAFETY: signal 0 only checks whether the group still exists.
        assert_ne!(unsafe { libc::kill(-group, 0) }, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_command_carries_on_as_a_job() {
        let mut s = session();
        let first = s
            .bash("echo a; sleep 2; echo b", "", 1, false, false)
            .await
            .unwrap();
        assert!(first.starts_with("still running as job 1"), "{first}");
        assert!(first.ends_with("a\n"), "{first}");
        let last = s.job_output(1, 5).await.unwrap();
        assert!(last.starts_with("exit status: 0"), "{last}");
        assert!(last.ends_with("output:\nb\n"), "{last}");
        assert!(s.jobs.is_empty());
        let jobs = &s.stats.jobs;
        assert_eq!((jobs.outlived, jobs.at_once, jobs.failed), (1, 1, 0));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn job_kill_stops_the_whole_pipeline() {
        let mut s = session();
        s.bash("sleep 100 | cat", "", 0, true, false).await.unwrap();
        let group = s.jobs[&1].group;
        let killed = s.job_kill(1).await.unwrap();
        assert!(killed.contains("signal"), "{killed}");
        // SAFETY: signal 0 only checks whether the group still exists.
        assert_eq!(unsafe { libc::kill(-group, 0) }, -1);
        assert!(!GROUPS.lock().unwrap().contains(&group));
        let jobs = &s.stats.jobs;
        assert_eq!((jobs.background, jobs.killed, jobs.failed), (1, 1, 0));
    }

    #[test]
    fn only_ssh_add_gets_the_terminal() {
        assert!(on_terminal("ssh-add ~/.ssh/id_evgnomon"));
        assert!(on_terminal("/usr/bin/ssh-add"));
        assert!(!on_terminal("git push"));
        assert!(!on_terminal("echo ssh-add"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn commands_have_no_terminal_to_ask_on() {
        let mut s = session();
        let out = s
            .bash("exec 3</dev/tty", "", 5, false, false)
            .await
            .unwrap();
        assert!(!out.starts_with("exit status: 0"), "{out}");
    }

    #[test]
    fn every_tool_has_a_name_and_parameters() {
        for tool in tools().as_array().unwrap() {
            assert!(tool["function"]["name"].is_string());
            assert_eq!(tool["function"]["parameters"]["type"], "object");
        }
    }

    #[test]
    fn chat_is_a_tool() {
        let tools = tools();
        let tool = tools
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["function"]["name"] == "chat")
            .unwrap();
        assert_eq!(tool["function"]["parameters"]["required"][0], "action");
        assert!(tool["function"]["parameters"]["properties"]["model"].is_object());
    }

    #[test]
    fn chat_model_lists_switches_and_fails() {
        let mut s = session();
        s.model = "z-ai/glm-5.3-flash".into();
        s.messages = vec![json!({"role": "system", "content": "you are uz"})];
        let listed = s.switch("");
        assert!(listed.contains("* 1 z-ai/glm-5.3-flash"), "{listed}");
        let switched = s.switch("haiku");
        assert_eq!(
            switched,
            "· model anthropic/claude-haiku-5.5 (OpenRouter)\n"
        );
        assert_eq!(s.model, "anthropic/claude-haiku-5.5");
        let named = s.switch("2");
        assert_eq!(named, "· model anthropic/claude-haiku-5.5 (OpenRouter)\n");
        let missing = s.switch("nope");
        assert!(missing.starts_with("· no model nope"), "{missing}");
    }

    #[test]
    fn uz_agent_commands_are_taken_by_the_chat() {
        assert_eq!(agent_alias("uz a skill"), "uz agent skill");
        assert_eq!(agent_alias("uz a"), "uz agent");
        assert_eq!(agent_alias("uz agent skill"), "uz agent skill");
        assert_eq!(agent_alias("uz apple"), "uz apple");
        assert!(agent_arg_line(&agent_alias("uz a skill -foo")));
        assert_eq!(agent_command("uz agent compact"), Some("compact"));
        assert_eq!(agent_command("uz agent status"), Some("status"));
        assert_eq!(agent_command("uz agent context"), None);
        assert_eq!(agent_command("uz agent exit"), Some("exit"));
        assert_eq!(agent_command("uz agent quit"), Some("quit"));
        assert_eq!(agent_command("uz agent usage"), None);
        assert_eq!(agent_command("uz agent statuses"), None);
        assert_eq!(agent_command("!uz agent exit"), None);
        assert_eq!(agent_command("/context"), None);
        assert_eq!(agent_arg("uz agent rewind", "rewind"), Some(""));
        assert_eq!(agent_arg("uz agent rewind 2", "rewind"), Some("2"));
        assert_eq!(agent_arg("uz agent rewinds", "rewind"), None);
        assert_eq!(agent_arg("!uz agent rewind", "rewind"), None);
        assert_eq!(agent_arg("uz agent effort low", "effort"), Some("low"));
        assert_eq!(
            agent_arg("uz agent export a.json", "export"),
            Some("a.json")
        );
        assert!(agent_arg_line("uz agent import"));
        assert!(!agent_arg_line("uz agent imports"));
    }

    #[test]
    fn an_exported_conversation_imports_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("s.json");
        let mut s = session();
        s.messages = vec![json!({"role": "system", "content": "you are uz"})];
        for (line, reply) in [("one", "1"), ("two", "2")] {
            s.asked.push((s.messages.len(), line.into()));
            s.messages.push(json!({"role": "user", "content": line}));
            s.messages
                .push(json!({"role": "assistant", "content": reply}));
        }
        let (messages, asked) = (s.messages.clone(), s.asked.clone());
        s.export(file.to_str().unwrap()).unwrap();
        let mut t = session();
        t.messages = vec![json!({"role": "system", "content": "you are uz"})];
        t.import_picked(file.to_str().unwrap()).unwrap();
        assert_eq!(t.messages[1..], messages[1..]);
        assert_eq!(t.asked, asked);
        assert_eq!(t.rewind_to(1), "two");
        assert_eq!(t.messages.len(), 3);
    }

    #[test]
    fn rewind_goes_back_to_before_a_typed_line() {
        let mut s = session();
        s.messages = vec![json!({"role": "system", "content": "you are uz"})];
        for (line, reply) in [("one", "1"), ("two", "2"), ("three", "3")] {
            s.asked.push((s.messages.len(), line.into()));
            s.messages.push(json!({"role": "user", "content": line}));
            s.messages
                .push(json!({"role": "assistant", "content": reply}));
        }
        assert_eq!(s.rewind_to(1), "three");
        assert_eq!(s.messages.len(), 5);
        assert_eq!(s.messages[4]["content"], "2");
        assert_eq!(s.rewind_to(9), "one");
        assert_eq!(s.messages.len(), 1);
        assert!(s.asked.is_empty());
    }

    #[test]
    fn uz_agent_model_lines_are_taken_by_the_chat() {
        assert_eq!(agent_model_line("uz agent model"), Some(""));
        assert_eq!(
            agent_model_line("uz agent model opus claude"),
            Some(" opus claude")
        );
        assert_eq!(agent_model_line("uz agent model-update"), Some(""));
        assert_eq!(agent_model_line("uz agent modelxyz"), None);
        assert_eq!(agent_model_line("uz agent models"), None);
        assert_eq!(agent_model_line("uz agent login claude"), None);
        assert_eq!(agent_model_line("!uz agent model opus"), None);
        assert_eq!(agent_model_line("please uz agent model"), None);
    }

    #[test]
    fn chat_model_switches_between_providers() {
        let mut s = session();
        s.providers.push(provider("claude"));
        s.providers.push(provider("copilot"));
        s.pool = every_pool();
        s.model = "z-ai/glm-5.3-flash".into();
        s.messages = vec![json!({"role": "system", "content": "you are uz"})];
        let listed = s.switch("");
        assert!(
            listed.contains("anthropic/claude-opus-5.6 (Claude)"),
            "{listed}"
        );
        assert!(listed.contains(" gpt-4.1 (Copilot)\n"), "{listed}");
        let switched = s.switch("opus claude");
        assert_eq!(switched, "· model anthropic/claude-opus-5.6 (Claude)\n");
        assert_eq!(s.provider, "claude");
        assert!(
            s.messages[0]["content"]
                .as_str()
                .unwrap()
                .contains("claude-opus-5.6")
        );
        // Opus again stays on the provider the session is on.
        s.switch("opus");
        assert_eq!(s.provider, "claude");
        s.switch("gpt-4.1");
        assert_eq!(
            (s.provider.as_str(), s.model.as_str()),
            ("copilot", "gpt-4.1")
        );
        s.providers.retain(|p| p.name != "claude");
        let off = s.switch("opus claude");
        assert!(off.contains("claude has no key for Claude"), "{off}");
        assert_eq!(s.provider, "copilot");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn chat_clears_the_context_and_keeps_a_turn() {
        let mut s = session();
        s.messages = vec![
            json!({"role": "system", "content": "you are uz"}),
            json!({"role": "user", "content": "hello"}),
        ];
        let cleared = s.clear();
        assert_eq!(cleared, "context cleared");
        assert!(CLEARED.swap(false, Ordering::Relaxed), "the clear is said");
        // The prompt loop drops what was said, once the turn has ended.
        s.messages.retain(|m| m["role"] == "system");
        assert_eq!(s.messages.len(), 1);
        assert_eq!(s.messages[0]["role"], "system");

        // A clear inside a turn waits for the turn to end: the tool messages
        // keep their assistant with its calls, so the next request is well
        // formed, and CLEARED says to drop the rest.
        let mut s = session();
        s.messages = vec![
            json!({"role": "system", "content": "you are uz"}),
            json!({"role": "user", "content": "clear the chat"}),
            json!({"role": "assistant", "content": "", "tool_calls": [
                {"id": "a", "function": {"name": "chat"}},
            ]}),
        ];
        let cleared = s.clear();
        assert_eq!(cleared, "context cleared");
        assert!(CLEARED.swap(false, Ordering::Relaxed), "the clear waits");
        assert_eq!(s.messages.len(), 3, "the turn's messages stay");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn chat_is_dispatched_like_a_tool_call() {
        let mut s = session();
        s.providers.push(provider("claude"));
        s.pool = every_pool();
        s.model = "z-ai/glm-5.3-flash".into();
        s.messages = vec![json!({"role": "system", "content": "you are uz"})];
        let model = json!({"id": "a", "function": {"name": "chat", "arguments":
            r#"{"action": "model", "model": "haiku"}"#}});
        let out = s.call(&model).await;
        assert_eq!(out, "· model anthropic/claude-haiku-5.5 (OpenRouter)\n");
        assert_eq!(s.model, "anthropic/claude-haiku-5.5");
        let on = json!({"id": "p", "function": {"name": "chat", "arguments":
            r#"{"action": "model", "model": "haiku", "provider": "Claude"}"#}});
        let out = s.call(&on).await;
        assert_eq!(out, "· model anthropic/claude-haiku-5.5 (Claude)\n");
        assert_eq!(s.provider, "claude");
        let listed = json!({"id": "b", "function": {"name": "chat", "arguments":
            r#"{"action": "model"}"#}});
        let out = s.call(&listed).await;
        assert!(
            out.contains("* 7 anthropic/claude-haiku-5.5 (Claude)"),
            "{out}"
        );
        let unknown = json!({"id": "c", "function": {"name": "chat", "arguments":
            r#"{"action": "nope"}"#}});
        let out = s.call(&unknown).await;
        assert!(out.starts_with("error: "), "{out}");
        assert!(out.contains("no chat action"), "{out}");
        assert!(out.contains("model-update"), "{out}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn chat_takes_the_agent_commands() {
        let mut s = session();
        s.messages = vec![json!({"role": "system", "content": "you are uz"})];
        let chat = |args: &str| json!({"id": "e", "function": {"name": "chat", "arguments": args}});
        let out = s
            .call(&chat(r#"{"action": "effort", "effort": "Low"}"#))
            .await;
        assert_eq!(out, "effort low");
        assert_eq!(s.effort, "low");
        let out = s.call(&chat(r#"{"action": "effort"}"#)).await;
        assert!(out.contains("* low"), "{out}");
        let out = s
            .call(&chat(r#"{"action": "effort", "effort": "huge"}"#))
            .await;
        assert!(out.starts_with("error: no effort huge"), "{out}");
        assert_eq!(s.effort, "low");
        let out = s.call(&chat(r#"{"action": "export"}"#)).await;
        assert!(out.contains("nothing to export yet"), "{out}");
    }

    #[test]
    fn watch_escape_leaves_the_saved_lock_free_while_it_waits() {
        // Not a terminal, like under `cargo test` from a pipe: no keys to
        // watch for, and the watcher gives up at once.
        if !std::io::stdin().is_terminal() {
            eprintln!("· no terminal: watch_escape never runs");
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(AtomicBool::new(false));
        let watcher = {
            let stop = stop.clone();
            let ready = ready.clone();
            std::thread::spawn(move || {
                ready.store(true, Ordering::Relaxed);
                assert!(!watch_escape(&stop));
            })
        };
        while !ready.load(Ordering::Relaxed) {}
        // A hold of `SAVED` (Ctrl-C, `chat exit`) must get the lock while the
        // watcher waits, not after its `poll` or `read`; a watchdog fails the
        // test rather than let it hang on the lock held across them.
        let (disarm, hung) = std::sync::mpsc::channel::<()>();
        let watchdog = std::thread::spawn(move || {
            use std::sync::mpsc::RecvTimeoutError;
            // A timeout is the watcher holding the lock; a disconnect is the
            // test done before the 30s.
            if matches!(
                hung.recv_timeout(Duration::from_secs(30)),
                Err(RecvTimeoutError::Timeout)
            ) {
                eprintln!("· watch_escape held the lock while it waited");
                std::process::abort();
            }
        });
        for _ in 0..40 {
            restore_terminal(&mut saved());
            std::thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::Relaxed);
        watcher.join().expect("the watcher stopped");
        drop(disarm);
        let _ = watchdog.join();
    }
}
