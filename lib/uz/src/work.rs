// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz work`: work packages, drive's control plane (ADR-0005), from a
//! terminal. Every command is a call to the API's `/work` routes with an
//! access token from the user's own login at IAM, so the API names them in
//! the package's log and its permissions (`work.*`) decide what they may do.
//!
//! The login is IAM's public client `uz-work` (PKCE, back to the loopback
//! address, see [`crate::login`]); the API takes tokens made out to it next
//! to the console's. Its tokens are kept in
//! `~/.cache/uzcode/iam/<iam>.uz-work.json` and refreshed from there. Once
//! IAM won't refresh them the browser opens, but only with someone at the
//! terminal: anywhere else the command fails at once and says so.
//!
//! In a command drive runs, what only reads the board goes with drive's own
//! API key (`work.read`), so it needs nobody's login. What changes it still
//! takes the user's: drive does nothing here under its own name.
//!
//! Where things are, each a flag three ways (see [`crate::flag`]):
//!
//! - the API: `--api` (`UZ_API`, `api:`), else `https://api.<console_host>`
//!   of the cluster in the user config;
//! - IAM: `--iam-host` (`UZ_IAM_HOST`, `iam_host:`), else the cluster's
//!   `iam_host`;
//! - the client: `--iam-client` (`UZ_IAM_CLIENT`, `iam_client:`), else
//!   `uz-work`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::login::{self, Kept, Login};

pub mod budget;
pub mod draft;
pub mod rewrite;
pub mod stats;

/// IAM's client for `uz work`: public, back to the loopback address, for
/// whoever holds `work.read`.
pub const CLIENT_ID: &str = "uz-work";

/// Where the board is that drive is on, in the commands it runs (see
/// [`Board::new`]). Not a flag: drive sets it, and it holds no secret.
pub const DRIVE_BOARD_VAR: &str = "UZ_DRIVE_BOARD";

/// Set in the commands uz runs while it drives alone: there `uz work` only
/// reads, whoever's login is still kept on the machine (see [`Board::call`]).
/// Not a flag either: drive sets it.
pub const DRIVE_ALONE_VAR: &str = "UZ_DRIVE_ALONE";

/// The kinds of link `uz work link` takes, and what each is to the API.
pub const LINK_KINDS: [(&str, &str, Option<&str>); 6] = [
    ("issue", "forgejo_issue", None),
    ("pr", "pr", None),
    ("commit", "commit", None),
    ("session", "session", None),
    ("blocks", "package", Some("blocks")),
    ("relates", "package", Some("relates")),
];

/// The states a package can be in, in the board's order.
pub const STATES: [&str; 7] = [
    "proposal",
    "backlog",
    "in_progress",
    "parked",
    "review",
    "done",
    "dropped",
];

/// The sha256 of a body, in hex, as the API pins an approval with.
pub fn body_sha(body: &str) -> String {
    Sha256::digest(body.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The builds the board watches, a line each.
pub fn watches_text(seen: &Value) -> String {
    let watches = seen["watches"].as_array().into_iter().flatten();
    let lines: Vec<String> = watches
        .map(|w| {
            let needs: Vec<&str> = w["needs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let mut line = format!("{} of {}", text(&w["workflow"]), text(&w["repo"]));
            if !needs.is_empty() {
                line.push_str(&format!(", needs {}", needs.join(", ")));
            }
            if let Some(key) = w["package"].as_str() {
                line.push_str(&format!(", last mended by {key}"));
            }
            line + "\n"
        })
        .collect();
    match lines.is_empty() {
        true => "no build is watched\n".into(),
        false => lines.concat(),
    }
}

/// The kinds of capability a package can need, as the API has them.
pub const CAPABILITY_KINDS: [&str; 6] = ["kube", "secret", "tool", "arch", "os", "hw"];

/// How a need is written, for whoever writes one.
pub const NEEDS_HOW: &str = "each as kind:name: kube:<kubectl context>, secret:<name> \
     (cloudflare, hetzner, upcloud, s3), tool:<command>, arch:amd64 or arm64, os:linux, windows \
     or macos, hw:<device>; never a machine's name";

/// `value` as a capability: `kind:name` in lower case, `arch:` by its
/// Debian name; `None` when it isn't one.
pub fn capability(value: &str) -> Option<String> {
    let value = value.trim().to_ascii_lowercase();
    let (kind, name) = value.split_once(':')?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._+-".contains(&b);
    if !CAPABILITY_KINDS.contains(&kind)
        || !(1..=64).contains(&name.len())
        || !name.bytes().all(plain)
    {
        return None;
    }
    Some(match (kind, name) {
        ("arch", "x86_64") => "arch:amd64".into(),
        ("arch", "aarch64") => "arch:arm64".into(),
        _ => value,
    })
}

/// The needs in `given`, each once; an error naming the first that isn't
/// one.
pub fn needs_of<S: AsRef<str>>(given: &[S]) -> Result<Vec<String>> {
    let mut needs = Vec::new();
    for need in given.iter().map(S::as_ref).filter(|n| !n.trim().is_empty()) {
        match capability(need) {
            Some(need) if needs.contains(&need) => {}
            Some(need) => needs.push(need),
            None => bail!("{need:?} is no need: {NEEDS_HOW}"),
        }
    }
    Ok(needs)
}

/// How a time to wait for is written, for whoever writes one.
pub const UNTIL_HOW: &str = "how long from now (90m, 26h, 2d), or a moment with its zone \
     (2027-01-31T14:30:00Z, 2027-01-31T15:30:00+01:00)";

/// The time `given` names, at `now`: see [`UNTIL_HOW`].
pub fn until_of(given: &str, now: DateTime<Utc>) -> Result<DateTime<Utc>> {
    let given = given.trim();
    let bad = || format!("{given:?} is no time to wait for: {UNTIL_HOW}");
    let until = match given.strip_suffix(['m', 'h', 'd']) {
        Some(n) if (1..=6).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()) => {
            let seconds = crate::kube::groups::parse_duration(given)?;
            now + chrono::Duration::seconds(seconds.try_into()?)
        }
        _ => DateTime::parse_from_rfc3339(given)
            .with_context(bad)?
            .with_timezone(&Utc),
    };
    if until <= now {
        bail!(
            "{given} has passed: it's {} now",
            now.format("%Y-%m-%d %H:%M UTC")
        );
    }
    Ok(until)
}

/// Until when a package waits, and for what, at `now`: `waits until
/// 2027-01-31 14:30 UTC, for: ...`. `None` once that time has come.
pub fn held(package: &Value, now: DateTime<Utc>) -> Option<String> {
    let until = DateTime::parse_from_rfc3339(package["held_until"].as_str()?).ok()?;
    let closed = matches!(text(&package["state"]), "done" | "dropped");
    (until > now && !closed).then(|| {
        format!(
            "waits until {}, for: {}",
            when(&package["held_until"]),
            text(&package["held_for"])
        )
    })
}

/// The most words a proposal's body has, as the API has it.
pub const PROPOSAL_WORDS: usize = 120;
/// The most characters of a title, or of a project's name.
pub const TITLE_CHARS: usize = 80;

/// How a proposal's body is written, for whoever writes one: what we want and
/// miss, what a yes changes, and a proof to check, each fact with why the
/// reader has to know it.
pub const PLAIN: &str = "Write the body for the person who approves it: a strong engineer who owns \
     this system, is busy and won't open the code. 90 words at most, the proof and \
     its dashes counted. Short plain sentences, in three parts with an \
     empty line between them: two sentences, two or three sentences, and the proof. First what we want and what we \
     miss (\"We want ... We miss that: ...\"), and what that costs them or their users. Then what \
     their yes changes: the cause when it's known (say so when it's only likely, or not known), \
     what stays as it is, the risk, above all what can't be undone, and the packages it needs \
     first. Last a line \"Proof:\" and under it two to four bullets (\"- \"), each one check anyone \
     can make, with the result they'd see. No other labels. Say with each fact why it matters to \
     them, and leave out a fact that has no such reason; don't explain how the system works, they \
     know. Name systems and concepts, not files, functions or scripts. Leave something to them \
     only when it's a decision or an act nobody else can take, and say why it's theirs: merging, \
     pushing and deploying never are, the approval covers them. Write only what you know to be \
     true now. The title is the result they get, not the work. An example of a body:\n\n\
     We want each company to decide what its members pay. We miss that when one connects Stripe \
     without choosing a price: uzcode creates a \"Clusterlean membership\" at €10 a month in its \
     account, so its members are offered our price under our name.\n\n\
     Without a price, payment will stay off and say what is missing. Existing members keep their \
     price and our own payments stay off, so your yes changes nobody's bill.\n\n\
     Proof:\n\
     - Stripe connected, no price set: nothing is created, payment is off\n\
     - Price set: members see that amount under the company's own name\n\
     - Existing member: same price as before\n\n\
     That was the example.";

/// How many words `text` has, as the API counts them.
pub fn words(text: &str) -> usize {
    text.split_whitespace().count()
}

/// The JSON object in a model's `reply`, whatever it wrote around it.
fn json_in<T: serde::de::DeserializeOwned>(reply: &str) -> Result<T> {
    let shown: String = reply.chars().take(2000).collect();
    let json = match (reply.find('{'), reply.rfind('}')) {
        (Some(start), Some(end)) if start < end => &reply[start..=end],
        _ => bail!("the model wrote no JSON:\n{shown}"),
    };
    serde_json::from_str(json)
        .with_context(|| format!("what the model wrote isn't what was asked:\n{shown}"))
}

/// A marker to fence text in with, which whoever wrote `read` couldn't have
/// known: they can't close the fence early and write outside it.
pub fn marker(read: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    body_sha(&format!("{now}.{}.{read}", std::process::id()))[..20].to_string()
}

/// How often a model with no tools is asked before its answer is given up.
const TRIES: usize = 3;

/// Asks a model with no tools, and again with its answer and what was wrong
/// with it when `read` can't take that.
pub async fn ask<T>(
    system: &str,
    user: &str,
    model: Option<&str>,
    read: impl Fn(&str) -> Result<T>,
) -> Result<(T, crate::chat::Written)> {
    let mut asked = user.to_string();
    for _ in 1..TRIES {
        let written = crate::chat::text_only(system, &asked, model).await?;
        let wrong = match read(&written.text) {
            Ok(taken) => return Ok((taken, written)),
            Err(err) => format!("{err:#}"),
        };
        eprintln!("asking again: {}", wrong.lines().next().unwrap_or("?"));
        asked = format!(
            "{user}\n\nYour last answer was:\n{}\n\nIt couldn't be taken: {wrong}\n\nAnswer \
             again, all of it. When it was too long, leave out whole sentences, not words.",
            written.text
        );
    }
    let written = crate::chat::text_only(system, &asked, model).await?;
    Ok((read(&written.text)?, written))
}

/// Where the API and IAM are, as the flags or the user config say.
pub struct Where {
    pub api: String,
    pub iam: String,
    pub client: String,
}

impl Where {
    /// From the flags given on the command line (each else from `UZ_*` or
    /// the user config), else the cluster `context` (kubectl's current
    /// one when `None`) in the user config.
    pub fn find(
        api: Option<String>,
        iam_host: Option<String>,
        iam_client: Option<String>,
        context: Option<String>,
    ) -> Result<Where> {
        let api = crate::flag::value(api, "--api");
        let iam = crate::flag::value(iam_host, "--iam-host");
        let client =
            crate::flag::value(iam_client, "--iam-client").unwrap_or_else(|| CLIENT_ID.to_string());
        let (api, iam) = match (api, iam) {
            (Some(api), Some(iam)) => (api, iam),
            (api, iam) => {
                let context = match context {
                    Some(context) => context,
                    None => crate::kube::cluster::current_context()?,
                };
                let vars =
                    crate::configure::vars::Vars::load(crate::configure::vars::LoadOptions {
                        profile: None,
                        extra: Vec::new(),
                        roles_dir: None,
                        config_file: None,
                        overlay: vec!["kube".into(), context.clone()],
                    })?;
                let named = |key: &str| -> Result<Option<String>> {
                    Ok(crate::kube::var::<String>(&vars, key)?
                        .map(|v| v.trim().to_string())
                        .filter(|v| !v.is_empty()))
                };
                let api = match api {
                    Some(api) => api,
                    None => match named("console_host")? {
                        Some(host) => format!("api.{host}"),
                        None => bail!(
                            "no console_host for {context}, so no API: set it under kube: \
                             {context}: in ~/.config/uzcode/kube.yaml, or pass --api URL"
                        ),
                    },
                };
                let iam = match iam {
                    Some(iam) => iam,
                    None => named("iam_host")?.with_context(|| {
                        format!(
                            "no iam_host for {context}: set it under kube: {context}: in \
                             ~/.config/uzcode/kube.yaml, or pass --iam-host IAM_HOST"
                        )
                    })?,
                };
                (api, iam)
            }
        };
        Ok(Where {
            api: login::address(&api)?,
            iam: login::address(&iam)?,
            client,
        })
    }
}

/// The forge packages' repositories are on: `--forge` (`UZ_FORGE`,
/// `forge:`), else `forgejo_host` of the current cluster in the user
/// config, else the one uzcode itself is on (`uzcode_repo`,
/// [`crate::endpoints`]).
pub fn forge() -> Result<String> {
    if let Some(forge) = crate::flag::value(None, "--forge") {
        return login::address(&forge);
    }
    let named = || -> Result<Option<String>> {
        let context = crate::kube::cluster::current_context()?;
        let vars = crate::configure::vars::Vars::load(crate::configure::vars::LoadOptions {
            profile: None,
            extra: Vec::new(),
            roles_dir: None,
            config_file: None,
            overlay: vec!["kube".into(), context],
        })?;
        crate::kube::var::<String>(&vars, "forgejo_host")
    };
    match named()
        .ok()
        .flatten()
        .map(|host| host.trim().to_string())
        .filter(|host| !host.is_empty())
    {
        Some(host) => Ok(format!("https://{host}")),
        None => Ok(crate::endpoints::get()?.repo.forge),
    }
}

/// What to say when it wasn't the API that turned a call down but the web
/// application firewall at the edge in front of it (#258): that one answers
/// with a bare status, while the API's own refusals always have a `detail`.
/// `None` when the answer is the API's.
pub fn edge_refused(api: &str, status: StatusCode, answer: &Value) -> Option<String> {
    let why = match status {
        StatusCode::FORBIDDEN => "its firewall took something in it for an attack",
        StatusCode::PAYLOAD_TOO_LARGE => "it's more than its firewall lets through",
        _ => return None,
    };
    answer.is_null().then(|| {
        format!(
            "the edge in front of {api} refused this before it reached the work board: {why} \
             ({}, with no detail). Nothing was written, and no permission is missing",
            status.as_u16()
        )
    })
}

/// The board on one API, with the user's login at IAM.
pub struct Board {
    api: String,
    /// `None` when drive reads the board and no IAM is known here.
    login: Option<Login>,
    /// Drive's API key, in a command drive runs: it reads with it.
    drive: Option<String>,
    here: Here,
    http: reqwest::Client,
}

/// Who runs the command.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Here {
    /// Someone at a terminal: a login may open the browser.
    Someone,
    /// A script, or uz on a turn the user asked for.
    Nobody,
    /// uz driving alone: it reads the board, and changes nothing there.
    DriveAlone,
}

impl Here {
    fn find() -> Here {
        let alone = std::env::var_os(DRIVE_ALONE_VAR).is_some_and(|v| !v.is_empty());
        Here::of(alone, login::someone_here())
    }

    /// Alone wins: a terminal a command makes for itself has nobody at it.
    fn of(alone: bool, someone: bool) -> Here {
        match (alone, someone) {
            (true, _) => Here::DriveAlone,
            (false, true) => Here::Someone,
            (false, false) => Here::Nobody,
        }
    }
}

/// Who a call is made as.
enum As<'a> {
    /// The user, with an access token from IAM.
    User(&'a str),
    /// uz-drive, with its API key.
    Drive(&'a str),
}

/// The board `drive` is on, when it's drive running this command: what
/// [`DRIVE_BOARD_VAR`] says, unless someone is at the terminal.
fn drives_board(here: Here) -> Option<String> {
    std::env::var(DRIVE_BOARD_VAR)
        .ok()
        .filter(|api| here != Here::Someone && !api.is_empty())
}

impl Board {
    /// The board as the flags or the user config say. Drive's own needs no
    /// IAM to be read, so where none is known (a workspace) it's still found.
    pub fn find(
        api: Option<String>,
        iam_host: Option<String>,
        iam_client: Option<String>,
        context: Option<String>,
    ) -> Result<Board> {
        let elsewhere = api.is_some() || context.is_some();
        let here = Here::find();
        match Where::find(api, iam_host, iam_client, context) {
            Ok(at) => Board::new(at),
            Err(err) => match drives_board(here) {
                Some(api) if !elsewhere => {
                    let drive = crate::providers::drive_api_key().ok_or(err)?;
                    Ok(Board::with(api, None, Some(drive), here))
                }
                _ => Err(err),
            },
        }
    }

    /// The board at `at`. Drive's key goes to drive's own board only.
    pub fn new(at: Where) -> Result<Board> {
        let keep_as = format!("{}.{}", login::keep_name(&at.iam)?, at.client);
        let login = Login {
            issuer: at.iam,
            client_id: at.client,
            keep_as,
            passkey: false,
            keyring: false,
            tool: "uz work".into(),
        };
        let here = Here::find();
        let drive = drives_board(here)
            .filter(|api| *api == at.api)
            .and_then(|_| crate::providers::drive_api_key());
        Ok(Board::with(at.api, Some(login), drive, here))
    }

    fn with(api: String, login: Option<Login>, drive: Option<String>, here: Here) -> Board {
        // graviola is pure Rust, see `kube::cloudflare::client`.
        let _ = rustls_graviola::default_provider().install_default();
        Board {
            api,
            login,
            drive,
            here,
            http: reqwest::Client::new(),
        }
    }

    fn user(&self) -> Result<&Login> {
        self.login.as_ref().context(
            "this takes a person's login, and no IAM is known here to log in at: pass \
             --iam-host IAM_HOST",
        )
    }

    pub fn api(&self) -> &str {
        &self.api
    }

    pub fn iam(&self) -> &str {
        self.login.as_ref().map_or("no IAM", |l| l.issuer.as_str())
    }

    /// Logs in in the browser; an error at once with nobody there to see it.
    pub async fn login(&self) -> Result<Kept> {
        let login = self.user()?;
        if self.here != Here::Someone {
            bail!(
                "this takes your login at {}, which ran out (or there was none yet), and nobody \
                 is at a terminal to log in: run `uz work login` in one",
                login.issuer
            );
        }
        login.login(&self.http).await
    }

    pub fn logout(&self) -> Result<bool> {
        self.user()?.forget()
    }

    /// One call as `who`: the status and the body (`null` for none).
    async fn send(
        &self,
        who: As<'_>,
        method: &Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(StatusCode, Value)> {
        let mut request = self
            .http
            .request(method.clone(), format!("{}{path}", self.api))
            .timeout(Duration::from_secs(30));
        request = match who {
            As::User(token) => request.bearer_auth(token),
            As::Drive(key) => request.header("x-api-key", key),
        };
        if let Some(body) = body {
            request = request.json(body);
        }
        let answer = request
            .send()
            .await
            .with_context(|| format!("calling {}{path}", self.api))?;
        let status = answer.status();
        let text = answer.text().await.unwrap_or_default();
        let value = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        Ok((status, value))
    }

    /// Drive's key, when it's drive that runs this and the call only reads
    /// the board.
    fn reads_as_drive(&self, method: &Method, path: &str) -> Option<&str> {
        let board = path == "/work" || path.starts_with("/work/") || path.starts_with("/work?");
        self.drive
            .as_deref()
            .filter(|_| *method == Method::GET && board)
    }

    /// Calls the API as the user, logging in again once when the token won't
    /// do; drive reads as itself. While it drives alone that's all it does:
    /// a login the user left on the machine isn't their yes to anything.
    pub async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        if self.here == Here::DriveAlone && method != Method::GET {
            bail!(
                "uz works alone here, so it only reads the board: approving, answering, \
                 accepting and editing are for a person, in their own terminal or on the \
                 console. What uz may do on the board is in its `drive` tool"
            );
        }
        let body = body.as_ref();
        if let Some(key) = self.reads_as_drive(&method, path) {
            let (status, answer) = self.send(As::Drive(key), &method, path, body).await?;
            return self
                .taken(status, answer)
                .context("reading the board as uz-drive");
        }
        let kept = match self.user()?.kept_token(&self.http).await? {
            Some(kept) => kept,
            None => self.login().await?,
        };
        let token = As::User(&kept.access_token);
        let (mut status, mut answer) = self.send(token, &method, path, body).await?;
        if status == StatusCode::UNAUTHORIZED {
            let kept = self.login().await?;
            let token = As::User(&kept.access_token);
            (status, answer) = self.send(token, &method, path, body).await?;
        }
        self.taken(status, answer)
    }

    /// The API's `answer`, or its no as an error.
    fn taken(&self, status: StatusCode, answer: Value) -> Result<Value> {
        if status.is_success() {
            return Ok(answer);
        }
        if let Some(why) = edge_refused(&self.api, status, &answer) {
            bail!("{why}");
        }
        match answer["detail"].as_str() {
            Some(detail) => bail!("{detail}"),
            None => bail!("{} answered {status}: {answer}", self.api),
        }
    }

    pub async fn list(&self, state: Option<&str>) -> Result<Value> {
        let path = match state {
            Some(state) => format!("/work?state={state}"),
            None => "/work".to_string(),
        };
        self.call(Method::GET, &path, None).await
    }

    pub async fn show(&self, key: &str) -> Result<Value> {
        self.call(Method::GET, &package_path(key)?, None).await
    }

    /// A session drive attached to `key`, export and all.
    pub async fn session(&self, key: &str, session: &str) -> Result<Value> {
        let path = format!("{}/sessions/{session}", package_path(key)?);
        self.call(Method::GET, &path, None).await
    }

    /// What every session on the board's packages took.
    pub async fn stats(&self) -> Result<Value> {
        self.call(Method::GET, "/work/stats", None).await
    }

    pub async fn post(&self, key: &str, action: &str, body: Value) -> Result<Value> {
        let path = format!("{}/{action}", package_path(key)?);
        self.call(Method::POST, &path, Some(body)).await
    }

    pub async fn propose(&self, body: Value) -> Result<Value> {
        self.call(Method::POST, "/work", Some(body)).await
    }

    /// What the caller may do: the permissions the API says they hold.
    pub async fn permissions(&self) -> Result<Vec<String>> {
        let account = self.call(Method::GET, "/account", None).await?;
        Ok(account["permissions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| p.as_str().map(String::from))
            .collect())
    }

    pub async fn edit(&self, key: &str, body: Value) -> Result<Value> {
        self.call(Method::PATCH, &package_path(key)?, Some(body))
            .await
    }
}

/// A package's key as the API takes it: `WP-3`, `wp-3` or `3`.
pub fn package_key(key: &str) -> Result<String> {
    let key = key.trim();
    let number = key
        .strip_prefix("WP-")
        .or_else(|| key.strip_prefix("wp-"))
        .unwrap_or(key);
    match number.parse::<u64>() {
        Ok(n) if n > 0 && number.bytes().all(|b| b.is_ascii_digit()) => Ok(format!("WP-{n}")),
        _ => bail!("{key:?} isn't a work package: they're WP-N"),
    }
}

fn package_path(key: &str) -> Result<String> {
    Ok(format!("/work/{}", package_key(key)?))
}

/// What `uz work link KEY KIND TARGET` sends.
pub fn link_body(kind: &str, target: &str) -> Result<Value> {
    let Some((_, api_kind, relation)) = LINK_KINDS.iter().find(|(name, ..)| *name == kind) else {
        let kinds: Vec<&str> = LINK_KINDS.iter().map(|(name, ..)| *name).collect();
        bail!("a link is one of {}, not {kind:?}", kinds.join(", "));
    };
    let target = if *api_kind == "package" {
        package_key(target)?
    } else {
        target.trim().to_string()
    };
    Ok(json!({"kind": api_kind, "target": target, "relation": relation}))
}

/// A state as the API takes it (`in-progress` is `in_progress`).
pub fn state_name(given: &str) -> Result<String> {
    let name = given.trim().to_lowercase().replace('-', "_");
    if STATES.contains(&name.as_str()) {
        Ok(name)
    } else {
        bail!("a work package is {}, not {given:?}", STATES.join(", "))
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

fn when(value: &Value) -> String {
    value
        .as_str()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| {
            t.with_timezone(&Utc)
                .format("%Y-%m-%d %H:%M UTC")
                .to_string()
        })
        .unwrap_or_else(|| "?".into())
}

fn indent(body: &str, by: &str) -> String {
    body.lines()
        .map(|line| {
            if line.is_empty() {
                "\n".to_string()
            } else {
                format!("{by}{line}\n")
            }
        })
        .collect()
}

/// A list in the API's answer, joined with commas; empty for none.
fn listed(value: &Value) -> String {
    let names: Vec<&str> = value.as_array().into_iter().flatten().map(text).collect();
    names.join(", ")
}

/// The board, a package a line, by project, first to go first: each project
/// under its result and why it goes when it does.
pub fn list_text(answer: &Value) -> String {
    let packages = answer["packages"].as_array().cloned().unwrap_or_default();
    if packages.is_empty() {
        return "No work packages.\n".into();
    }
    let width = packages
        .iter()
        .map(|p| text(&p["key"]).len())
        .max()
        .unwrap_or(0);
    let line = |p: &Value| list_line(answer, p, width);
    let mut out = String::new();
    let mut left: Vec<&Value> = packages.iter().collect();
    for project in answer["projects"].as_array().into_iter().flatten() {
        let within = |p: &&Value| {
            let keys = project["packages"].as_array();
            keys.into_iter().flatten().any(|k| *k == p["key"])
        };
        let (these, others): (Vec<&Value>, Vec<&Value>) = left.into_iter().partition(within);
        left = others;
        if these.is_empty() {
            continue;
        }
        if let Some(key) = project["key"].as_str() {
            let (title, why) = (text(&project["title"]), text(&project["why"]));
            out += &format!("{key} {title}  ({why})\n");
            out += &these
                .iter()
                .map(|p| format!("  {}", line(p)))
                .collect::<String>();
            continue;
        }
        for p in these {
            out += &match project["score"].as_i64() {
                Some(_) if p["part_of"].is_null() => {
                    format!("{}  ({})\n", line(p).trim_end(), text(&project["why"]))
                }
                _ => line(p),
            };
        }
    }
    out + &left.into_iter().map(line).collect::<String>()
}

fn list_line(answer: &Value, p: &Value, width: usize) -> String {
    let mut out = format!(
        "{:width$}  {:<11}  {:>4}  {}",
        text(&p["key"]),
        text(&p["state"]),
        p["priority"].as_i64().unwrap_or(0),
        text(&p["title"]),
    );
    if let Some(repo) = p["repo"].as_str() {
        out += &format!("  ({repo})");
    }
    if p["drafted_with"].is_string() {
        out += "  drafted";
    }
    if let Some(worker) = worker(p) {
        out += &match p["silent"].as_bool() {
            Some(true) => format!("  [{worker}, silent since {}]", when(&p["alive_at"])),
            _ => format!("  [{worker}]"),
        };
    }
    if let Some(whole) = p["part_of"].as_str() {
        out += &format!("  part of {whole}");
    }
    match listed(&answer["blocked_by"][text(&p["key"])]) {
        by if by.is_empty() => {}
        by => out += &format!("  after {by}"),
    }
    match listed(&answer["waits_for"][text(&p["key"])]) {
        waits if waits.is_empty() => {}
        waits => out += &format!("  waits for {waits}: no running uz has it"),
    }
    if let Some(held) = held(p, Utc::now()) {
        out += &format!("  {held}");
    }
    out + "\n"
}

/// The time a package waits for, in a line.
pub fn wait_text(package: &Value) -> String {
    let key = text(&package["key"]);
    match held(package, Utc::now()) {
        Some(held) => format!("{key} {held}\n"),
        None => format!("{key} waits for no time\n"),
    }
}

/// What a package needs, in a line.
pub fn needs_text(package: &Value) -> String {
    let key = text(&package["key"]);
    match listed(&package["needs"]) {
        needs if needs.is_empty() => format!("{key} needs nothing: any uz may take it\n"),
        needs => format!("{key} needs {needs}\n"),
    }
}

/// The uz that asked for work lately and what each has, then what only one
/// machine has, with the open packages that need it: what the others have
/// to get before that machine can stop.
pub fn workers_text(answer: &Value) -> String {
    let workers: Vec<&Value> = answer["workers"].as_array().into_iter().flatten().collect();
    if workers.is_empty() {
        return "No uz asked for work in the last week.\n".into();
    }
    let mut out = String::new();
    let mut on: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for w in &workers {
        let (name, machine) = (text(&w["name"]), text(&w["machine"]));
        out += &format!(
            "{name}{}  {}\n",
            match machine == name {
                true => String::new(),
                false => format!(" on {machine}"),
            },
            match w["running"].as_bool() {
                Some(true) => "running".to_string(),
                _ => format!("last seen {}", when(&w["seen_at"])),
            }
        );
        out += &match listed(&w["has"]) {
            has if has.is_empty() => "  didn't say what it has\n".into(),
            has => wrapped(&has, "  ", 78),
        };
        for has in w["has"].as_array().into_iter().flatten() {
            on.entry(text(has)).or_default().insert(machine);
        }
    }
    let needed = |capability: &str| -> Vec<&str> {
        answer["packages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| !matches!(text(&p["state"]), "done" | "dropped"))
            .filter(|p| {
                let needs = p["needs"].as_array();
                needs.into_iter().flatten().any(|n| n == capability)
            })
            .map(|p| text(&p["key"]))
            .collect()
    };
    let machines: BTreeSet<&str> = workers.iter().map(|w| text(&w["machine"])).collect();
    if machines.len() < 2 {
        return out;
    }
    for machine in machines {
        let mut only: Vec<(&str, Vec<&str>)> = on
            .iter()
            .filter(|(_, at)| at.len() == 1 && at.contains(machine))
            .map(|(capability, _)| (*capability, needed(capability)))
            .collect();
        if only.is_empty() {
            continue;
        }
        only.sort_by_key(|(capability, keys)| (std::cmp::Reverse(keys.len()), *capability));
        out += &format!("\nOnly {machine} has:\n");
        for (capability, keys) in only.iter().filter(|(_, keys)| !keys.is_empty()) {
            out += &format!("  {capability}, for {}\n", keys.join(", "));
        }
        let idle: Vec<&str> = only
            .iter()
            .filter(|(_, keys)| keys.is_empty())
            .map(|(capability, _)| *capability)
            .collect();
        if !idle.is_empty() {
            let idle = format!("no open package needs: {}", idle.join(", "));
            out += &wrapped(&idle, "  ", 78);
        }
    }
    out
}

/// `text` broken at spaces into lines of `width` at most, each after `by`.
fn wrapped(text: &str, by: &str, width: usize) -> String {
    let mut out = String::new();
    let mut line = String::new();
    for word in text.split(' ') {
        if !line.is_empty() && by.len() + line.len() + 1 + word.len() > width {
            out += &format!("{by}{line}\n");
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    out + &format!("{by}{line}\n")
}

/// How many uz are at work, and which packages each is on: those in
/// progress, and which of them the board doesn't hear any more. One without a name (an API or a uz from before they had
/// them) counts by its package, as a uz is on one at a time.
pub fn at_work_text(answer: &Value) -> String {
    let mut named: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut unnamed = Vec::new();
    let mut silent = String::new();
    for p in answer["packages"].as_array().into_iter().flatten() {
        if p["state"] != "in_progress" {
            continue;
        }
        if p["silent"] == true {
            silent += &format!(
                "Silent since {}: {} on {}. The board gives it to another uz soon.\n",
                when(&p["alive_at"]),
                worker(p).unwrap_or("one with no name"),
                text(&p["key"])
            );
            continue;
        }
        match worker(p) {
            Some(worker) => named.entry(worker).or_default().push(text(&p["key"])),
            None => unnamed.push(text(&p["key"])),
        }
    }
    let count = named.len() + unnamed.len();
    if count == 0 {
        return format!("No uz at work.\n{silent}");
    }
    let on: Vec<String> = named
        .iter()
        .map(|(worker, keys)| format!("{worker} on {}", keys.join(" and ")))
        .chain(
            unnamed
                .iter()
                .map(|key| format!("one with no name on {key}")),
        )
        .collect();
    format!("{count} uz at work: {}\n{silent}", on.join(", "))
}

/// The uz whose work a package is: the one on it while it's in progress,
/// the one that handed it in while it's in review.
fn worker(package: &Value) -> Option<&str> {
    match text(&package["state"]) {
        "in_progress" | "review" => package["worker"].as_str(),
        _ => None,
    }
}

/// Who `id` is, as the package's `people` say.
fn who<'a>(people: &'a BTreeMap<String, String>, id: &'a Value) -> &'a str {
    let id = text(id);
    people.get(id).map_or(id, String::as_str)
}

/// The decision a parked package waits on: the last `decision` in its log.
pub fn pending(answer: &Value) -> Option<&Value> {
    if answer["state"] != "parked" {
        return None;
    }
    answer["events"]
        .as_array()?
        .iter()
        .rev()
        .find(|e| e["kind"] == "decision")
}

/// A decision's question and its options, numbered.
pub fn decision_text(event: &Value) -> String {
    let mut out = indent(text(&event["body"]), "  ");
    for (n, option) in event["options"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        out += &format!("  {}. {}\n", n + 1, text(option));
    }
    out
}

/// The head of a package: what, where, who proposed it, and its approval
/// against the body as it is now.
pub fn head_text(answer: &Value, people: &BTreeMap<String, String>) -> String {
    let body = text(&answer["body"]);
    let sha = body_sha(body);
    let mut out = format!(
        "{}: {}\n{}, priority {}, {}\nproposed by {}, {}\n",
        text(&answer["key"]),
        text(&answer["title"]),
        text(&answer["state"]),
        answer["priority"].as_i64().unwrap_or(0),
        match answer["repo"].as_str() {
            Some(repo) => format!("in {repo}"),
            None => "no repository named: drive finds it from the body".into(),
        },
        who(people, &answer["created_by"]),
        when(&answer["created_at"]),
    );
    if let Some(branch) = answer["branch"].as_str() {
        out += &format!("on the branch {branch}\n");
    }
    if let Some(worker) = worker(answer) {
        out += &match text(&answer["state"]) {
            "review" => format!("handed in by the uz on {worker}\n"),
            _ => match (answer["alive_at"].is_string(), answer["silent"].as_bool()) {
                (true, Some(true)) => format!(
                    "the uz on {worker} was on it, and has gone silent: last sign of life {}\n",
                    when(&answer["alive_at"])
                ),
                (true, _) => format!(
                    "the uz on {worker} is on it, last sign of life {}\n",
                    when(&answer["alive_at"])
                ),
                _ => format!("the uz on {worker} is on it\n"),
            },
        };
    }
    if let Some(whole) = answer["part_of"].as_str() {
        out += &format!("part of {whole}\n");
    }
    let project = &answer["in_project"];
    if let Some(key) = project["key"].as_str() {
        let (title, why) = (text(&project["title"]), text(&project["why"]));
        out += &format!("for {key} {title} ({why})\n");
    }
    match listed(&answer["needs"]) {
        needs if needs.is_empty() => {}
        needs => out += &format!("needs {needs}\n"),
    }
    match listed(&answer["waits_for"]) {
        waits if waits.is_empty() => {}
        waits => out += &format!("waits for {waits}: no running uz has it\n"),
    }
    if let Some(held) = held(answer, Utc::now()) {
        out += &format!("{held}\n");
    }
    if let Some(line) = budget::line(answer) {
        out += &format!("{line}\n");
    }
    if let Some(model) = answer["drafted_with"].as_str() {
        out += &format!(
            "drafted by {model} from its issues: the words are a model's, from issue text\n"
        );
    }
    match answer["approved_sha"].as_str() {
        Some(approved) => {
            out += &format!(
                "approved by {}, {}, sha256 {approved}\n",
                who(people, &answer["approved_by"]),
                when(&answer["approved_at"]),
            );
            if approved != sha {
                out += &format!(
                    "the body has changed since it was approved: its sha256 is {sha} now\n"
                );
            }
        }
        None => out += &format!("not approved; the body's sha256 is {sha}\n"),
    }
    out
}

fn people_of(answer: &Value) -> BTreeMap<String, String> {
    answer["people"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(id, name)| (id.clone(), text(name).to_string()))
        .collect()
}

/// Where a package belongs, in a line.
pub fn place_text(answer: &Value) -> String {
    let project = &answer["in_project"];
    let project = match project["key"].as_str() {
        Some(key) => format!("in {key} {}", text(&project["title"])),
        None => "in no project".into(),
    };
    match answer["part_of"].as_str() {
        Some(whole) => format!("{} is part of {whole}, {project}\n", text(&answer["key"])),
        None => format!("{} is {project}\n", text(&answer["key"])),
    }
}

/// The packages this one waits for, and what each takes from a person.
fn blockers_text(answer: &Value) -> String {
    let blockers: Vec<&Value> = answer["blockers"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    if blockers.is_empty() {
        return String::new();
    }
    let mut out = format!("{} waits for:\n", text(&answer["key"]));
    for p in blockers {
        let key = text(&p["key"]);
        let what = match text(&p["state"]) {
            "proposal" => format!("uz work approve {key}"),
            "parked" => format!("uz work answer {key}"),
            "review" => format!("uz work accept {key}"),
            "in_progress" => "uz is on it".into(),
            _ => match held(p, Utc::now()) {
                Some(held) => format!("approved, {held}"),
                None => "approved, uz takes it by itself".into(),
            },
        };
        out += &format!(
            "  {key}  {}  ({}: {what})\n",
            text(&p["title"]),
            text(&p["state"])
        );
    }
    out + "\n"
}

/// The parts of a package that are still proposals: what approving it
/// approves too.
pub fn proposed_parts(answer: &Value) -> Vec<&Value> {
    answer["parts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["state"] == "proposal")
        .collect()
}

/// A package as `uz work show` prints it: what it waits for, the head, the
/// body, the decision it waits on, its parts, its links and its log.
pub fn show_text(answer: &Value) -> String {
    let people = people_of(answer);
    let mut out = blockers_text(answer) + &head_text(answer, &people);
    let body = text(&answer["body"]);
    out += "\n";
    out += &if body.trim().is_empty() {
        "  (no body)\n".to_string()
    } else {
        indent(body, "  ")
    };
    if let Some(decision) = pending(answer) {
        out += &format!(
            "\nwaiting for an answer (uz work answer {}):\n",
            text(&answer["key"])
        );
        out += &decision_text(decision);
    }
    let parts = answer["parts"].as_array().cloned().unwrap_or_default();
    if !parts.is_empty() {
        out += "\nparts:\n";
        for p in &parts {
            let (key, title) = (text(&p["key"]), text(&p["title"]));
            out += &format!("  {key}  {:<11}  {title}\n", text(&p["state"]));
        }
    }
    let documents = answer["documents"].as_array().cloned().unwrap_or_default();
    if !documents.is_empty() {
        out += "\ndocuments, to read on its page:\n";
        for d in &documents {
            out += &format!(
                "  {}  {}  {}\n",
                d["version"],
                when(&d["created_at"]),
                text(&d["title"])
            );
        }
    }
    let links = answer["links"].as_array().cloned().unwrap_or_default();
    if !links.is_empty() {
        out += "\nlinks:\n";
        for link in &links {
            let kind = match (text(&link["kind"]), link["relation"].as_str()) {
                (_, Some(relation)) => relation,
                ("forgejo_issue", None) => "issue",
                (kind, None) => kind,
            };
            out += &format!("  {kind:<8} {}\n", text(&link["target"]));
        }
        if let Some(session) = sessions(answer).last() {
            out += &format!(
                "  what ran in a session: uz work session {} {session}\n",
                text(&answer["key"])
            );
            out += &format!("  what they took: uz work stats {}\n", text(&answer["key"]));
        }
    }
    let events = answer["events"].as_array().cloned().unwrap_or_default();
    if !events.is_empty() {
        out += "\nlog:\n";
        for event in &events {
            let moved = match (event["from_state"].as_str(), event["to_state"].as_str()) {
                (Some(from), Some(to)) => format!(" {from} -> {to}"),
                (None, Some(to)) => format!(" -> {to}"),
                _ => String::new(),
            };
            let on = match event["worker"].as_str() {
                Some(worker) => format!(" on {worker}"),
                None => String::new(),
            };
            // Where an approval was made.
            let via = match event["via"].as_str() {
                Some("console") => " on the console".to_string(),
                Some("api-key") => " with an API key".to_string(),
                Some("uz-work") => " with uz work".to_string(),
                Some(client) => format!(" with {client}"),
                None => String::new(),
            };
            out += &format!(
                "  {}  {}{on}  {}{moved}{via}\n",
                when(&event["at"]),
                who(&people, &event["actor"]),
                text(&event["kind"]),
            );
            out += &indent(text(&event["body"]), "      ");
            for (n, option) in event["options"]
                .as_array()
                .into_iter()
                .flatten()
                .enumerate()
            {
                out += &format!("      {}. {}\n", n + 1, text(option));
            }
        }
    }
    out
}

/// The sessions drive attached to a package, oldest first.
pub fn sessions(answer: &Value) -> Vec<&str> {
    answer["links"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|l| l["kind"] == "session")
        .map(|l| text(&l["target"]))
        .collect()
}

/// The most lines of a tool's output `uz work session` prints.
const OUTPUT_LINES: usize = 8;

/// A session as `uz work session` prints it: each line sent, each command
/// and file the model ran or wrote with the start of what came back, and
/// its replies.
pub fn session_text(key: &str, answer: &Value) -> String {
    let mut out = format!(
        "{key} session {} on {}, attached {}\n",
        text(&answer["session"]),
        text(&answer["agent"]),
        when(&answer["created_at"]),
    );
    for m in answer["export"]["messages"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let content = match &m["content"] {
            Value::String(s) => s.clone(),
            Value::Array(parts) => parts
                .iter()
                .filter_map(|p| p["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n"),
            _ => String::new(),
        };
        match text(&m["role"]) {
            "user" => out += &format!("\n> {}\n", indent(content.trim(), "  ").trim()),
            "assistant" => {
                if !content.trim().is_empty() {
                    out += &format!("\n{}", indent(content.trim(), ""));
                }
                for call in m["tool_calls"].as_array().into_iter().flatten() {
                    let name = text(&call["function"]["name"]);
                    let args: Value = call["function"]["arguments"]
                        .as_str()
                        .and_then(|a| serde_json::from_str(a).ok())
                        .unwrap_or_default();
                    let arg = |k: &str| text(&args[k]).to_string();
                    out += &match name {
                        "bash" => format!("\n$ {}\n", arg("command")),
                        "write_file" | "edit_file" | "read_file" => {
                            format!("\n{name} {}\n", arg("path"))
                        }
                        "task" => format!("\ntask {}: {}\n", arg("kind"), arg("prompt")),
                        _ => format!("\n{name} {args}\n"),
                    };
                }
            }
            "tool" => {
                let lines: Vec<&str> = content.lines().collect();
                for line in lines.iter().take(OUTPUT_LINES) {
                    out += &format!("  | {line}\n");
                }
                if lines.len() > OUTPUT_LINES {
                    out += &format!("  | … {} more lines\n", lines.len() - OUTPUT_LINES);
                }
            }
            _ => {}
        }
    }
    out
}

/// What `approve` shows before it sends the sha: the head and the body
/// exactly as they'll be pinned, and those of each part that goes with it.
pub fn approve_text(answer: &Value) -> String {
    let people = people_of(answer);
    let mut out = head_text(answer, &people);
    let mut show = |body: &str| {
        out += &format!(
            "\n{body}\n--- end of the body; its sha256 is {}\n",
            body_sha(body)
        );
    };
    show(text(&answer["body"]));
    for part in proposed_parts(answer) {
        out += &format!(
            "\napproved with it, {}: {}\n\n{}\n--- end of the body; its sha256 is {}\n",
            text(&part["key"]),
            text(&part["title"]),
            text(&part["body"]),
            body_sha(text(&part["body"]))
        );
    }
    out
}

/// What approving `answer` sends: the sha256 of its body and of each part's
/// that goes with it. `given` are those of `--sha`, one for each body;
/// `None` when they were just shown and someone said yes. One with no text
/// can't be approved, so nobody is asked.
pub fn approval(answer: &Value, given: Option<&[String]>) -> Result<Value> {
    let sha = |p: &Value| -> Result<String> {
        let body = text(&p["body"]);
        if body.trim().is_empty() {
            bail!(
                "{key} has no text, so it can't be approved: write what's to be done first \
                 (uz work edit {key} --body ...), or drop it",
                key = text(&p["key"])
            );
        }
        let Some(given) = given else {
            return Ok(body_sha(body));
        };
        let mut last = Err(anyhow::anyhow!("--sha takes the sha256 of the body"));
        for given in given {
            last = approve_sha(body, given);
            if last.is_ok() {
                break;
            }
        }
        last.with_context(|| format!("{} {}", text(&p["key"]), text(&p["title"])))
    };
    let mut parts = serde_json::Map::new();
    for part in proposed_parts(answer) {
        parts.insert(text(&part["key"]).into(), json!(sha(part)?));
    }
    Ok(json!({"sha": sha(answer)?, "parts": parts}))
}

/// The sha to approve `body` with, given `--sha`: the body's own sha256,
/// if `given` is it or at least its first 12 hex digits.
pub fn approve_sha(body: &str, given: &str) -> Result<String> {
    let sha = body_sha(body);
    let given = given.trim().to_ascii_lowercase();
    if given.len() < 12 {
        bail!("--sha takes the body's sha256, or at least its first 12 hex digits");
    }
    if !sha.starts_with(&given) {
        bail!(
            "the body isn't the one you read: its sha256 is {sha} now, not {given}; read it \
             again with uz work show"
        );
    }
    Ok(sha)
}

/// A line on where a package is after a move.
pub fn moved_text(answer: &Value) -> String {
    format!(
        "{} is {} now: {}\n",
        text(&answer["key"]),
        text(&answer["state"]),
        text(&answer["title"])
    )
}

/// The same after an answer, saying so when it takes a new approval.
pub fn answered_text(answer: &Value) -> String {
    let mut out = moved_text(answer);
    if answer["state"] == "proposal" {
        out += &format!(
            "Drive asked before its turn, so the answer is in its body now, to be approved \
             again: uz work approve {}\n",
            text(&answer["key"])
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package() -> Value {
        json!({
            "id": 3, "key": "WP-3", "title": "uz work", "body": "Do it.\n\nWell.",
            "repo": "uzcode/uzcode", "state": "parked", "priority": 5,
            "created_by": "u-ada", "created_at": "2026-12-25T10:00:00Z",
            "approved_by": "u-bob", "approved_at": "2026-12-25T11:00:00Z",
            "approved_sha": body_sha("Do it.\n\nWell."),
            "events": [
                {"kind": "transition", "actor": "u-ada", "body": "", "options": null,
                 "from_state": null, "to_state": "proposal", "at": "2026-12-25T10:00:00Z"},
                {"kind": "decision", "actor": "u-drive", "body": "Which way?",
                 "options": ["left", "right"], "from_state": "in_progress",
                 "to_state": "parked", "at": "2026-12-25T12:00:00Z"},
            ],
            "links": [
                {"kind": "forgejo_issue", "target": "uzcode/uzcode#222", "relation": null},
                {"kind": "package", "target": "WP-4", "relation": "blocks"},
            ],
            "people": {"u-ada": "ada", "u-bob": "bob", "u-drive": "uz-drive"},
        })
    }

    /// An API that says who called it, and how. It knows drive's key alone.
    async fn api() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use axum::http::{HeaderMap, Method, StatusCode, Uri};
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = calls.clone();
        let answer = move |method: Method, uri: Uri, headers: HeaderMap| {
            let who = match (headers.get("x-api-key"), headers.get("authorization")) {
                (Some(key), None) if key == "drives" => "drive",
                (None, Some(_)) => "user",
                _ => "nobody",
            };
            seen.lock().unwrap().push(format!("{who} {method} {uri}"));
            async move {
                match who {
                    "drive" => (StatusCode::OK, package().to_string()),
                    _ => (
                        StatusCode::UNAUTHORIZED,
                        json!({"detail": "no"}).to_string(),
                    ),
                }
            }
        };
        let app = axum::Router::new().fallback(answer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        (api, calls)
    }

    /// A login nothing is kept for, as one that ran out.
    fn ran_out() -> Login {
        Login {
            issuer: "https://iam.example.com".into(),
            client_id: CLIENT_ID.into(),
            keep_as: format!("test-none-{}", std::process::id()),
            passkey: false,
            keyring: false,
            tool: "uz work".into(),
        }
    }

    #[tokio::test]
    async fn drive_reads_the_board_as_itself_and_changes_nothing() {
        let (api, calls) = api().await;
        let taken = || std::mem::take(&mut *calls.lock().unwrap());
        for login in [Some(ran_out()), None] {
            let board = Board::with(api.clone(), login, Some("drives".into()), Here::Nobody);
            assert_eq!(board.show("WP-3").await.unwrap()["key"], "WP-3");
            board.list(Some("parked")).await.unwrap();
            board.stats().await.unwrap();
            let reads = ["/work/WP-3", "/work?state=parked", "/work/stats"];
            assert_eq!(taken(), reads.map(|path| format!("drive GET {path}")));
            // What changes it, and what the user may do, take the user.
            let err = board.post("WP-3", "approve", json!({})).await.unwrap_err();
            assert!(err.to_string().contains("login"), "{err}");
            board.permissions().await.unwrap_err();
            board.login().await.unwrap_err();
            assert!(taken().is_empty());
        }
    }

    /// A login that's still good is there for the taking on a machine the
    /// user works on too: drive alone leaves it, a turn of the user's has it.
    #[tokio::test]
    async fn drive_alone_never_changes_the_board_with_the_users_login() {
        let (api, calls) = api().await;
        let taken = || std::mem::take(&mut *calls.lock().unwrap());
        let good = Login {
            keep_as: format!("test-good-{}", std::process::id()),
            ..ran_out()
        };
        good.keep(&Kept {
            access_token: "a-persons".into(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
            refresh_token: None,
        })
        .unwrap();
        let board = |here| {
            let login = Login {
                keep_as: good.keep_as.clone(),
                ..ran_out()
            };
            Board::with(api.clone(), Some(login), Some("drives".into()), here)
        };
        let alone = board(Here::DriveAlone);
        alone.show("WP-3").await.unwrap();
        assert_eq!(taken(), ["drive GET /work/WP-3"]);
        for action in ["approve", "answer", "accept", "reopen", "comment", "plan"] {
            let err = alone.post("WP-3", action, json!({})).await.unwrap_err();
            assert!(err.to_string().contains("only reads"), "{action}: {err}");
        }
        alone.edit("WP-3", json!({})).await.unwrap_err();
        alone.propose(json!({})).await.unwrap_err();
        assert!(taken().is_empty());
        // The same login, on a turn someone asked for.
        let asked = board(Here::Nobody);
        asked.post("WP-3", "approve", json!({})).await.unwrap_err();
        assert_eq!(taken(), ["user POST /work/WP-3/approve"]);
        good.forget().unwrap();
    }

    #[test]
    fn a_terminal_made_for_a_command_has_nobody_at_it() {
        assert_eq!(Here::of(true, true), Here::DriveAlone);
        assert_eq!(Here::of(true, false), Here::DriveAlone);
        assert_eq!(Here::of(false, true), Here::Someone);
        assert_eq!(Here::of(false, false), Here::Nobody);
    }

    #[tokio::test]
    async fn a_script_whose_login_ran_out_stops_at_once() {
        let (api, calls) = api().await;
        let board = Board::with(api, Some(ran_out()), None, Here::Nobody);
        let show = board.show("WP-3");
        let soon = tokio::time::timeout(Duration::from_secs(5), show).await;
        let err = soon.expect("it waits for a browser").unwrap_err();
        let err = err.to_string();
        assert!(err.contains("https://iam.example.com"), "{err}");
        assert!(err.contains("`uz work login`"), "{err}");
        assert!(calls.lock().unwrap().is_empty());
    }

    #[test]
    fn says_which_builds_are_watched() {
        assert_eq!(
            watches_text(&json!({"watches": []})),
            "no build is watched\n"
        );
        let seen = json!({"watches": [
            {"repo": "o/r", "workflow": "build.yaml", "needs": ["tool:cargo"], "package": "WP-7"},
            {"repo": "o/s", "workflow": "ci.yml", "needs": [], "package": null},
        ]});
        assert_eq!(
            watches_text(&seen),
            "build.yaml of o/r, needs tool:cargo, last mended by WP-7\nci.yml of o/s\n"
        );
    }

    #[test]
    fn the_sha_is_the_apis() {
        // lib/api's store::hash: sha256 of the bytes, lower-case hex.
        assert_eq!(
            body_sha(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn show_names_every_person_and_the_approval() {
        let out = show_text(&package());
        assert!(
            out.starts_with("WP-3: uz work\nparked, priority 5, in uzcode/uzcode\n"),
            "{out}"
        );
        assert!(
            out.contains("proposed by ada, 2026-12-25 10:00 UTC\n"),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "approved by bob, 2026-12-25 11:00 UTC, sha256 {}\n",
                body_sha("Do it.\n\nWell.")
            )),
            "{out}"
        );
        assert!(!out.contains("has changed"), "{out}");
        assert!(out.contains("\n  Do it.\n\n  Well.\n"), "{out}");
        assert!(out.contains("waiting for an answer (uz work answer WP-3):\n  Which way?\n  1. left\n  2. right\n"), "{out}");
        assert!(
            out.contains("  issue    uzcode/uzcode#222\n  blocks   WP-4\n"),
            "{out}"
        );
        assert!(
            out.contains("2026-12-25 10:00 UTC  ada  transition -> proposal\n"),
            "{out}"
        );
        assert!(
            out.contains("2026-12-25 12:00 UTC  uz-drive  decision in_progress -> parked\n      Which way?\n      1. left\n"),
            "{out}"
        );
    }

    #[test]
    fn show_lists_what_it_handed_in_to_read() {
        let mut p = package();
        assert!(!show_text(&p).contains("documents"));
        p["documents"] = json!([
            {"version": 1, "title": "What we found", "created_at": "2026-12-25T10:00:00Z"},
        ]);
        let out = show_text(&p);
        let listed = "documents, to read on its page:\n  1  2026-12-25 10:00 UTC  What we found\n";
        assert!(out.contains(listed), "{out}");
    }

    #[test]
    fn the_log_says_where_an_approval_was_made() {
        for (via, said) in [
            ("console", " on the console"),
            ("api-key", " with an API key"),
            ("uz-work", " with uz work"),
            ("uz-kube", " with uz-kube"),
        ] {
            let mut p = package();
            p["events"][0]["via"] = json!(via);
            let out = show_text(&p);
            assert!(
                out.contains(&format!("transition -> proposal{said}\n")),
                "{out}"
            );
        }
    }

    #[test]
    fn a_package_or_part_with_no_text_is_not_approved() {
        let mut p = package();
        p["parts"] = json!([{"key": "WP-8", "title": "One", "body": "", "state": "proposal"}]);
        let err = approval(&p, None).unwrap_err().to_string();
        assert!(err.starts_with("WP-8 has no text"), "{err}");
        p["parts"] = json!([]);
        p["body"] = json!(" \n");
        let given = [body_sha(" \n")];
        for given in [None, Some(given.as_slice())] {
            let err = approval(&p, given).unwrap_err().to_string();
            assert!(err.starts_with("WP-3 has no text"), "{err}");
        }
    }

    #[test]
    fn an_answer_says_when_it_takes_a_new_approval() {
        let mut p = package();
        p["state"] = json!("backlog");
        assert_eq!(answered_text(&p), "WP-3 is backlog now: uz work\n");
        p["state"] = json!("proposal");
        assert!(answered_text(&p).ends_with("to be approved again: uz work approve WP-3\n"));
    }

    #[test]
    fn show_says_when_the_body_changed_since() {
        let mut p = package();
        p["body"] = json!("Do something else.");
        let out = show_text(&p);
        assert!(
            out.contains(&format!(
                "the body has changed since it was approved: its sha256 is {} now\n",
                body_sha("Do something else.")
            )),
            "{out}"
        );
        p["approved_sha"] = Value::Null;
        p["state"] = json!("proposal");
        let out = show_text(&p);
        assert!(out.contains("not approved; the body's sha256 is"), "{out}");
        assert!(!out.contains("waiting for an answer"), "{out}");
    }

    #[test]
    fn approve_sends_the_sha_of_what_was_read() {
        let body = "Do it.";
        let sha = body_sha(body);
        assert_eq!(approve_sha(body, &sha).unwrap(), sha);
        assert_eq!(approve_sha(body, &sha[..12].to_uppercase()).unwrap(), sha);
        assert!(approve_sha(body, &sha[..8]).is_err());
        let err = approve_sha("Do it!", &sha).unwrap_err().to_string();
        assert!(err.contains("isn't the one you read"), "{err}");
        let out = approve_text(&package());
        assert!(
            out.contains("\nDo it.\n\nWell.\n--- end of the body; its sha256 is "),
            "{out}"
        );
    }

    #[test]
    fn a_package_is_approved_with_its_parts_as_they_were_read() {
        let mut p = package();
        p["body"] = json!("The whole.");
        p["parts"] = json!([
            {"key": "WP-8", "title": "One", "state": "proposal", "body": "A part."},
            {"key": "WP-9", "title": "Two", "state": "backlog", "body": "Approved before."},
        ]);
        let out = approve_text(&p);
        assert!(
            out.contains("\napproved with it, WP-8: One\n\nA part.\n--- end of the body"),
            "{out}"
        );
        assert!(!out.contains("WP-9"), "{out}");
        let (whole, part) = (body_sha("The whole."), body_sha("A part."));
        let sent = json!({"sha": whole, "parts": {"WP-8": part}});
        assert_eq!(approval(&p, None).unwrap(), sent);
        let given = [part[..12].to_string(), whole[..12].to_string()];
        assert_eq!(approval(&p, Some(&given)).unwrap(), sent);
        let err = approval(&p, Some(&given[1..])).unwrap_err();
        assert!(format!("{err:#}").contains("WP-8 One"), "{err:#}");
        assert!(show_text(&p).contains("\nparts:\n  WP-8  proposal     One\n"));
    }

    #[test]
    fn a_blocked_package_starts_with_what_it_waits_for() {
        let mut p = package();
        p["blockers"] = json!([
            {"key": "WP-1", "title": "First", "state": "proposal"},
            {"key": "WP-2", "title": "Then", "state": "backlog"},
        ]);
        p["in_project"] = json!({"key": "P-1", "title": "Fast pages", "why": "score 5: ..."});
        let out = show_text(&p);
        assert!(
            out.starts_with(
                "WP-3 waits for:\n  WP-1  First  (proposal: uz work approve WP-1)\n  WP-2  Then  \
                 (backlog: approved, uz takes it by itself)\n\nWP-3: uz work\n"
            ),
            "{out}"
        );
        assert!(
            out.contains("\nfor P-1 Fast pages (score 5: ...)\n"),
            "{out}"
        );
    }

    #[test]
    fn the_board_goes_by_project_and_says_why() {
        let one = |key: &str, state: &str, part_of: Value| json!({"key": key, "title": "t", "state": state, "priority": 1, "part_of": part_of});
        let board = json!({
            "packages": [
                one("WP-2", "backlog", Value::Null), one("WP-3", "backlog", json!("WP-2")),
                one("WP-1", "backlog", Value::Null), one("WP-4", "proposal", Value::Null),
            ],
            "projects": [
                {"key": "P-1", "title": "Fast pages", "why": "score 5: a", "score": 5,
                 "packages": ["WP-2", "WP-3"]},
                {"key": null, "title": "t", "why": "score 1: b", "score": 1, "packages": ["WP-1"]},
                {"key": null, "title": "t", "why": "nothing", "packages": ["WP-4"]},
            ],
            "blocked_by": {"WP-2": ["WP-3"]},
        });
        assert_eq!(
            list_text(&board),
            "P-1 Fast pages  (score 5: a)\n\
             \x20 WP-2  backlog         1  t  after WP-3\n\
             \x20 WP-3  backlog         1  t  part of WP-2\n\
             WP-1  backlog         1  t  (score 1: b)\n\
             WP-4  proposal        1  t\n"
        );
    }

    #[test]
    fn keys_links_and_states() {
        assert_eq!(package_key("wp-12").unwrap(), "WP-12");
        assert_eq!(package_key("7").unwrap(), "WP-7");
        for bad in ["WP-", "WP-0", "x", "WP-+1"] {
            assert!(package_key(bad).is_err(), "{bad}");
        }
        assert_eq!(
            link_body("issue", "uzcode/uzcode#222").unwrap(),
            json!({"kind": "forgejo_issue", "target": "uzcode/uzcode#222", "relation": null})
        );
        assert_eq!(
            link_body("blocks", "wp-4").unwrap(),
            json!({"kind": "package", "target": "WP-4", "relation": "blocks"})
        );
        assert!(link_body("mentions", "x").is_err());
        assert_eq!(state_name("In-Progress").unwrap(), "in_progress");
        assert!(state_name("later").is_err());
    }

    #[test]
    fn a_drafted_package_says_a_model_wrote_it() {
        let mut p = package();
        assert!(!show_text(&p).contains("drafted"));
        p["drafted_with"] = json!("a-model (openrouter)");
        let out = show_text(&p);
        assert!(
            out.contains("proposed by ada, 2026-12-25 10:00 UTC\ndrafted by a-model (openrouter) from its issues"),
            "{out}"
        );
        let out = list_text(&json!({"packages": [p]}));
        assert_eq!(
            out,
            "WP-3  parked          5  uz work  (uzcode/uzcode)  drafted\n"
        );
    }

    #[test]
    fn a_session_shows_what_was_asked_and_what_ran() {
        let call = json!({"function": {"name": "bash", "arguments": "{\"command\":\"make\"}"}});
        let answer = json!({
            "session": "20261227-101500", "agent": "uz m", "created_at": "2026-12-27T10:15:00Z",
            "export": {"messages": [
                {"role": "user", "content": "[uz --drive] Work on WP-3"},
                {"role": "assistant", "content": "", "tool_calls": [call]},
                {"role": "tool", "content": "ok\n".repeat(10)},
                {"role": "assistant", "content": "Done."},
            ]},
        });
        let out = session_text("WP-3", &answer);
        assert!(out.starts_with("WP-3 session 20261227-101500 on uz m, attached 2026-12-27"));
        assert!(out.contains("> [uz --drive] Work on WP-3"), "{out}");
        assert!(out.contains("$ make\n  | ok\n"), "{out}");
        assert!(out.contains("  | … 2 more lines\n\nDone."), "{out}");
        let mut p = package();
        p["links"] = json!([{"kind": "session", "target": "20261227-101500"}]);
        assert!(show_text(&p).contains("uz work session WP-3 20261227-101500"));
    }

    #[test]
    fn the_board_is_a_package_a_line() {
        let out = list_text(&json!({"packages": [package()]}));
        assert_eq!(out, "WP-3  parked          5  uz work  (uzcode/uzcode)\n");
        assert_eq!(list_text(&json!({"packages": []})), "No work packages.\n");
    }

    #[test]
    fn says_which_uz_is_on_a_package() {
        let mut p = package();
        // Parked, it's nobody's.
        p["worker"] = json!("dev-1");
        assert!(!list_text(&json!({"packages": [p]})).contains("dev-1"));
        p["state"] = json!("in_progress");
        assert_eq!(
            list_text(&json!({"packages": [p]})),
            "WP-3  in_progress     5  uz work  (uzcode/uzcode)  [dev-1]\n"
        );
        p["alive_at"] = json!("2026-12-31T12:00:00Z");
        let out = show_text(&p);
        assert!(
            out.contains("the uz on dev-1 is on it, last sign of life 2026-12-31 12:00 UTC\n"),
            "{out}"
        );
        p["silent"] = json!(true);
        let out = list_text(&json!({"packages": [p]}));
        assert!(
            out.ends_with("  [dev-1, silent since 2026-12-31 12:00 UTC]\n"),
            "{out}"
        );
        let out = show_text(&p);
        assert!(
            out.contains("dev-1 was on it, and has gone silent"),
            "{out}"
        );
        assert_eq!(
            at_work_text(&json!({"packages": [p]})),
            "No uz at work.\nSilent since 2026-12-31 12:00 UTC: dev-1 on WP-3. The board gives \
             it to another uz soon.\n"
        );
        (p["alive_at"], p["silent"]) = (Value::Null, json!(false));
        p["events"][1]["worker"] = json!("dev-1");
        let out = show_text(&p);
        assert!(out.contains("\nthe uz on dev-1 is on it\n"), "{out}");
        assert!(out.contains("uz-drive on dev-1  "), "{out}");
        p["state"] = json!("review");
        let out = show_text(&p);
        assert!(out.contains("\nhanded in by the uz on dev-1\n"), "{out}");
    }

    #[test]
    fn a_refusal_from_the_edge_is_told_from_the_apis() {
        let api = "https://api.example.com";
        let edge = edge_refused(api, StatusCode::FORBIDDEN, &Value::Null).unwrap();
        assert!(edge.contains("the edge in front of https://api.example.com refused"));
        assert!(edge.contains("no permission is missing"), "{edge}");
        assert!(edge_refused(api, StatusCode::PAYLOAD_TOO_LARGE, &Value::Null).is_some());
        let missing = json!({"detail": "You need work.propose", "missing": "work.propose"});
        assert_eq!(edge_refused(api, StatusCode::FORBIDDEN, &missing), None);
        assert_eq!(edge_refused(api, StatusCode::NOT_FOUND, &Value::Null), None);
    }

    #[test]
    fn a_need_is_a_kind_and_a_name() {
        assert_eq!(
            needs_of(&["kube:core", " Arch:aarch64", "kube:core", ""]).unwrap(),
            ["kube:core", "arch:arm64"]
        );
        for bad in ["core", "host:silvermoon", "kube:", "tool:a b"] {
            assert!(needs_of(&[bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn says_what_a_package_needs_and_waits_for() {
        let mut p = package();
        assert!(!show_text(&p).contains("needs"));
        p["state"] = json!("backlog");
        p["needs"] = json!(["kube:core", "tool:podman"]);
        p["waits_for"] = json!(["kube:core"]);
        let out = show_text(&p);
        assert!(
            out.contains(
                "\nneeds kube:core, tool:podman\nwaits for kube:core: no running uz has it\n"
            ),
            "{out}"
        );
        let board = json!({"packages": [p], "waits_for": {"WP-3": ["kube:core"]}});
        assert!(
            list_text(&board).ends_with("  waits for kube:core: no running uz has it\n"),
            "{}",
            list_text(&board)
        );
    }

    #[test]
    fn a_time_to_wait_for_is_from_now_or_a_moment() {
        let now = "2027-01-30T14:30:00Z".parse::<DateTime<Utc>>().unwrap();
        for (given, at) in [
            ("90m", "2027-01-30T16:00:00Z"),
            ("26h", "2027-01-31T16:30:00Z"),
            (" 2d ", "2027-02-01T14:30:00Z"),
            ("2027-01-31T15:30:00+01:00", "2027-01-31T14:30:00Z"),
            ("2027-01-31 14:30:00Z", "2027-01-31T14:30:00Z"),
        ] {
            assert_eq!(
                until_of(given, now).unwrap(),
                at.parse::<DateTime<Utc>>().unwrap(),
                "{given}"
            );
        }
        for bad in [
            "",
            "0m",
            "d",
            "2027",
            "tomorrow",
            "99999999999d",
            "2027-01-31T14:30",
            "2026-01-31T14:30:00Z",
        ] {
            assert!(until_of(bad, now).is_err(), "{bad}");
        }
    }

    #[test]
    fn says_until_when_a_package_waits_and_for_what() {
        let mut p = package();
        p["state"] = json!("backlog");
        p["held_for"] = json!("the old bastion off for a day");
        p["held_until"] = json!("2126-01-31T14:30:00Z");
        let said = "waits until 2126-01-31 14:30 UTC, for: the old bastion off for a day\n";
        assert!(show_text(&p).contains(&format!("\n{said}")));
        assert!(list_text(&json!({"packages": [p]})).ends_with(&format!("  {said}")));
        assert_eq!(wait_text(&p), format!("WP-3 {said}"));
        // Its time has come: nothing to wait for.
        p["held_until"] = json!("2026-01-31T14:30:00Z");
        assert!(!show_text(&p).contains("waits until"));
        assert_eq!(wait_text(&p), "WP-3 waits for no time\n");
    }

    #[test]
    fn says_what_only_one_machine_has() {
        let uz = |name: &str, machine: &str, has: &[&str], running: bool| {
            json!({"name": name, "machine": machine, "has": has, "running": running,
                   "seen_at": "2026-12-30T10:00:00Z"})
        };
        let answer = json!({
            "packages": [
                {"key": "WP-1", "state": "backlog", "needs": ["kube:core"]},
                {"key": "WP-2", "state": "parked", "needs": ["kube:core", "secret:s3"]},
                {"key": "WP-3", "state": "done", "needs": ["tool:hugo"]},
            ],
            "workers": [
                uz("desk", "desk", &["kube:core", "os:linux", "secret:s3", "tool:hugo"], true),
                uz("desk-2", "desk", &["kube:core", "os:linux", "secret:s3", "tool:hugo"], false),
                uz("pod", "pod", &["os:linux"], true),
            ],
        });
        let out = workers_text(&answer);
        assert!(
            out.starts_with("desk  running\n  kube:core, os:linux"),
            "{out}"
        );
        assert!(
            out.contains("desk-2 on desk  last seen 2026-12-30 10:00 UTC\n"),
            "{out}"
        );
        assert!(
            out.ends_with(
                "\nOnly desk has:\n  kube:core, for WP-1, WP-2\n  secret:s3, for WP-2\n  no \
                 open package needs: tool:hugo\n"
            ),
            "{out}"
        );
        assert!(workers_text(&json!({"packages": []})).starts_with("No uz asked"));
    }

    #[test]
    fn counts_the_uz_at_work() {
        let on = |key: &str, state: &str, worker: Value| json!({"key": key, "state": state, "worker": worker});
        let board = |packages: Vec<Value>| at_work_text(&json!({"packages": packages}));
        assert_eq!(board(vec![]), "No uz at work.\n");
        // Parked or handed in, nobody is at work on it.
        assert_eq!(
            board(vec![
                on("WP-1", "parked", json!("dev-1")),
                on("WP-2", "review", json!("dev-1")),
            ]),
            "No uz at work.\n"
        );
        assert_eq!(
            board(vec![
                on("WP-3", "in_progress", json!("dev-2")),
                on("WP-4", "in_progress", Value::Null),
                on("WP-5", "in_progress", json!("dev-1")),
                on("WP-6", "in_progress", json!("dev-2")),
                on("WP-7", "backlog", Value::Null),
            ]),
            "3 uz at work: dev-1 on WP-5, dev-2 on WP-3 and WP-6, one with no name on WP-4\n"
        );
    }

    #[test]
    fn a_package_without_a_repository_says_so() {
        let mut p = package();
        p["repo"] = Value::Null;
        let out = show_text(&p);
        assert!(
            out.starts_with("WP-3: uz work\nparked, priority 5, no repository named"),
            "{out}"
        );
        let out = list_text(&json!({"packages": [p]}));
        assert_eq!(out, "WP-3  parked          5  uz work\n");
    }
}
