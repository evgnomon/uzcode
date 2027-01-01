// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Every commit and session of a turn on a work package names the package
//! and who approved it (uzcode/uzcode#229, ADR-0005).
//!
//! - Commits. While a turn is on a package, the commands' environment
//!   points git's `core.hooksPath` at hooks of uz's own (through
//!   `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n`, so no
//!   repo's config changes). `prepare-commit-msg`, which `--no-verify`
//!   doesn't skip, adds the trailers: `Work-Package`, `Approved-by`,
//!   `Approved-sha`, `Agent: uz <model>` and a `Refs` for each linked
//!   issue; `post-commit` notes the commit. Each hook then runs the repo's
//!   own, and every other hook name is only the repo's own, so nothing a
//!   repo hooks is lost. It is in code, not left to the model.
//! - Pushes. They go as drive's own forge account, whatever the machine's
//!   user is signed in as, and only to the package's branch. In the same
//!   environment, git's credential for the forge comes from a file of uz's
//!   own, readable by this user alone, outside every repository and gone
//!   when the turn is over; the `pre-push` hook refuses any other way to the
//!   forge or any other branch there, and `prepare-commit-msg` a commit with
//!   the token in it. The user's own git config, credentials and checkouts
//!   stay as they are.
//! - After the turn, the commits it noted that carry the package's
//!   trailer and are on a remote are linked to the package, with the
//!   session as exported (each tool output cut short) and an update saying
//!   what ran (`POST /work/{key}/sessions`). `uz work show` names them,
//!   and `uz work session` reads the session back.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

use super::packages::{Way, branch, who};

/// Drive's account on the forge.
pub(super) const LOGIN: &str = "uz-drive";

/// The trailers of the package the turn is on, one `Key: value` a line;
/// `None` between package turns.
static TRAILERS: Mutex<Option<String>> = Mutex::new(None);

/// Where the turn's work goes: the forge, and the package's branch there.
static GOES: Mutex<Option<(String, String)>> = Mutex::new(None);

/// What git pushes with, once the board let drive in.
static TOKEN: Mutex<Option<String>> = Mutex::new(None);

/// The model the turn runs on, for `Agent: uz <model>`.
static AGENT: Mutex<String> = Mutex::new(String::new());

/// What the hooks read, beside git's own.
const TRAILERS_VAR: &str = "UZ_TRACE_TRAILERS";
const COMMITS_VAR: &str = "UZ_TRACE_COMMITS";
const HOOKS_VAR: &str = "UZ_TRACE_HOOKS";
const FORGE_VAR: &str = "UZ_TRACE_FORGE";
const BRANCH_VAR: &str = "UZ_TRACE_BRANCH";
/// The file the token is in; empty or missing until drive is let in.
const TOKEN_VAR: &str = "UZ_TRACE_TOKEN";

/// The most of one tool output a session keeps.
const OUTPUT_CHARS: usize = 2000;
/// The most a session's export may weigh; the API takes 2 MB a request.
const EXPORT_BYTES: usize = 1_500_000;
/// The most commands an update lists.
const RAN_LINES: usize = 30;

/// The turn runs on `model` now.
pub(in crate::chat) fn set_agent(model: &str) {
    *AGENT.lock().unwrap_or_else(|e| e.into_inner()) = model.to_string();
}

/// `uz <model>`.
pub(super) fn agent() -> String {
    let model = AGENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match model.is_empty() {
        true => "uz".into(),
        false => format!("uz {model}"),
    }
}

/// The trailers every commit on `package` carries, the agent's last.
fn trailers(package: &Value, agent: &str) -> String {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let mut lines = vec![
        format!("Work-Package: {}", text(&package["key"])),
        format!("Approved-by: {}", who(package, &package["approved_by"])),
        format!("Approved-sha: {}", text(&package["approved_sha"])),
        format!("Agent: {agent}"),
    ];
    for link in package["links"].as_array().into_iter().flatten() {
        if link["kind"] == "forgejo_issue" {
            lines.push(format!("Refs: {}", text(&link["target"])));
        }
    }
    lines.join("\n")
}

/// A turn on `package` starts: its commits carry its trailers, the ones it
/// makes are noted afresh, and what it pushes to `forge` goes to its branch.
pub(super) fn begin(package: &Value, forge: &str) {
    forget();
    *GOES.lock().unwrap_or_else(|e| e.into_inner()) = Some((forge.to_string(), branch(package)));
    if let Some(file) = commits_file() {
        let _ = std::fs::create_dir_all(file.parent().unwrap_or(Path::new("/")));
        let _ = std::fs::write(&file, "");
    }
    *TRAILERS.lock().unwrap_or_else(|e| e.into_inner()) = Some(trailers(package, &agent()));
}

/// The branch the work on `key`, the package the turn is on, goes to.
pub(super) fn goes_to(key: &str) -> String {
    let goes = GOES.lock().unwrap_or_else(|e| e.into_inner()).clone();
    goes.map_or_else(|| key.to_lowercase(), |(_, branch)| branch)
}

/// The turn on a package is over: no trailers from here on, and nothing to
/// push with.
pub(super) fn end() {
    *TRAILERS.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *GOES.lock().unwrap_or_else(|e| e.into_inner()) = None;
    forget();
}

fn forget() {
    *TOKEN.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if let Some(file) = token_file() {
        let _ = std::fs::remove_file(file);
    }
}

/// The board let drive in: git pushes with what it gave from here on.
pub(super) fn let_in(way: &Way) -> Result<()> {
    let token = way.token.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        bail!("the board gave no token to push with");
    }
    *GOES.lock().unwrap_or_else(|e| e.into_inner()) = Some((way.forge.clone(), way.branch.clone()));
    let file = token_file().context("no state directory to keep it in")?;
    write_token(&file, token).with_context(|| format!("writing {}", file.display()))?;
    *TOKEN.lock().unwrap_or_else(|e| e.into_inner()) = Some(token.to_string());
    Ok(())
}

/// Writes the token where only this user reads it.
fn write_token(file: &Path, token: &str) -> std::io::Result<()> {
    let dir = file.parent().unwrap_or(Path::new("/"));
    std::fs::create_dir_all(dir)?;
    // Made for its owner alone, and in place at once.
    let mut new = tempfile::NamedTempFile::new_in(dir)?;
    std::io::Write::write_all(&mut new, token.as_bytes())?;
    new.persist(file)?;
    Ok(())
}

/// `text` without the token, for what goes on the board.
pub(super) fn hide(text: &str) -> String {
    match &*TOKEN.lock().unwrap_or_else(|e| e.into_inner()) {
        Some(token) => text.replace(token.as_str(), "***"),
        None => text.to_string(),
    }
}

/// Whether the token is in `content`.
pub(super) fn gives_away(content: &[u8]) -> bool {
    let token = TOKEN.lock().unwrap_or_else(|e| e.into_inner());
    token.as_ref().is_some_and(|token| {
        content
            .windows(token.len().max(1))
            .any(|at| at == token.as_bytes())
    })
}

fn trailers_now() -> Option<String> {
    let trailers = TRAILERS.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
    // The model may have changed since the turn began.
    let agent = agent();
    Some(
        trailers
            .lines()
            .map(|l| match l.starts_with("Agent: ") {
                true => format!("Agent: {agent}"),
                false => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Where this process notes the commits of a package turn.
fn commits_file() -> Option<PathBuf> {
    super::super::state_dir().map(|d| {
        d.join("drive-trace")
            .join(format!("{}.commits", std::process::id()))
    })
}

/// Where the token of this uz's turn is. Named by its seat, so one that was
/// cut off leaves none behind once it's back.
fn token_file() -> Option<PathBuf> {
    let name = format!("{}.token", super::seat().nth);
    super::super::state_dir().map(|d| d.join("drive-trace").join(name))
}

/// Where uz's hooks live.
fn hooks_dir() -> Option<PathBuf> {
    super::super::state_dir().map(|d| d.join("drive-hooks"))
}

/// Every hook name git runs on a client, each forwarded to the repo's own.
const HOOKS: &[&str] = &[
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "pre-push",
    "reference-transaction",
    "push-to-checkout",
    "pre-auto-gc",
    "post-rewrite",
    "sendemail-validate",
    "post-index-change",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
];

/// The one script every hook name runs.
const HOOK: &str = r#"#!/bin/sh
# uz --drive (uzcode/uzcode#229): a commit on a work package carries its
# trailers and is noted for the package, and a push to the forge goes as
# drive, to the package's branch. Every hook then runs the repo's own.
name=${0##*/}
n=${GIT_CONFIG_COUNT:-1}
own=$(GIT_CONFIG_COUNT=$((n - 1)) git config --type=path --get core.hooksPath 2>/dev/null) ||
    own=$(git rev-parse --git-common-dir 2>/dev/null)/hooks
case $own in "$UZ_TRACE_HOOKS" | /hooks) own= ;; esac
run_own() {
    [ -n "$own" ] && [ -x "$own/$name" ] || return 0
    "$own/$name" "$@"
}
case $name in
prepare-commit-msg)
    if [ -n "$UZ_TRACE_TOKEN" ] && [ -s "$UZ_TRACE_TOKEN" ] &&
        git diff --cached --text | grep -qF -f "$UZ_TRACE_TOKEN"; then
        echo "uz: this commit has drive's token for the forge in it; take it out" >&2
        exit 1
    fi
    run_own "$@" || exit
    [ -n "$UZ_TRACE_TRAILERS" ] || exit 0
    printf '%s\n' "$UZ_TRACE_TRAILERS" | while IFS= read -r trailer; do
        [ -z "$trailer" ] ||
            git interpret-trailers --in-place --if-exists addIfDifferent --trailer "$trailer" "$1" ||
            exit
    done
    ;;
post-commit)
    [ -z "$UZ_TRACE_COMMITS" ] ||
        printf '%s\t%s\n' "$(git rev-parse --show-toplevel)" "$(git rev-parse HEAD)" >>"$UZ_TRACE_COMMITS"
    run_own "$@"
    ;;
pre-push)
    refs=$(cat)
    host=${UZ_TRACE_FORGE#*://}
    case $2 in
    # A repository on this machine.
    /* | ./* | ../* | file:*) ;;
    "${UZ_TRACE_FORGE:-none}"/*)
        printf '%s\n' "$refs" | while read -r _ _ ref _; do
            [ -z "$ref" ] || [ "$ref" = "refs/heads/$UZ_TRACE_BRANCH" ] || {
                echo "uz: drive pushes to $UZ_TRACE_BRANCH there, not to $ref: handing in the package opens a pull request from it" >&2
                exit 1
            }
        done || exit
        ;;
    *"${host:-none}"[:/]*)
        echo "uz: drive pushes as its own account, to $UZ_TRACE_FORGE/<owner>/<name>.git, not to $2" >&2
        exit 1
        ;;
    esac
    printf '%s' "${refs:+$refs
}" | run_own "$@"
    ;;
*)
    [ -n "$own" ] && [ -x "$own/$name" ] || exit 0
    exec "$own/$name" "$@"
    ;;
esac
"#;

/// Writes the hooks into `dir`, each name the same script; whether they're
/// all there.
fn write_hooks(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    HOOKS.iter().all(|name| {
        let file = dir.join(name);
        std::fs::read_to_string(&file).ok().as_deref() == Some(HOOK)
            || (std::fs::write(&file, HOOK).is_ok()
                && std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).is_ok())
    })
}

/// uz's hooks, written once; `None` when they can't be.
fn hooks() -> Option<&'static Path> {
    static HOOKS_AT: OnceLock<Option<PathBuf>> = OnceLock::new();
    HOOKS_AT
        .get_or_init(|| hooks_dir().filter(|d| write_hooks(d)))
        .as_deref()
}

/// What a package turn's commands get.
struct Turn<'a> {
    trailers: String,
    hooks: &'a Path,
    commits: PathBuf,
    token: PathBuf,
    forge: String,
    branch: String,
}

/// git's answer when it asks who to push as.
const CREDENTIAL: &str = "!f() { [ \"$1\" = get ] && [ -s \"$UZ_TRACE_TOKEN\" ] || return 0; \
     printf 'username=uz-drive\\npassword=%s\\n' \"$(cat \"$UZ_TRACE_TOKEN\")\"; }; f";

/// The git settings of a package turn. An empty value drops what the user's
/// own config says before it. The hooks go last: they look for the repo's
/// own in what's left without the last one.
fn settings(turn: &Turn) -> [(String, OsString); 4] {
    let forge = &turn.forge;
    [
        (format!("http.{forge}.extraHeader"), "".into()),
        (format!("credential.{forge}.helper"), "".into()),
        (format!("credential.{forge}.helper"), CREDENTIAL.into()),
        ("core.hooksPath".into(), turn.hooks.as_os_str().to_owned()),
    ]
}

/// Sets a command's environment for the package turn, if one is on: git
/// runs uz's hooks with the trailers, and pushes as drive; between package
/// turns, what it set goes back to uz's own.
pub(super) fn env(env: &mut Vec<(OsString, OsString)>) {
    let goes = GOES.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let on = trailers_now().and_then(|trailers| {
        let (forge, branch) = goes?;
        Some(Turn {
            trailers,
            hooks: hooks()?,
            commits: commits_file()?,
            token: token_file()?,
            forge,
            branch,
        })
    });
    env_in(env, on, |k| std::env::var_os(k));
}

fn env_in(
    env: &mut Vec<(OsString, OsString)>,
    on: Option<Turn>,
    own: impl Fn(&str) -> Option<OsString>,
) {
    let set = |env: &mut Vec<(OsString, OsString)>, key: &str, value: Option<OsString>| {
        env.retain(|(k, _)| k != key);
        if let Some(value) = value {
            env.push((key.into(), value));
        }
    };
    // uz's entries go after the ones uz itself was started with.
    let base: usize = own("GIT_CONFIG_COUNT")
        .and_then(|n| n.to_str()?.parse().ok())
        .unwrap_or(0);
    let at = |i: usize| {
        (
            format!("GIT_CONFIG_KEY_{}", base + i),
            format!("GIT_CONFIG_VALUE_{}", base + i),
        )
    };
    match on {
        Some(turn) => {
            let settings = settings(&turn);
            let count = base + settings.len();
            set(env, "GIT_CONFIG_COUNT", Some(count.to_string().into()));
            for (i, (name, to)) in settings.into_iter().enumerate() {
                let (key, value) = at(i);
                set(env, &key, Some(name.into()));
                set(env, &value, Some(to));
            }
            for (var, to) in [
                (HOOKS_VAR, turn.hooks.as_os_str().to_owned()),
                (TRAILERS_VAR, turn.trailers.into()),
                (COMMITS_VAR, turn.commits.into_os_string()),
                (FORGE_VAR, turn.forge.into()),
                (BRANCH_VAR, turn.branch.into()),
                (TOKEN_VAR, turn.token.into_os_string()),
            ] {
                set(env, var, Some(to));
            }
        }
        None => {
            let get = |key: &str| env.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone());
            let ours = get(HOOKS_VAR).is_some();
            let count: usize = get("GIT_CONFIG_COUNT")
                .and_then(|n| n.to_str()?.parse().ok())
                .unwrap_or(0);
            if ours {
                set(env, "GIT_CONFIG_COUNT", own("GIT_CONFIG_COUNT"));
                for i in 0..count.saturating_sub(base) {
                    let (key, value) = at(i);
                    set(env, &key, own(&key));
                    set(env, &value, own(&value));
                }
            }
            for var in [
                HOOKS_VAR,
                TRAILERS_VAR,
                COMMITS_VAR,
                FORGE_VAR,
                BRANCH_VAR,
                TOKEN_VAR,
            ] {
                set(env, var, own(var));
            }
        }
    }
}

/// A commit the turn made.
#[derive(Debug, PartialEq)]
pub(super) struct Made {
    /// `owner/name@sha`.
    pub target: String,
    /// It's on a remote.
    pub pushed: bool,
}

pub(super) fn git(dir: &str, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// `owner/name` of the repo at `dir`, from its `origin`.
pub(super) fn repo_of(dir: &str) -> Option<String> {
    let url = git(dir, &["config", "--get", "remote.origin.url"])?;
    let (_, owner, name) = super::parse_scope(&url)?;
    Some(format!("{}/{}", owner?, name?))
}

/// The commits on `key` the turn made and still has: each carries the
/// package's trailer and is on a branch, pushed or not. One it amended or
/// rebased away is gone.
pub(super) fn made(key: &str) -> Vec<Made> {
    let Some(text) = commits_file().and_then(|f| std::fs::read_to_string(f).ok()) else {
        return Vec::new();
    };
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for (dir, sha) in text.lines().filter_map(|l| l.split_once('\t')) {
        if seen.contains(&sha) {
            continue;
        }
        seen.push(sha);
        let format = "--format=%(trailers:key=Work-Package,valueonly)";
        let carries = git(dir, &["log", "-1", format, sha])
            .is_some_and(|t| t.lines().any(|v| v.trim() == key));
        let on_branch = |refs: &str| {
            git(dir, &["for-each-ref", "--count=1", "--contains", sha, refs])
                .is_some_and(|r| !r.is_empty())
        };
        if !carries || !on_branch("refs/heads") && !on_branch("refs/remotes") {
            continue;
        }
        let Some(repo) = repo_of(dir) else {
            continue;
        };
        out.push(Made {
            target: format!("{repo}@{sha}"),
            pushed: on_branch("refs/remotes"),
        });
    }
    out
}

/// What the turns on a package left, for the uz that takes it over.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Left {
    /// The newest commit in each repo that's on a remote, with its branches:
    /// `owner/name@sha on origin/wp-7`.
    pub pushed: Vec<String>,
    /// The commits only this machine has: `sha in <dir>`.
    pub unpushed: Vec<String>,
    /// The checkouts with changes nobody committed, not all of them this
    /// turn's, maybe.
    pub uncommitted: Vec<String>,
}

/// The checkouts `dirs` are in, and those this turn committed in, each once.
pub(super) fn tops(dirs: &[PathBuf]) -> Vec<String> {
    let noted = commits_file()
        .and_then(|f| std::fs::read_to_string(f).ok())
        .unwrap_or_default();
    let mut tops: Vec<String> = dirs
        .iter()
        .filter_map(|d| git(&d.to_string_lossy(), &["rev-parse", "--show-toplevel"]))
        .chain(
            noted
                .lines()
                .filter_map(|l| Some(l.split_once('\t')?.0.to_string())),
        )
        .collect();
    tops.sort_unstable();
    tops.dedup();
    tops
}

/// What the turns on `key` left in the checkouts `dirs` are in, and in
/// those this turn committed in.
pub(super) fn left(key: &str, dirs: &[PathBuf]) -> Left {
    let mut left = Left::default();
    for top in &tops(dirs) {
        left_in(top, key, &mut left);
    }
    left
}

fn left_in(dir: &str, key: &str, left: &mut Left) {
    // Whichever turn made them: by the trailer, not by what this one noted.
    let grep = format!("--grep=^Work-Package: {key}$");
    let log = |args: &[&str]| {
        let args = [&["log", "--format=%h", &grep], args].concat();
        git(dir, &args).unwrap_or_default()
    };
    for sha in log(&["--branches", "HEAD", "--not", "--remotes"]).lines() {
        left.unpushed.push(format!("{sha} in {dir}"));
    }
    let newest = log(&["-1", "--remotes"]);
    if !newest.is_empty() {
        let refs = git(
            dir,
            &[
                "for-each-ref",
                "--format=%(refname:lstrip=2)",
                "--contains",
                &newest,
                "refs/remotes",
            ],
        )
        .unwrap_or_default();
        let on: Vec<&str> = refs.lines().filter(|r| !r.ends_with("/HEAD")).collect();
        left.pushed.push(format!(
            "{}@{newest} on {}",
            repo_of(dir).unwrap_or_else(|| dir.to_string()),
            on.join(", ")
        ));
    }
    if git(dir, &["status", "--porcelain"]).is_some_and(|s| !s.is_empty()) {
        left.uncommitted.push(dir.to_string());
    }
}

/// A string cut to `max` chars, saying how much was left out.
fn cut(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!(
            "{}\n… ({} more chars cut)",
            &text[..at],
            text[at..].chars().count()
        ),
        None => text.to_string(),
    }
}

/// The export as it goes on the board: each tool output cut to `max`
/// chars.
fn cut_outputs(export: &Value, max: usize) -> Value {
    let mut export = export.clone();
    for m in export["messages"].as_array_mut().into_iter().flatten() {
        if m["role"] != "tool" {
            continue;
        }
        let content = match &m["content"] {
            Value::String(s) => cut(s, max),
            Value::Array(parts) => cut(
                &parts
                    .iter()
                    .filter_map(|p| p["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n"),
                max,
            ),
            _ => continue,
        };
        m["content"] = Value::String(content);
    }
    export
}

/// The session `export` as it's attached: each tool output cut to
/// [`OUTPUT_CHARS`], shorter still while it weighs over [`EXPORT_BYTES`].
pub(super) fn export(export: &Value) -> Value {
    // Nothing the turn saw of its token goes on the board.
    let hidden = serde_json::from_str(&hide(&export.to_string()));
    let export = &hidden.unwrap_or_else(|_| export.clone());
    for max in [OUTPUT_CHARS, 200, 0] {
        let cut = cut_outputs(export, max);
        if cut.to_string().len() <= EXPORT_BYTES {
            return cut;
        }
    }
    // Words alone, and only the latest that fit.
    let mut cut = cut_outputs(export, 0);
    if let Some(messages) = cut["messages"].as_array_mut() {
        while messages.len() > 1 && json!(messages).to_string().len() > EXPORT_BYTES {
            messages.remove(0);
        }
    }
    cut
}

/// What ran in a session: its commands, the files it wrote, the tasks it
/// handed off, what it took so far, and the commits it made; a few lines.
pub(super) fn ran(export: &Value, made: &[Made]) -> String {
    let mut commands = Vec::new();
    let mut files = Vec::new();
    let mut tasks = 0;
    for m in export["messages"].as_array().into_iter().flatten() {
        for call in m["tool_calls"].as_array().into_iter().flatten() {
            let args: Value = call["function"]["arguments"]
                .as_str()
                .and_then(|a| serde_json::from_str(a).ok())
                .unwrap_or_default();
            let arg = |k: &str| args[k].as_str().unwrap_or_default().to_string();
            match call["function"]["name"].as_str().unwrap_or_default() {
                "bash" => commands.push(super::redact(&super::one_line(&arg("command")))),
                "write_file" | "edit_file" if !files.contains(&arg("path")) => {
                    files.push(arg("path"))
                }
                "task" => tasks += 1,
                _ => {}
            }
        }
    }
    let mut out = String::new();
    let plural = |n: usize, one: &str| match n {
        1 => format!("1 {one}"),
        n => format!("{n} {one}s"),
    };
    out += &format!(
        "ran {}, wrote {}, handed off {}\n",
        plural(commands.len(), "command"),
        plural(files.len(), "file"),
        plural(tasks, "task")
    );
    if let Some(took) = crate::work::stats::line(&export["stats"]) {
        out += &format!("took {took}\n");
    }
    for c in commands.iter().take(RAN_LINES) {
        out += &format!("$ {}\n", super::cut(c, 200));
    }
    if commands.len() > RAN_LINES {
        out += &format!("… and {} more\n", commands.len() - RAN_LINES);
    }
    if !files.is_empty() {
        out += &format!("wrote {}\n", files.join(", "));
    }
    let pushed: Vec<&str> = made
        .iter()
        .filter(|m| m.pushed)
        .map(|m| m.target.as_str())
        .collect();
    let kept: Vec<&str> = made
        .iter()
        .filter(|m| !m.pushed)
        .map(|m| m.target.as_str())
        .collect();
    if !pushed.is_empty() {
        out += &format!("pushed {}\n", pushed.join(", "));
    }
    if !kept.is_empty() {
        out += &format!("committed, not pushed: {}\n", kept.join(", "));
    }
    hide(out.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package() -> Value {
        json!({
            "key": "WP-42", "approved_by": "u1", "approved_sha": "ab12",
            "people": {"u1": "evgnomon"},
            "links": [
                {"kind": "forgejo_issue", "target": "uzcode/uzcode#229"},
                {"kind": "commit", "target": "uzcode/uzcode@abcdef1"},
            ],
        })
    }

    #[test]
    fn the_trailers_name_the_package_its_approver_and_the_agent() {
        assert_eq!(
            trailers(&package(), "uz anthropic/claude-opus-5.5"),
            "Work-Package: WP-42\nApproved-by: evgnomon\nApproved-sha: ab12\n\
             Agent: uz anthropic/claude-opus-5.5\nRefs: uzcode/uzcode#229"
        );
    }

    #[test]
    fn git_runs_uz_hooks_only_on_a_package_turn() {
        let get = |env: &[(OsString, OsString)], k: &str| {
            env.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.to_string_lossy().into_owned())
        };
        let hooks = Path::new("/state/drive-hooks");
        let on = || {
            Some(Turn {
                trailers: "Work-Package: WP-1".into(),
                hooks,
                commits: "/c".into(),
                token: "/t".into(),
                forge: "https://git.example.com".into(),
                branch: "wp-1".into(),
            })
        };
        // Started with one entry of its own, uz's goes second.
        let own = |k: &str| match k {
            "GIT_CONFIG_COUNT" => Some(OsString::from("1")),
            "GIT_CONFIG_KEY_0" => Some("user.name".into()),
            "GIT_CONFIG_VALUE_0" => Some("me".into()),
            _ => None,
        };
        let mut env: Vec<(OsString, OsString)> = vec![
            ("GIT_CONFIG_COUNT".into(), "1".into()),
            ("GIT_CONFIG_KEY_0".into(), "user.name".into()),
            ("GIT_CONFIG_VALUE_0".into(), "me".into()),
        ];
        env_in(&mut env, on(), own);
        assert_eq!(get(&env, "GIT_CONFIG_COUNT").as_deref(), Some("5"));
        assert_eq!(
            get(&env, "GIT_CONFIG_KEY_2").as_deref(),
            Some("credential.https://git.example.com.helper")
        );
        assert_eq!(get(&env, "GIT_CONFIG_VALUE_2").as_deref(), Some(""));
        // Last, so that the hooks find the repo's own without it.
        assert_eq!(
            get(&env, "GIT_CONFIG_KEY_4").as_deref(),
            Some("core.hooksPath")
        );
        assert_eq!(
            get(&env, "GIT_CONFIG_VALUE_4").as_deref(),
            Some("/state/drive-hooks")
        );
        assert_eq!(get(&env, BRANCH_VAR).as_deref(), Some("wp-1"));
        assert_eq!(
            get(&env, TRAILERS_VAR).as_deref(),
            Some("Work-Package: WP-1")
        );
        env_in(&mut env, None, own);
        assert_eq!(get(&env, "GIT_CONFIG_COUNT").as_deref(), Some("1"));
        for i in 1..5 {
            assert_eq!(get(&env, &format!("GIT_CONFIG_KEY_{i}")), None);
            assert_eq!(get(&env, &format!("GIT_CONFIG_VALUE_{i}")), None);
        }
        assert_eq!(get(&env, TOKEN_VAR), None);
        assert_eq!(get(&env, "GIT_CONFIG_VALUE_0").as_deref(), Some("me"));
        assert_eq!(get(&env, TRAILERS_VAR), None);
        assert_eq!(get(&env, HOOKS_VAR), None);
        // Nothing of uz's there: a command's own git config stays.
        let mut env: Vec<(OsString, OsString)> = vec![("GIT_CONFIG_COUNT".into(), "3".into())];
        env_in(&mut env, None, |_| None);
        assert_eq!(get(&env, "GIT_CONFIG_COUNT").as_deref(), Some("3"));
    }

    /// The hooks, run by git itself: a commit gets the trailers and is
    /// noted; the repo's own hooks still run; a turn on no package adds
    /// nothing.
    #[test]
    fn a_commit_on_a_package_carries_its_trailers() {
        let tmp = std::env::temp_dir().join(format!("uz-trace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let (repo, hooks) = (tmp.join("repo"), tmp.join("hooks"));
        std::fs::create_dir_all(&repo).unwrap();
        assert!(write_hooks(&hooks));
        let run = |args: &[&str], env: &[(&str, &str)]| {
            let out = Command::new("git")
                .current_dir(&repo)
                .args(args)
                // Run by a uz that drives, the test has that one's.
                .env_remove(TRAILERS_VAR)
                .envs(env.iter().copied())
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        run(&["init", "-q"], &[]);
        run(&["config", "user.email", "a@b"], &[]);
        run(&["config", "user.name", "a"], &[]);
        // The repo's own commit-msg hook, which must still run.
        let own = repo.join(".git/hooks/commit-msg");
        std::fs::write(&own, "#!/bin/sh\necho 'Own: yes' >>\"$1\"\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o755)).unwrap();
        let commits = tmp.join("commits");
        let hooks_s = hooks.to_string_lossy().into_owned();
        let commits_s = commits.to_string_lossy().into_owned();
        let env = [
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "core.hooksPath"),
            ("GIT_CONFIG_VALUE_0", hooks_s.as_str()),
            (HOOKS_VAR, hooks_s.as_str()),
            (COMMITS_VAR, commits_s.as_str()),
            (
                TRAILERS_VAR,
                "Work-Package: WP-42\nAgent: uz m\nRefs: uzcode/uzcode#229",
            ),
        ];
        run(
            &[
                "commit",
                "-q",
                "--no-verify",
                "--allow-empty",
                "-s",
                "-m",
                "trace",
            ],
            &env,
        );
        let message = run(&["log", "-1", "--format=%B"], &[]);
        assert!(
            message.contains(
                "Signed-off-by: a <a@b>\nWork-Package: WP-42\nAgent: uz m\nRefs: uzcode/uzcode#229"
            ),
            "{message}"
        );
        let head = run(&["rev-parse", "HEAD"], &[]);
        let noted = std::fs::read_to_string(&commits).unwrap();
        assert!(noted.trim_end().ends_with(head.trim()), "{noted}");
        // Without --no-verify the repo's own commit-msg runs, and an
        // amend doesn't add the trailers twice.
        run(
            &["commit", "-q", "--amend", "--allow-empty", "--no-edit"],
            &env,
        );
        let message = run(&["log", "-1", "--format=%B"], &[]);
        assert_eq!(message.matches("Work-Package").count(), 1, "{message}");
        assert!(message.contains("Own: yes"), "{message}");
        let mut quiet = env.to_vec();
        quiet.retain(|(k, _)| *k != TRAILERS_VAR);
        run(&["commit", "-q", "--allow-empty", "-m", "plain"], &quiet);
        let message = run(&["log", "-1", "--format=%B"], &[]);
        assert!(!message.contains("Work-Package"), "{message}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A push to the forge goes as drive and to the package's branch only;
    /// what goes elsewhere is no business of the hook's.
    #[test]
    fn a_push_to_the_forge_goes_to_the_packages_branch_as_drive() {
        let tmp = tempfile::tempdir().unwrap();
        let hooks = tmp.path().join("hooks");
        assert!(write_hooks(&hooks));
        let push = |url: &str, to: &str| {
            use std::io::Write;
            let mut hook = Command::new("sh")
                .arg(hooks.join("pre-push"))
                .args(["origin", url])
                .current_dir(tmp.path())
                .env(FORGE_VAR, "https://git.example.com")
                .env(BRANCH_VAR, "wp-7")
                .env(HOOKS_VAR, &hooks)
                .stdin(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let line = format!("refs/heads/x 1111 {to} 0000\n");
            let mut stdin = hook.stdin.take().unwrap();
            stdin.write_all(line.as_bytes()).unwrap();
            drop(stdin);
            hook.wait().unwrap().success()
        };
        let forge = "https://git.example.com/a/b.git";
        assert!(push(forge, "refs/heads/wp-7"));
        for to in ["main", "master", "trunk", "wp-70"] {
            assert!(!push(forge, &format!("refs/heads/{to}")), "{to}");
        }
        assert!(!push(forge, "refs/tags/v1"));
        for url in [
            "https://ada:hunter2@git.example.com/a/b.git",
            "git@git.example.com:a/b.git",
            "ssh://git@git.example.com:2222/a/b.git",
        ] {
            assert!(!push(url, "refs/heads/wp-7"), "{url}");
        }
        for url in ["/src/git.example.com/a/b", "https://github.com/a/b.git"] {
            assert!(push(url, "refs/heads/other"), "{url}");
        }
    }

    /// git asks drive's file, not the user's own helper, and the token goes
    /// in no commit.
    #[test]
    fn git_has_drives_token_and_no_commit_gets_it() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let (repo, hooks) = (tmp.path().join("repo"), tmp.path().join("hooks"));
        std::fs::create_dir_all(&repo).unwrap();
        assert!(write_hooks(&hooks));
        let token = tmp.path().join("trace/1.token");
        write_token(&token, "s3cr3tt0k3n").unwrap();
        let mode = std::fs::metadata(&token).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
        let global = tmp.path().join("gitconfig");
        std::fs::write(
            &global,
            "[user]\nname = a\nemail = a@b\n[credential]\n\
             helper = \"!f() { echo username=ada; echo password=hunter2; }; f\"\n",
        )
        .unwrap();
        let mut env = Vec::new();
        let turn = Turn {
            trailers: "Work-Package: WP-7".into(),
            hooks: &hooks,
            commits: tmp.path().join("commits"),
            token,
            forge: "https://git.example.com".into(),
            branch: "wp-7".into(),
        };
        env_in(&mut env, Some(turn), |_| None);
        let run = |args: &[&str], stdin: &str| {
            use std::io::Write;
            let mut git = Command::new("git")
                .current_dir(&repo)
                .args(args)
                .envs(env.iter().cloned())
                .env("GIT_CONFIG_GLOBAL", &global)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut to = git.stdin.take().unwrap();
            to.write_all(stdin.as_bytes()).unwrap();
            drop(to);
            let out = git.wait_with_output().unwrap();
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        };
        assert!(run(&["init", "-q"], "").0);
        let ask = |host: &str| {
            let asked = format!("protocol=https\nhost={host}\n\n");
            run(&["credential", "fill"], &asked).1
        };
        let forge = ask("git.example.com");
        let login = format!("username={LOGIN}\npassword=s3cr3tt0k3n");
        assert!(forge.contains(&login), "{forge}");
        // Anywhere else, the user's own answers as ever.
        assert!(ask("github.com").contains("username=ada"));

        std::fs::write(repo.join("notes"), "it is s3cr3tt0k3n\n").unwrap();
        assert!(run(&["add", "notes"], "").0);
        assert!(!run(&["commit", "-q", "--no-verify", "-m", "notes"], "").0);
        std::fs::write(repo.join("notes"), "it is a secret\n").unwrap();
        assert!(run(&["add", "notes"], "").0);
        assert!(run(&["commit", "-q", "-m", "notes"], "").0);
    }

    /// WP-48's first commit was only in one pod's checkout: what isn't on a
    /// remote is seen, whichever turn made it, and what is names its branch.
    #[test]
    fn sees_what_only_this_machine_has() {
        let tmp = std::env::temp_dir().join(format!("uz-left-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let run = |dir: &Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(dir)
                .args(["-c", "user.name=a", "-c", "user.email=a@b"])
                .args(args)
                .env_remove("GIT_CONFIG_COUNT")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
        };
        run(&tmp, &["init", "-q", "--bare", "remote"]);
        run(&tmp, &["init", "-q", "-b", "main", "repo"]);
        let repo = tmp.join("repo");
        run(&repo, &["remote", "add", "origin", "../remote"]);
        let commit = |message: &str| run(&repo, &["commit", "-q", "--allow-empty", "-m", message]);
        commit("another package's\n\nWork-Package: WP-48");
        commit("mine\n\nWork-Package: WP-4");
        let see = || {
            let mut left = Left::default();
            left_in(&repo.to_string_lossy(), "WP-4", &mut left);
            left
        };
        let left = see();
        assert_eq!(left.unpushed.len(), 1, "{left:?}");
        assert!(left.pushed.is_empty() && left.uncommitted.is_empty());

        run(&repo, &["push", "-q", "origin", "HEAD:refs/heads/wp-4"]);
        std::fs::write(repo.join("new"), "x").unwrap();
        let left = see();
        assert!(left.unpushed.is_empty(), "{left:?}");
        assert_eq!(left.pushed.len(), 1);
        assert!(left.pushed[0].ends_with(" on origin/wp-4"), "{left:?}");
        assert_eq!(left.uncommitted.len(), 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_session_keeps_its_commands_and_cuts_their_output() {
        let call = |name: &str, args: Value| json!({"function": {"name": name, "arguments": args.to_string()}});
        let export = json!({"messages": [
            {"role": "user", "content": "go"},
            {"role": "assistant", "tool_calls": [
                call("bash", json!({"command": "make test TOKEN=hunter2"})),
                call("edit_file", json!({"path": "a.rs"})),
                call("edit_file", json!({"path": "a.rs"})),
            ]},
            {"role": "tool", "content": "x".repeat(5000)},
        ]});
        let cut = super::export(&export);
        let output = cut["messages"][2]["content"].as_str().unwrap();
        assert!(output.starts_with(&"x".repeat(OUTPUT_CHARS)));
        assert!(output.ends_with("(3000 more chars cut)"), "{output}");
        let made = [
            Made {
                target: "uzcode/uzcode@abc1234".into(),
                pushed: true,
            },
            Made {
                target: "uzcode/uzcode@def5678".into(),
                pushed: false,
            },
        ];
        assert_eq!(
            ran(&export, &made),
            "ran 1 command, wrote 1 file, handed off 0 tasks\n\
             $ make test TOKEN=***\nwrote a.rs\npushed uzcode/uzcode@abc1234\n\
             committed, not pushed: uzcode/uzcode@def5678"
        );
    }
}
