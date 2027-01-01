// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What a turn on a package uses, and what happens once the package's
//! budget is gone (ADR-0005; the board's side is `lib/api/src/work/budgets.rs`).
//!
//! A package may use so much working time, so many tokens, or both. While a
//! turn is on it, uz looks every few seconds at what the turn has used
//! ([`past`], beside the turn) and tells the board every minute, which adds
//! up all turns: a uz that's stopped halfway loses a minute at most. The
//! answer brings what's left, so a budget someone changes counts at once.
//!
//! Past the budget the turn is stopped where it is, in code. What it did is
//! kept ([`save`]): in uz's own checkouts what's changed is committed and
//! pushed to the package's branch, never forced; in a person's nothing is
//! touched, and the question on the board says where it is. The board asks how
//! to go on.

use serde_json::Value;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::super::{elapsed, short, state_dir, stats};
use super::{note, packages, seat::seat, trace};

/// How often the turn is measured, and how often the board hears of it.
const LOOK: Duration = Duration::from_secs(5);
const REPORT: Duration = Duration::from_secs(60);
/// How often the last report of a turn is tried.
const TRIES: u32 = 3;
/// How long one git command may take as the work is kept.
const GIT_WAIT: Duration = Duration::from_secs(120);
/// The biggest new file that's kept on a branch.
const FILE_BYTES: u64 = 5_000_000;

/// The package turn being measured.
#[derive(Clone)]
struct Turn {
    key: String,
    /// Its name on the board: when it began, and which uz it is.
    name: String,
    since: Instant,
    /// The tokens this process had used when it began.
    before: u64,
    /// What this turn may use; `None` is no limit.
    may_ms: Option<i64>,
    may_tokens: Option<i64>,
    /// Where it was as the budget ran out.
    dir: Option<PathBuf>,
}

static TURN: Mutex<Option<Turn>> = Mutex::new(None);

/// The turn was stopped as its package's budget ran out.
static OVER: AtomicBool = AtomicBool::new(false);

fn turn() -> std::sync::MutexGuard<'static, Option<Turn>> {
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

impl Turn {
    /// The working time, in milliseconds, and the tokens it took so far.
    fn used(&self) -> (i64, i64) {
        let tokens = stats::tokens().saturating_sub(self.before);
        (stats::ms(self.since) as i64, tokens as i64)
    }

    /// How long until it's worth another look; `None` once a budget is gone.
    fn wait(&self) -> Option<Duration> {
        let (ms, tokens) = self.used();
        if self.may_tokens.is_some_and(|may| tokens >= may) {
            return None;
        }
        match self.may_ms.map(|may| may - ms) {
            Some(..=0) => None,
            Some(left) => Some(LOOK.min(Duration::from_millis(left as u64))),
            None => Some(LOOK),
        }
    }

    /// Takes on what the board says is left, after `ms` and `tokens`.
    fn allow(&mut self, package: &Value, ms: i64, tokens: i64) {
        self.may_ms = package["left_ms"].as_i64().map(|left| left + ms);
        self.may_tokens = package["left_tokens"].as_i64().map(|left| left + tokens);
    }
}

/// A turn on `package` begins. A board from before budgets says nothing of
/// what's used, so nothing is measured for it.
pub(super) fn begin(package: &Value) {
    OVER.store(false, Ordering::Relaxed);
    let now = chrono::Local::now().format("%Y%m%d-%H%M%S");
    *turn() = package["used_ms"].is_i64().then(|| {
        let mut turn = Turn {
            key: package["key"].as_str().unwrap_or_default().into(),
            name: format!("{now}-{}", seat().name),
            since: Instant::now(),
            before: stats::tokens(),
            may_ms: None,
            may_tokens: None,
            dir: None,
        };
        turn.allow(package, 0, 0);
        turn
    });
}

/// Waits until the package's budget is gone, telling the board meanwhile
/// what the turn uses; forever when no turn is on a package.
pub(in crate::chat) async fn past() {
    let mut told = Instant::now();
    loop {
        let wait = turn().as_ref().map(Turn::wait);
        match wait {
            None => std::future::pending().await,
            Some(None) => break,
            Some(Some(wait)) => tokio::time::sleep(wait).await,
        }
        if told.elapsed() >= REPORT {
            told = Instant::now();
            // Beside the watch: a slow board doesn't hold up the stop.
            tokio::spawn(async { drop(tell().await) });
        }
    }
    if let Some(turn) = turn().as_mut() {
        turn.dir = std::env::current_dir().ok();
    }
    OVER.store(true, Ordering::Relaxed);
}

/// Whether the turn that just ended was stopped by its package's budget.
pub(in crate::chat) fn over() -> bool {
    OVER.load(Ordering::Relaxed)
}

/// Tells the board what the turn has used, and takes on what's left.
async fn tell() -> anyhow::Result<()> {
    let Some(now) = turn().clone() else {
        return Ok(());
    };
    let (ms, tokens) = now.used();
    let package = packages::runner()?
        .used(&now.key, &now.name, ms, tokens)
        .await?;
    if let Some(turn) = turn().as_mut().filter(|t| t.name == now.name) {
        turn.allow(&package, ms, tokens);
    }
    Ok(())
}

/// The turn is over: the board gets what it used in all.
pub(super) async fn end() {
    for left in (0..TRIES).rev() {
        match tell().await {
            Ok(()) => break,
            Err(err) if left == 0 => note(&format!(
                "what the turn used since its last report isn't on the board: {err:#}"
            )),
            Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    }
    *turn() = None;
    OVER.store(false, Ordering::Relaxed);
}

/// Whether nothing is left of `package`'s budget.
pub(super) fn gone(package: &Value) -> bool {
    ["left_ms", "left_tokens"]
        .iter()
        .any(|k| package[k].as_i64().is_some_and(|left| left <= 0))
}

fn count(value: &Value) -> u64 {
    value.as_i64().unwrap_or(0).max(0) as u64
}

/// `2h 00m`, `5.0M tokens`, or both with `join` between them; `None` when
/// neither is given.
fn amounts(ms: &Value, tokens: &Value, join: &str) -> Option<String> {
    let both = [
        ms.as_i64().map(|_| elapsed(count(ms) / 1000)),
        tokens
            .as_i64()
            .map(|_| format!("{} tokens", short(count(tokens)))),
    ];
    let said: Vec<String> = both.into_iter().flatten().collect();
    (!said.is_empty()).then(|| said.join(join))
}

/// What all turns on `package` used: `1h 12m and 23.4M tokens`; `None` from
/// a board that doesn't count.
pub(super) fn used(package: &Value) -> Option<String> {
    amounts(&package["used_ms"], &package["used_tokens"], " and ")
}

/// The line a summary ends with: what the package took, and its budget.
pub(super) fn line(package: &Value) -> Option<String> {
    let budget = amounts(&package["budget_ms"], &package["budget_tokens"], " or ")?;
    Some(format!(
        "Time and tokens so far: {}, on a budget of {budget}.",
        used(package)?
    ))
}

/// What a turn on `package` is told of its budget.
pub(super) fn told(package: &Value) -> String {
    let Some(left) = amounts(&package["left_ms"], &package["left_tokens"], " and ") else {
        return String::new();
    };
    format!(
        "\nIts budget has {left} left, subagents and waiting for commands included. When that's \
         gone, uz stops your turn where it is and parks the package for a person to say how it \
         goes on. So commit as you go, and push each piece that stands on its own.\n"
    )
}

/// What the day has used of its limit, once that's reached: nothing new is
/// taken until the next one.
pub(super) fn paused(board: &Value) -> Option<String> {
    let day = &board["day"];
    if day["paused"] != true {
        return None;
    }
    let limit = amounts(&day["limit_ms"], &day["limit_tokens"], " or ")?;
    let used = amounts(&day["used_ms"], &day["used_tokens"], " and ")?;
    let until = day["ends_at"]
        .as_str()
        .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
        .map(|at| at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M"));
    Some(format!(
        "today's limit of {limit} is reached ({used}); new packages wait until {}",
        until.map_or("tomorrow".into(), |at| at.to_string())
    ))
}

/// Keeps what the turn on `key` did, once its budget is gone, in the
/// checkouts it worked in: the one of its `repo`, where it was, and those it
/// committed in. What the board's question says about it.
pub(super) async fn save(key: &str, repo: Option<&str>) -> String {
    let mut dirs: Vec<PathBuf> = turn()
        .as_ref()
        .and_then(|t| t.dir.clone())
        .into_iter()
        .collect();
    if let Some(repo) = repo {
        dirs.push(packages::Checkouts::find(seat().nth).of(repo));
    }
    let own = state_dir().map(|d| d.join(format!("drive-{}/src", seat().nth)));
    let mut said = Vec::new();
    for top in trace::tops(&dirs) {
        let dir = Path::new(&top);
        if own.as_deref().is_some_and(|own| dir.starts_with(own)) {
            said.extend(save_in(dir, key, &trace::goes_to(key)).await);
        } else {
            said.extend(leave_in(dir, key));
        }
    }
    match said.is_empty() {
        true => "Nothing it changed was left unpushed.".into(),
        false => trace::hide(&format!("Its work is kept: {}.", said.join("; "))),
    }
}

/// What stays as it is in `dir`, a checkout that isn't uz's own.
fn leave_in(dir: &Path, key: &str) -> Option<String> {
    let left = trace::left(key, &[dir.to_path_buf()]);
    let mut what = Vec::new();
    if !left.uncommitted.is_empty() {
        what.push("changes nobody committed".to_string());
    }
    if !left.unpushed.is_empty() {
        what.push(format!("{} commits not pushed", left.unpushed.len()));
    }
    (!what.is_empty()).then(|| {
        format!(
            "{} are in {} on {}",
            what.join(" and "),
            dir.display(),
            seat().machine
        )
    })
}

/// git in `dir`, as a command of the turn: with the package's trailers on
/// what it commits, and waiting on no terminal.
async fn git(dir: &Path, args: &[&str]) -> anyhow::Result<String> {
    let mut env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    super::quiet_env(&mut env);
    let run = tokio::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env_clear()
        .envs(env)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LITERAL_PATHSPECS", "1")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(GIT_WAIT, run).await??;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("{}", err.trim().lines().last().unwrap_or("git failed"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim_end().to_string())
}

/// Commits what's changed in `dir`, one of uz's own checkouts, and pushes it
/// to `branch`, `key`'s, together with what that got elsewhere meanwhile.
/// `None` when there's nothing to keep.
async fn save_in(dir: &Path, key: &str, branch: &str) -> Option<String> {
    let mut left_out = Vec::new();
    if git(dir, &["status", "--porcelain"])
        .await
        .is_ok_and(|s| !s.is_empty())
    {
        let on = git(dir, &["symbolic-ref", "--short", "-q", "HEAD"]).await;
        if on.ok().as_deref() != Some(branch) && git(dir, &["switch", "-c", branch]).await.is_err()
        {
            // There's one by that name, or it's halfway a rebase: it's
            // committed on none, and pushed to the right one.
            let _ = git(dir, &["switch", "--detach"]).await;
        }
        match commit_all(dir, key).await {
            Ok(out) => left_out = out,
            Err(err) => {
                return Some(format!(
                    "changes nobody committed ({err:#}) are in {} on {}",
                    dir.display(),
                    seat().machine
                ));
            }
        }
    }
    let but = match left_out.is_empty() {
        true => String::new(),
        false => format!(
            " (but for {}, still in {} on {})",
            left_out.join(", "),
            dir.display(),
            seat().machine
        ),
    };
    let ahead = git(dir, &["rev-list", "--count", "HEAD", "--not", "--remotes"]).await;
    if ahead.as_deref().unwrap_or("0") == "0" {
        return (!but.is_empty()).then(|| format!("all of it is pushed{but}"));
    }
    let spec = format!("HEAD:refs/heads/{branch}");
    let mut pushed = git(dir, &["push", "origin", &spec]).await;
    if pushed.is_err() && join(dir, branch).await {
        pushed = git(dir, &["push", "origin", &spec]).await;
    }
    let sha = git(dir, &["rev-parse", "--short", "HEAD"]).await;
    let sha = sha.unwrap_or_default();
    Some(match pushed {
        Ok(_) => {
            let repo = trace::repo_of(&dir.to_string_lossy());
            let repo = repo.unwrap_or_else(|| dir.display().to_string());
            format!("{repo}@{sha} on the branch {branch}{but}")
        }
        Err(err) => format!(
            "{sha} in {} on {}, which couldn't be pushed ({err:#})",
            dir.display(),
            seat().machine
        ),
    })
}

/// Merges what the forge has on `branch` into what's checked out in `dir`;
/// whether it could. One that can't be merged leaves things as they were.
async fn join(dir: &Path, branch: &str) -> bool {
    let merged = git(dir, &["fetch", "-q", "origin", branch]).await.is_ok()
        && git(dir, &["merge", "-q", "--no-edit", "FETCH_HEAD"])
            .await
            .is_ok();
    if !merged {
        let _ = git(dir, &["merge", "--abort"]).await;
    }
    merged
}

/// Commits everything that changed in `dir` but for new files that hold a
/// secret by their looks, or are too big to be anyone's work: those are
/// given back.
async fn commit_all(dir: &Path, key: &str) -> anyhow::Result<Vec<String>> {
    git(dir, &["add", "-u"]).await?;
    let new = git(dir, &["ls-files", "-o", "--exclude-standard", "-z"]).await?;
    let (mut take, mut leave) = (Vec::new(), Vec::new());
    for file in new.split('\0').filter(|f| !f.is_empty()) {
        match keeps(&dir.join(file)) {
            true => take.push(file),
            false => leave.push(file.to_string()),
        }
    }
    for some in take.chunks(200) {
        git(dir, &[&["add", "--"], some].concat()).await?;
    }
    if git(dir, &["diff", "--cached", "--quiet"]).await.is_ok() {
        return Ok(leave);
    }
    let message = format!(
        "{key}: as far as it got\n\nCommitted by uz as the package's budget ran out, so nothing \
         is lost. It may be half done and may not build."
    );
    git(dir, &["commit", "--no-verify", "-s", "-q", "-m", &message]).await?;
    Ok(leave)
}

/// Whether a new file may go on a branch by itself.
fn keeps(file: &Path) -> bool {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let name = name.to_lowercase();
    let starts = [".env", "id_rsa", "id_ed25519", "id_ecdsa", "kubeconfig"];
    let ends = [".pem", ".key", ".p12", ".pfx", ".kdbx", ".kubeconfig"];
    let named = [".netrc", ".git-credentials", ".npmrc", ".pgpass"];
    if starts.iter().any(|s| name.starts_with(s))
        || ends.iter().any(|e| name.ends_with(e))
        || named.contains(&name.as_str())
    {
        return false;
    }
    match std::fs::symlink_metadata(file) {
        Ok(meta) if meta.is_symlink() => return true,
        Ok(meta) if meta.is_file() && meta.len() <= FILE_BYTES => {}
        _ => return false,
    }
    let marks: [&[u8]; 2] = [b"PRIVATE KEY-----", b"client-key-data:"];
    std::fs::read(file).is_ok_and(|bytes| {
        !marks
            .iter()
            .any(|mark| bytes.windows(mark.len()).any(|w| w == *mark))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn a_turn(may_ms: Option<i64>, may_tokens: Option<i64>) -> Turn {
        Turn {
            key: "WP-7".into(),
            name: "20261231-101500-dev".into(),
            since: Instant::now(),
            before: stats::tokens(),
            may_ms,
            may_tokens,
            dir: None,
        }
    }

    #[test]
    fn a_turn_goes_on_until_one_of_its_amounts_is_gone() {
        assert_eq!(a_turn(None, None).wait(), Some(LOOK));
        assert_eq!(a_turn(Some(60_000), None).wait(), Some(LOOK));
        let soon = a_turn(Some(1500), None).wait().unwrap();
        assert!(soon <= Duration::from_millis(1500), "{soon:?}");
        assert_eq!(a_turn(Some(0), None).wait(), None);
        assert_eq!(a_turn(Some(-5), Some(9_000_000)).wait(), None);
        assert_eq!(a_turn(Some(60_000), Some(0)).wait(), None);

        // The board's word counts from what was said to it.
        let mut turn = a_turn(Some(1), None);
        turn.allow(&json!({"left_ms": 5000, "left_tokens": null}), 60_000, 10);
        assert_eq!((turn.may_ms, turn.may_tokens), (Some(65_000), None));
        turn.allow(&json!({"left_ms": null, "left_tokens": 90}), 60_000, 10);
        assert_eq!((turn.may_ms, turn.may_tokens), (None, Some(100)));
    }

    #[test]
    fn says_what_a_package_used_and_has_left() {
        let mut p = json!({
            "used_ms": 4_320_000, "used_tokens": 23_400_000, "budget_ms": 7_200_000,
            "budget_tokens": null, "left_ms": 2_880_000, "left_tokens": null,
        });
        assert_eq!(
            line(&p).unwrap(),
            "Time and tokens so far: 1h 12m and 23.4M tokens, on a budget of 2h 00m."
        );
        assert!(told(&p).contains("has 48m 00s left,"), "{}", told(&p));
        assert!(!gone(&p));
        p["left_tokens"] = json!(-3);
        assert!(gone(&p));
        // A board from before budgets.
        let old = json!({"key": "WP-7"});
        assert_eq!(
            (line(&old), used(&old), told(&old)),
            (None, None, String::new())
        );
        assert!(!gone(&old));
    }

    #[test]
    fn says_when_the_day_is_full() {
        let mut board = json!({"day": {
            "paused": false, "used_ms": 29_000_000, "used_tokens": 5, "limit_ms": 28_800_000,
            "limit_tokens": null, "ends_at": "2027-01-01T00:00:00Z",
        }});
        assert_eq!(paused(&board), None);
        board["day"]["paused"] = json!(true);
        let said = paused(&board).unwrap();
        assert!(
            said.starts_with("today's limit of 8h 00m is reached (8h 03m and 5 tokens); new"),
            "{said}"
        );
        assert_eq!(paused(&json!({})), None);
    }

    /// A checkout on `main` with an origin, both in `dir`.
    async fn checkout(dir: &Path) -> PathBuf {
        let (origin, own) = (dir.join("origin.git"), dir.join("own"));
        let (o, w) = (origin.to_string_lossy(), own.to_string_lossy());
        git(dir, &["init", "-q", "--bare", "-b", "main", &o])
            .await
            .unwrap();
        git(dir, &["init", "-q", "-b", "main", &w]).await.unwrap();
        for (k, v) in [("user.name", "uz"), ("user.email", "uz@example.com")] {
            git(&own, &["config", k, v]).await.unwrap();
        }
        git(&own, &["remote", "add", "origin", &o]).await.unwrap();
        std::fs::write(own.join("a"), "one\n").unwrap();
        git(&own, &["add", "a"]).await.unwrap();
        git(&own, &["commit", "-q", "-m", "one"]).await.unwrap();
        git(&own, &["push", "-q", "origin", "main"]).await.unwrap();
        own
    }

    #[tokio::test]
    async fn work_cut_short_goes_on_the_packages_branch() {
        let dir = tempfile::tempdir().unwrap();
        let own = checkout(dir.path()).await;
        let save_in = async |dir: &Path, key: &str| super::save_in(dir, key, "wp-7").await;
        assert_eq!(save_in(&own, "WP-7").await, None, "nothing to keep");

        std::fs::write(own.join("a"), "two\n").unwrap();
        std::fs::write(own.join("new"), "half\n").unwrap();
        std::fs::write(own.join(".env"), "TOKEN=x\n").unwrap();
        std::fs::write(own.join("k"), "-----BEGIN PRIVATE KEY-----\n").unwrap();
        let said = save_in(&own, "WP-7").await.unwrap();
        assert!(
            said.contains(" on the branch wp-7 (but for .env, k, still in "),
            "{said}"
        );
        let there = |rev: &str, file: &str| {
            let at = format!("{rev}:{file}");
            let own = own.clone();
            async move { git(&own, &["show", &at]).await }
        };
        assert_eq!(there("origin/wp-7", "a").await.unwrap(), "two");
        assert_eq!(there("origin/wp-7", "new").await.unwrap(), "half");
        assert!(there("origin/wp-7", ".env").await.is_err());
        assert_eq!(there("origin/main", "a").await.unwrap(), "one");

        // The branch went on elsewhere: both are on it.
        let theirs = async |file: &str| {
            git(&own, &["switch", "-q", "--detach", "origin/wp-7"])
                .await
                .unwrap();
            std::fs::write(own.join(file), "theirs\n").unwrap();
            git(&own, &["add", file]).await.unwrap();
            git(&own, &["commit", "-q", "-m", "theirs"]).await.unwrap();
            git(&own, &["push", "-q", "origin", "HEAD:wp-7"])
                .await
                .unwrap();
            git(&own, &["switch", "-q", "wp-7"]).await.unwrap();
        };
        theirs("b").await;
        std::fs::write(own.join("a"), "three\n").unwrap();
        let said = save_in(&own, "WP-7").await.unwrap();
        assert!(said.contains(" on the branch wp-7 (but"), "{said}");
        assert_eq!(there("origin/wp-7", "a").await.unwrap(), "three");
        assert_eq!(there("origin/wp-7", "b").await.unwrap(), "theirs");

        // When they can't go together, theirs stays, and ours is here.
        theirs("a").await;
        std::fs::write(own.join("a"), "four\n").unwrap();
        let said = save_in(&own, "WP-7").await.unwrap();
        assert!(said.contains("which couldn't be pushed"), "{said}");
        assert_eq!(there("HEAD", "a").await.unwrap(), "four");
        assert_eq!(there("origin/wp-7", "a").await.unwrap(), "theirs");
    }

    #[tokio::test]
    async fn a_persons_checkout_stays_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let own = checkout(dir.path()).await;
        assert_eq!(leave_in(&own, "WP-7"), None);
        std::fs::write(own.join("a"), "two\n").unwrap();
        let said = leave_in(&own, "WP-7").unwrap();
        assert!(
            said.starts_with("changes nobody committed are in "),
            "{said}"
        );
        assert_eq!(git(&own, &["status", "--porcelain"]).await.unwrap(), " M a");
    }
}
