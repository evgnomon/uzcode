// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz --drive` (or `UZ_DRIVE=1`, or `drive: true` under `uz:` in
//! `config.yaml`): uz drives instead of waiting to be driven.
//!
//! It takes its work only from the board: work packages someone approved
//! (ADR-0005), never from Forgejo text. People act at the edges: they
//! approve a package, answer a parked decision, accept or reopen what was
//! handed in. uz runs the rest on its own and never waits on a person in
//! the middle of the work.
//!
//! - It suggests. When the session starts, and after each task the user
//!   gives it, uz sends the model a "what next" turn of its own. That turn
//!   carries the board (what waits for an answer, a review or an approval)
//!   and what uz has learned about the user. The model asks one question,
//!   its best pick first, and does what the user picks with `uz work`, as
//!   them.
//! - It learns. The answers to those questions go in
//!   `~/.local/state/uzcode/drive.md`, and so do the notes the model makes
//!   with `drive remember`. The next suggestion reads them.
//! - It runs approved packages (uzcode/uzcode#226). Before every turn uz
//!   asks the board for the next one (`POST /work/next`, see [`packages`]),
//!   clears the context and builds the turn only from the package's body
//!   (checked against the sha256 it was approved with) and the answers
//!   given on it. Linked issues are named, never quoted. It refuses a
//!   package whose body isn't the approved one, and parks it. A package
//!   may name no repo: the turn works it out from the body, and clones one
//!   that's missing from the forge. `drive title` gives the package a better
//!   title than its body's first line, when nobody gave it one. `drive
//!   decide` writes an `update` in the package's log, `drive park` parks it
//!   with the question and its options, and it comes back only through an
//!   answer on the board (`/answer`, by someone with `work.answer`). When
//!   the turn ends with the package still in progress, uz hands it in for
//!   review with the turn's last reply as the summary (`/review`). A
//!   summary the board can't take right then is kept, over a restart too,
//!   until it does.
//! - In progress means a uz is on it now. While it's on a package, uz says
//!   so every minute (see [`alive`]). A turn that is stopped, fails or is
//!   cut off gives its package back to the backlog with the reason, and
//!   counts as one; uz takes that one up first when it goes on. After a turn
//!   that failed it rests before the next, longer each time in a row, so a
//!   model that doesn't answer isn't tried on every package there is.
//! - It works as itself. Each package's work goes on a branch of its own
//!   (`wp-7-pages-load-fast`), in checkouts that are drive's, pushed as drive's forge
//!   account, which the board has let into the repositories the package
//!   names (`/forge`) and which can't write to their primary branch. The
//!   token is in the commands' reach only while the turn runs (see
//!   [`trace`]). `drive merge` has the board open a pull request for each
//!   branch and merge it once its checks pass: the package's approval is the
//!   yes to it, so a turn can put its work live and prove it. What isn't
//!   merged by then gets its pull request on handing in, and accepting the
//!   package merges it.
//!   A board with no such account gets no work done on it.
//!
//!   Issues are the same: `drive issue` and `drive comment` have the board
//!   write as that account, with a link to the package. The `fj` on a lone command's PATH only reads (see [`FJ_SHIM`]), so
//!   nothing uz writes there is under the login of the machine's user.
//! - What people are to read (a report, a plan) goes on the board as a page:
//!   `drive document` hands in a Markdown file with the images and files it
//!   names ([`document`]).
//! - "It's live" is something uz saw. After a deploy the turn has uz look
//!   at the servers with `drive live`, and uz puts the version each one says
//!   it runs in the summary itself (see [`live`]).
//! - Around the packages, turns of its own keep the run going
//!   (uzcode/uzcode#228). A runway turn goes first when two or more
//!   approved packages are new to it: the questions they will need are
//!   parked on them now, from the backlog, so the answers are in by the
//!   time uz gets there; each goes in the package's body, for a person to
//!   approve again. When a package comes back for a third turn (sent
//!   back from review, answered and taken again, or its turns ended
//!   early), a triage turn after it proposes smaller packages to replace it. Once nothing approved is left, a review turn checks
//!   what the run handed in and proposes what's missing. uz proposes under
//!   its own name (`POST /work/proposals`): a proposal waits for a person's
//!   approval, like anyone's. Then the run's digest goes in the log of
//!   every package it names, and uz waits, looking at the board every 15
//!   seconds. The order of the work is the board's: the project with the
//!   highest score first (its priority, the days it waited, and 2 more once
//!   it's started), so what's begun gets finished.
//! - It doesn't wait on the user while it runs. A turn on the board runs
//!   alone: `ask_user` doesn't wait. What can be undone, the model decides
//!   itself and writes in the package's log; what can't parks the package.
//!   Nothing a command runs waits on a terminal either: no editor, no
//!   password prompt, gpg never asks for a PIN (see [`quiet_env`]), and
//!   `uz work` opens no browser: it reads the board as drive, and changes
//!   nothing there, even where a login of the user's is still good. The
//!   secrets the commands need come from the desktop keyring; the ones it
//!   lacks (`uz secret keyring check`) go in the "what next" question while
//!   the user is there.
//! - It takes only what it can do. uz tests what it has (the machine, its
//!   tools, the clusters and secrets it reaches, see [`has`]) and says so as
//!   it asks for a package, and the board keeps the ones that need more for
//!   a uz that has it. A turn that finds the package takes something uz
//!   lacks hands it back with `drive needs`, its work pushed, instead of
//!   asking a person.
//! - It waits for a time without anyone's help. A turn that finds the rest
//!   can only be done later (a server may go a day after it was switched
//!   off) holds the package until then with `drive wait`, its work pushed.
//!   The board says until when and for what, and hands it to a uz again once
//!   it's then, its approval and answers as they were.
//! - It works within a budget (see [`budget`]). Each package may use so much
//!   working time, so many tokens, or both. Past it uz stops the turn, keeps
//!   the work on the package's branch and parks the package: a person gives
//!   it the same again, or has the rest split into packages of their own. On
//!   a day that reached its limit, uz takes nothing new until the next one.
//! - It doesn't leave what can't be undone to the model. While it runs
//!   alone, the bash tool refuses, in code, force pushes, pushes to `main`,
//!   `rm` outside uz's own work trees or on another host, `kubectl
//!   delete`/`helm uninstall`, dropping data and wiping or stopping all of
//!   the machine's containers (see [`guard`](super::guard)), and parks the package with the command as the
//!   question. Before it asks about a `kubectl delete` it looks in the
//!   cluster: what it made for the package itself, or the cluster makes
//!   again, goes, and the package's log says so. A yes there lets the next turn on it take that kind of step,
//!   but for a push to `main`: that's no question, and nobody's yes lets it
//!   through. In a throwaway machine (`--ephemeral`, which the pod of `uz ws
//!   up NAME --drive` sets) removing files is no question either: the pod is
//!   made again. Force pushes, other hosts and clusters, dropping data and
//!   wiping or stopping the containers still are.
//!
//! With `--silent` (`UZ_SILENT`, `silent:` under `uz:`) uz only loops over
//! the board: no "what next" turn, and a turn on the board prints nothing
//! but drive's own lines (`· drive: ...`); Esc gives the prompt back. It is
//! there until the board is all anyone needs.
//!
//! Any number of uz may drive from one board at a time, on other machines
//! or in workspaces (`uz ws up NAME --drive`): each takes a package of its
//! own, under a name the board shows (see [`seat`]). One that was cut off
//! takes the package it was on up again when it's back; one that never comes
//! back goes silent, and the board gives its package to any other. `-j 10` starts ten
//! on this machine and keeps them running, on the new uz once one is
//! installed (see [`many`]). The uz of one machine build one at a time.
//!
//! The board is `--api` (`UZ_API`, `api:`), else the cluster's in the user
//! config, and uz calls it as `uz-drive` with `UZ_DRIVE_API_KEY`. Forgejo is
//! only read for `uz work draft`, which hands issues to a model with no
//! tools: its forge is `--drive-repo` (`UZ_DRIVE_REPO`, `drive_repo:`), else
//! the `origin` of the repo uz starts in, with `UZ_DRIVE_TOKEN` or
//! forgejo-cli's (`fj`) token.

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use super::guard::{self, Kind, Refusal, cluster};
use super::out;
use crate::work::PLAIN;

mod alive;
mod budget;
mod document;
mod has;
mod live;
mod many;
mod packages;
mod room;
mod seat;
mod trace;

pub(super) use budget::{over as over_budget, past as past_budget};
pub use many::{drive_child, drive_jobs, drive_many};
use seat::{Seat, Todo, seat};
pub(super) use trace::set_agent;

/// `--drive` is on; set once at start.
pub static DRIVE: AtomicBool = AtomicBool::new(false);

/// `--silent` (`UZ_SILENT`, `silent:` under `uz:`) is on, with `--drive`:
/// uz only loops over the board. No "what next" turn, and a turn on the
/// board prints nothing but drive's own lines. Set once at start; it goes
/// once the board is all anyone needs.
pub static SILENT: AtomicBool = AtomicBool::new(false);

/// `--ephemeral` (`UZ_EPHEMERAL`, `ephemeral:` under `uz:`): uz runs in a
/// throwaway machine, like the pod of `uz ws up NAME --drive`, which is made
/// new on each start and whose work goes back to the forge. The guard lets
/// it remove files there, as the pod is made again. Set once at start.
pub static EPHEMERAL: AtomicBool = AtomicBool::new(false);

/// Whether uz runs in a throwaway machine ([`EPHEMERAL`]).
pub(super) fn ephemeral() -> bool {
    EPHEMERAL.load(Ordering::Relaxed)
}

/// Where this uz's own work trees are: its checkouts, and the scratches of
/// its subagents. Any other is the user's or another uz's. By their real
/// paths too, which is how the shell says where it is.
pub(super) fn own_dirs() -> Vec<PathBuf> {
    let checkouts = super::state_dir().map(|d| d.join(format!("drive-{}/src", seat().nth)));
    let mut dirs: Vec<PathBuf> = checkouts.into_iter().collect();
    dirs.push(crate::tries::tries_path());
    let real: Vec<PathBuf> = dirs.iter().filter_map(|d| d.canonicalize().ok()).collect();
    dirs.extend(real);
    dirs
}

/// Whether drive only loops over the board, printing only its own lines.
pub(super) fn silent() -> bool {
    on() && SILENT.load(Ordering::Relaxed)
}

/// A "what next" turn is running, so its questions and answers are kept.
static SUGGESTING: AtomicBool = AtomicBool::new(false);

/// A turn on the board is running: nobody is at the terminal.
static ALONE: AtomicBool = AtomicBool::new(false);

/// The work package the turn is on, for `decide` and `park` without one,
/// and for parking what's refused.
static PACKAGE: Mutex<Option<String>> = Mutex::new(None);

/// What the model decided, parked and proposed since the run began, for
/// the digest.
static LOG: Mutex<Vec<Logged>> = Mutex::new(Vec::new());

/// The last digest, for the next suggestion to start with.
static DIGEST: Mutex<Option<String>> = Mutex::new(None);

/// What marks uz's own words in a package's log.
const MARK: &str = "<!-- uz:";
const MARK_PARK: &str = "<!-- uz:park -->";
/// Before a kind's tag, what marks a question about a command uz refused.
const MARK_REFUSED: &str = "<!-- uz:refused ";

/// The kinds of refused steps a person said yes to on the package the turn
/// is on.
static GRANTED: Mutex<BTreeSet<Kind>> = Mutex::new(BTreeSet::new());

/// The kinds refused this turn: one question goes up for each.
static REFUSED: Mutex<BTreeSet<Kind>> = Mutex::new(BTreeSet::new());

/// Removing files outside the work tree was refused this turn without a
/// question: the next time puts it to a person.
static WARNED: AtomicBool = AtomicBool::new(false);

/// The same for deleting from a cluster.
static LOOKED: AtomicBool = AtomicBool::new(false);

/// When uz first took the package the turn is on: what's older in a cluster
/// isn't the package's.
static SINCE: Mutex<Option<chrono::DateTime<chrono::Utc>>> = Mutex::new(None);

/// The turn was told of the changes nobody committed as it handed its
/// package back: the second time, they're somebody else's.
static UNCOMMITTED_SAID: AtomicBool = AtomicBool::new(false);
/// How long uz waits between looks at the board, when nothing on it is
/// for uz.
const POLL: Duration = Duration::from_secs(15);
/// How many minutes uz rests after that many turns in a row failed, or more
/// for the last.
const RESTS: [i64; 5] = [0, 1, 5, 15, 60];

/// What the model did on a package, for the digest.
struct Logged {
    key: String,
    what: Did,
    text: String,
}

#[derive(Clone, Copy, PartialEq)]
enum Did {
    Decided,
    Parked,
    Proposed,
    /// Its work merged into the primary branch.
    Merged,
    /// Left for a uz that has what the package needs, or for later.
    Left,
}

/// On which turn on the same package a triage turn follows it.
const STUCK_AFTER: usize = 3;
/// How many approved packages new to uz call for a runway turn first: one
/// alone is taken straight away, and its turn parks it if it must.
const RUNWAY_AT: usize = 2;
/// The most lines of `drive.md` a suggestion reads, the newest.
const KNOWN_LINES: usize = 40;

pub(super) fn on() -> bool {
    DRIVE.load(Ordering::Relaxed)
}

/// One of drive's own lines. Silent, it carries the time, and goes in
/// `~/.local/state/uzcode/drive.log` too, so a run can be followed later.
fn note(text: &str) {
    if !silent() {
        return out::notice(&format!("drive: {text}"));
    }
    let now = chrono::Local::now();
    // Those kept together print on one terminal, so each says who it is.
    let who = match drive_child() {
        Some(_) => format!("[{}] ", seat().name),
        None => String::new(),
    };
    out::notice(&format!("{} drive: {who}{text}", now.format("%H:%M:%S")));
    if let Some(file) = super::state_dir().map(|d| d.join("drive.log")) {
        use std::io::Write;
        let _ = std::fs::create_dir_all(file.parent().unwrap_or(Path::new("/")));
        if let Ok(mut log) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&file)
        {
            // The log is every uz's on this machine: all but the first say
            // who they are.
            let who = match seat() {
                seat if seat.nth > 1 => format!("[{}] ", seat.name),
                _ => String::new(),
            };
            let _ = writeln!(log, "{} {who}{text}", now.format("%Y-%m-%d %H:%M:%S"));
        }
    }
}

/// How many packages the board has in each column that matters, for the
/// log of a look at it: `backlog 0 · proposal 6 · parked 1 · review 0`.
fn counts(board: &[Value]) -> String {
    ["backlog", "in_progress", "proposal", "parked", "review"]
        .iter()
        .map(|state| {
            let n = board.iter().filter(|p| p["state"] == *state).count();
            format!("{state} {n}")
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// The packages in the backlog this uz lacks something for, after the
/// [`counts`]: ` · for another uz: WP-7 (kube:core)`.
fn for_others(board: &[Value], has: &[String]) -> String {
    let list: Vec<String> = board
        .iter()
        .filter(|p| p["state"] == "backlog")
        .filter_map(|p| {
            let lacks = has::lacks(&has::needs(p), has);
            let key = p["key"].as_str().unwrap_or_default();
            (!lacks.is_empty()).then(|| format!("{key} ({})", lacks.join(", ")))
        })
        .collect();
    match list.is_empty() {
        true => String::new(),
        false => format!(" · for another uz: {}", list.join(", ")),
    }
}

/// The packages in the backlog that wait for a time still to come, after
/// those: ` · for later: WP-7 (waits until ...)`.
fn for_later(board: &[Value]) -> String {
    let list: Vec<String> = board
        .iter()
        .filter(|p| p["state"] == "backlog")
        .filter_map(|p| {
            let held = crate::work::held(p, chrono::Utc::now())?;
            Some(format!(
                "{} ({held})",
                p["key"].as_str().unwrap_or_default()
            ))
        })
        .collect();
    match list.is_empty() {
        true => String::new(),
        false => format!(" · for later: {}", list.join(", ")),
    }
}

/// What's wrong with `--drive-has`, if anything: uz says so at start.
pub fn drive_has_problem() -> Option<String> {
    has::declared().err().map(|err| format!("{err:#}"))
}

/// The next line uz sends on its own, and how.
pub(super) struct Step {
    pub line: String,
    /// The context is cleared before the line goes.
    pub fresh: bool,
    /// It is a "what next" turn.
    pub suggesting: bool,
    /// Nobody is at the terminal for it: a turn on the board.
    pub alone: bool,
    /// Nothing to send: wait this long (Esc stops it), then ask again.
    pub wait: Option<Duration>,
}

impl Step {
    fn turn(line: String) -> Self {
        Step {
            line,
            fresh: true,
            suggesting: false,
            alone: true,
            wait: None,
        }
    }

    fn wait() -> Self {
        Step {
            line: String::new(),
            fresh: false,
            suggesting: false,
            alone: true,
            wait: Some(POLL),
        }
    }
}

/// A run: from the first turn uz takes on the board to when nothing on it
/// is left for uz.
struct Run {
    started: chrono::DateTime<chrono::Local>,
    /// Each package turn: its key, its title and where it ended.
    turns: Vec<(String, String, String)>,
    /// What each package used up to then, all its turns together.
    used: BTreeMap<String, String>,
    /// The review turn went out.
    reviewed: bool,
}

impl Run {
    fn new() -> Self {
        LOG.lock().unwrap_or_else(|e| e.into_inner()).clear();
        Run {
            started: chrono::Local::now(),
            turns: Vec::new(),
            used: BTreeMap::new(),
            reviewed: false,
        }
    }

    /// The packages it handed in for review, each once.
    fn handed_in(&self) -> Vec<String> {
        let mut keys: Vec<String> = Vec::new();
        for (key, _, state) in &self.turns {
            if state == "review" && !keys.contains(key) {
                keys.push(key.clone());
            }
        }
        keys
    }
}

/// A turn's session, for the package it was on to keep (#229).
pub(super) struct Trail {
    /// Its name, its file's: `20261227-101500`.
    pub session: String,
    /// The conversation as `uz agent export` writes it.
    pub export: Value,
}

/// The driver: what it sends next.
#[derive(Default)]
pub(super) struct Drive {
    suggest: bool,
    /// At least one suggestion went out in this session.
    suggested: bool,
    /// The work package the last turn was on, and its title.
    package: Option<(String, String)>,
    /// What outlives this uz: the summaries to hand in first of all, the
    /// packages a triage turn is due for ([`STUCK_AFTER`]), and how the
    /// last turns failed.
    todo: Todo,
    /// The package this uz was on before, to take before any other.
    first: Option<String>,
    /// The run under way, if any.
    run: Option<Run>,
    /// The backlog packages a runway turn has looked at.
    planned: BTreeSet<String>,
    /// The packages the triage turn under way looks at.
    triaging: Vec<String>,
    /// The user stopped uz: it takes nothing from the board until their
    /// next task is done.
    hold: bool,
    /// Why the board can't be read was said; not again until it can.
    board_said: bool,
    /// uz said a summary can't be handed in; not again until one is.
    unhanded_said: bool,
    /// Why drive can't push from this board was said; not again until it can.
    account_said: bool,
    /// uz said which one it is on the board.
    named: bool,
    /// uz said it waits for the board, and does.
    board_waiting: bool,
    /// What the last look at the board saw, by column ([`counts`]).
    looked: Option<String>,
    /// What uz last said it saw while waiting, silent: the next line comes
    /// when that changes, not on every look.
    seen: Option<String>,
    /// When the turn uz sent last began, for how long it took.
    since: Option<std::time::Instant>,
    /// What this uz has, as it last said.
    has: Vec<String>,
    /// That the day's limit is reached, as it last said.
    paused: Option<String>,
}

impl Drive {
    /// A driver that comes with a suggestion first, and what the uz before
    /// it on this seat had yet to do.
    pub(super) fn new() -> Self {
        let todo = seat().todo();
        for (key, _) in &todo.unhanded {
            alive::hold(key);
        }
        let drive = Self {
            suggest: !silent(),
            todo,
            ..Self::default()
        };
        drive.say_rest();
        drive
    }

    /// The user's own task is done: a suggestion comes next, and uz takes
    /// from the board again.
    pub(super) fn after_task(&mut self) {
        self.hold = false;
        self.suggest = !silent();
    }

    /// A turn uz sent ran to its end, `reply` its last word: the session
    /// goes on the package, and a package still in progress is handed in
    /// for review with the reply as the summary.
    pub(super) async fn turn_over(&mut self, reply: &str, trail: Option<Trail>) {
        self.took("ended");
        self.todo.triaged.extend(self.triaging.drain(..));
        (self.todo.failed, self.todo.rests_until) = (0, 0);
        self.keep_todo(seat());
        let package = self.package.take();
        if let Some((key, _)) = &package {
            // Before anything can go wrong with it.
            self.keep_summary(seat(), key, reply);
        }
        budget::end().await;
        if let Some((key, title)) = package
            && let Ok(runner) = packages::runner()
        {
            if let Some(trail) = trail {
                attach(runner, &key, trail).await;
            }
            self.after_package(runner, seat(), &key, &title, End::Done(reply))
                .await;
        }
        set_package(None);
    }

    /// Keeps the `reply` a turn on `key` ended with, its summary, until the
    /// board has it.
    fn keep_summary(&mut self, seat: &Seat, key: &str, reply: &str) {
        if !self.todo.unhanded.iter().any(|(k, _)| k == key) {
            let summary = trace::hide(&packages::summary(reply));
            self.todo.unhanded.push((key.to_string(), summary));
            self.keep_todo(seat);
        }
    }

    /// The package's budget was gone, and its turn was stopped there: what it
    /// did is kept, its session goes on the package, and the board asks how
    /// to go on. uz goes on with the next one.
    pub(super) async fn out_of_budget(&mut self, trail: Option<Trail>) {
        self.took("was stopped, its package's budget gone,");
        (self.todo.failed, self.todo.rests_until) = (0, 0);
        self.keep_todo(seat());
        if let (Some((key, title)), Ok(runner)) = (self.package.take(), packages::runner()) {
            let package = runner.show(&key).await.unwrap_or_default();
            let kept = budget::save(&key, package["repo"].as_str()).await;
            budget::end().await;
            if let Some(trail) = trail {
                attach(runner, &key, trail).await;
            }
            let why = match park_past_budget(runner, &key, &kept).await {
                true => String::new(),
                false => format!("Its budget ran out, and it isn't parked for that. {kept}"),
            };
            // Not parked, it's given back, and parked as it's taken again.
            let end = End::Early(why.trim_end_matches('.'));
            self.after_package(runner, seat(), &key, &title, end).await;
        }
        set_package(None);
    }

    /// The user stopped what uz sent, or it `failed`, and how. The session so
    /// far goes on the package, which goes back to the backlog. The prompt is
    /// the user's, but for a silent uz that only failed: it rests, and goes
    /// on.
    pub(super) async fn stopped(&mut self, trail: Option<Trail>, failed: Option<&str>) {
        self.took("stopped");
        self.hold = failed.is_none() || !silent();
        self.board_waiting = false;
        self.seen = None;
        self.suggest = false;
        // Its triage turn is still due.
        self.todo.again.append(&mut self.triaging);
        let why = match failed {
            Some(err) => {
                self.failed(false);
                format!("The turn failed: {}", cut(&redact(&one_line(err)), 500))
            }
            None => "The turn was stopped, by hand or with the uz it ran in".into(),
        };
        self.keep_todo(seat());
        budget::end().await;
        if let Some((key, title)) = self.package.take()
            && let Ok(runner) = packages::runner()
        {
            if let Some(trail) = trail {
                attach(runner, &key, trail).await;
            }
            self.after_package(runner, seat(), &key, &title, End::Early(&why))
                .await;
        }
        set_package(None);
        if let Some(run) = self.run.take() {
            digest(run).await;
        }
        if failed.is_some() {
            self.say_rest();
        }
    }

    /// One more turn in a row that failed, or was `cut_off`: uz rests before
    /// the next. The first cut off is a restart like any other, with no rest.
    fn failed(&mut self, cut_off: bool) {
        self.todo.failed += 1;
        let nth = self.todo.failed - usize::from(cut_off);
        let rest = RESTS[nth.min(RESTS.len() - 1)] * 60;
        self.todo.rests_until = chrono::Utc::now().timestamp() + rest;
    }

    /// How long uz still rests after turns that failed.
    fn rests(&self) -> Option<Duration> {
        let left = self.todo.rests_until - chrono::Utc::now().timestamp();
        // Never longer than there is a rest, whatever the clock did.
        let most = RESTS[RESTS.len() - 1] * 60;
        (left > 0).then(|| Duration::from_secs(left.min(most) as u64))
    }

    fn say_rest(&self) {
        if let Some(rest) = self.rests() {
            note(&format!(
                "{} turn{} in a row failed; uz takes nothing for {}",
                self.todo.failed,
                if self.todo.failed == 1 { "" } else { "s" },
                super::elapsed(rest.as_secs())
            ));
        }
    }

    /// Keeps what's yet to do for the uz after this one.
    fn keep_todo(&self, seat: &Seat) {
        if let Err(err) = seat.keep_todo(&self.todo) {
            note(&format!(
                "what's yet to do can't be kept for a restart: {err}"
            ));
        }
    }

    /// The line to send next, if uz has one; else the user's turn.
    pub(super) async fn next(&mut self) -> Option<Step> {
        if let Ok(runner) = packages::runner() {
            if let Some((key, title)) = self.package.take() {
                let end = End::Early("The turn didn't get to its end");
                self.after_package(runner, seat(), &key, &title, end).await;
            }
            self.hand_in(runner, seat()).await;
        }
        set_package(None);
        // A new uz is installed: this one ends its run and leaves for it.
        let leaving = !self.hold && self.todo.unhanded.is_empty() && many::replaced().await;
        let rests = self.rests().is_some();
        if !self.hold
            && !rests
            && let Some(step) = self.board_step(leaving).await
        {
            self.board_waiting = false;
            self.seen = None;
            // A run goes on without anyone at the terminal: a question
            // after it would hold the board until someone came by.
            self.suggest = false;
            self.since = Some(std::time::Instant::now());
            return Some(step);
        }
        if let Some(run) = self.run.take() {
            digest(run).await;
        }
        if leaving {
            note("a new uz is installed; starting again as that one");
            many::leave();
        }
        if std::mem::take(&mut self.suggest) {
            note("what next");
            let first = !std::mem::replace(&mut self.suggested, true);
            return Some(Step {
                line: suggest_prompt(first).await,
                fresh: false,
                suggesting: true,
                alone: false,
                wait: None,
            });
        }
        // Silent, it looks at the board again even without a key yet: one
        // issued meanwhile (`uz work drive-key`) is taken on the next look.
        if self.hold || (!silent() && packages::runner().is_err()) {
            return None;
        }
        if self.rests().is_some() {
            return Some(Step::wait());
        }
        if silent() {
            // Each change, for following a run later.
            let seen = self.looked.take().unwrap_or_else(|| "not read".into());
            if self.seen.as_ref() != Some(&seen) {
                note(&format!(
                    "nothing to run ({seen}); looking again every {} seconds",
                    POLL.as_secs()
                ));
                self.seen = Some(seen);
            }
        } else if !std::mem::replace(&mut self.board_waiting, true) {
            note(&format!(
                "nothing on the board for uz; it looks again every {} seconds (Esc stops)",
                POLL.as_secs()
            ));
        }
        Some(Step::wait())
    }

    /// The next turn the board calls for: a runway, a triage, the next
    /// approved package, or the review once none is left. `leaving`, it
    /// takes nothing new: only what ends the run is left.
    async fn board_step(&mut self, leaving: bool) -> Option<Step> {
        let runner = match packages::runner() {
            Ok(runner) => runner,
            Err(err) => {
                if !std::mem::replace(&mut self.board_said, true) {
                    note(&format!("not taking work packages: {err:#}"));
                }
                return None;
            }
        };
        let all = match runner.board().await {
            Ok(all) => all,
            Err(err) => {
                if !std::mem::replace(&mut self.board_said, true) {
                    note(&format!("the board can't be read: {err:#}"));
                }
                return None;
            }
        };
        let board = all["packages"].as_array().cloned().unwrap_or_default();
        self.board_said = false;
        if !std::mem::replace(&mut self.named, true) {
            note(&format!("on the board as {}", seat().name));
        }
        let named: BTreeSet<String> = board.iter().flat_map(has::needs).collect();
        let has = has::now(&named.into_iter().collect::<Vec<_>>()).await;
        if self.has != has {
            note(&format!("this uz has {}", has.join(", ")));
            self.has = has.clone();
        }
        self.looked = Some(format!(
            "{}{}{}",
            counts(&board),
            for_others(&board, &has),
            for_later(&board)
        ));
        // First of all: what nobody works on isn't in progress.
        if let Err(err) = self.take_back(runner, seat(), &board, &has).await {
            if !std::mem::replace(&mut self.board_said, true) {
                note(&format!("giving back what uz was on failed: {err:#}"));
            }
            return None;
        }
        if self.rests().is_some() {
            self.say_rest();
            return None;
        }
        // Only that it's full, not by how much: others may still be at work.
        let paused = budget::paused(&all);
        if let Some(why) = paused.as_ref().filter(|_| self.paused.is_none()) {
            note(why);
        }
        self.paused = paused;
        let column = |state: &str| -> Vec<Value> {
            board
                .iter()
                .filter(|p| p["state"] == state)
                .cloned()
                .collect()
        };
        let backlog = column("backlog");
        if !self.todo.again.is_empty() {
            // On disk it's due until its turn is over, whatever that does.
            let again = std::mem::take(&mut self.todo.again);
            self.triaging = again.clone();
            note(&format!("{} keep coming back; triage", again.join(", ")));
            let again: Vec<Value> = again.iter().map(|k| json!({"key": k})).collect();
            let shown = shown(runner, &again).await;
            return Some(Step::turn(packages::triage_prompt(&shown, &board)));
        }
        // What another uz is to do is that one's to look ahead at, too, and
        // what waits for a time isn't touched before it.
        let coming: Vec<Value> = backlog
            .iter()
            .filter(|p| has::lacks(&has::needs(p), &has).is_empty())
            .filter(|p| crate::work::held(p, chrono::Utc::now()).is_none())
            .filter(|p| !self.planned.contains(p["key"].as_str().unwrap_or_default()))
            .cloned()
            .collect();
        if coming.len() >= RUNWAY_AT && !leaving && self.paused.is_none() && many::looks_ahead() {
            for p in &coming {
                self.planned
                    .insert(p["key"].as_str().unwrap_or_default().to_string());
            }
            self.run.get_or_insert_with(Run::new);
            note(&format!(
                "runway: the questions {} coming packages need go on the board",
                coming.len()
            ));
            let shown = shown(runner, &coming).await;
            return Some(Step::turn(packages::runway_prompt(&shown, &has)));
        }
        if !leaving && let Some(step) = self.package_step(runner, &has).await {
            return Some(step);
        }
        let run = self.run.as_mut()?;
        let handed = run.handed_in();
        if run.reviewed || handed.is_empty() {
            return None;
        }
        run.reviewed = true;
        note(&format!(
            "{}; review of {}",
            match leaving {
                true => "a new uz is installed",
                false => "nothing approved is left",
            },
            handed.join(", ")
        ));
        let handed: Vec<Value> = handed.iter().map(|k| json!({"key": k})).collect();
        let shown = shown(runner, &handed).await;
        Some(Step::turn(packages::review_prompt(&shown, &board)))
    }

    /// Gives back the package this uz was on when it was cut off (killed,
    /// restarted, or its pod moved), if the board still has it in progress
    /// with it. That one is the [`first`](Drive::first) it takes, as is one
    /// it gave back before: what isn't pushed of it is here.
    async fn take_back(
        &mut self,
        runner: &packages::Runner,
        seat: &Seat,
        board: &[Value],
        has: &[String],
    ) -> Result<()> {
        self.first = None;
        let Some(key) = seat.kept() else {
            return Ok(());
        };
        let package = match board.iter().find(|p| p["key"] == key.as_str()) {
            // Its turn is over, and only the summary waits.
            Some(_) if self.todo.unhanded.iter().any(|(k, _)| *k == key) => None,
            Some(p) if p["state"] == "backlog" => {
                self.first = Some(key);
                return Ok(());
            }
            Some(p) if p["state"] == "in_progress" && seat.has(p) => Some(p),
            _ => None,
        };
        let Some(package) = package else {
            seat.keep(None);
            return Ok(());
        };
        // It came back without what the package needs: a pod made anew on
        // other keys, say.
        let lacks = has::lacks(&has::needs(package), has);
        if !lacks.is_empty() {
            let why = format!(
                "The turn on it was cut off, and {} came back without that. {}",
                seat.name,
                left_text(package, seat)
            );
            runner.need(&key, &lacks, why.trim(), has).await?;
            note(&format!("{key} handed back: it takes {}", lacks.join(", ")));
            seat.keep(None);
            return Ok(());
        }
        let why = format!(
            "The turn was cut off: {} crashed, was killed or was restarted. {}",
            seat.name,
            left_text(package, seat)
        );
        match runner.give_back(&key, why.trim()).await {
            Ok(()) => {}
            Err(err) if packages::moved(&err) => {
                seat.keep(None);
                return Ok(());
            }
            Err(err) => return Err(err),
        }
        note(&format!(
            "{key} was cut off: back in the backlog, and the first uz takes"
        ));
        self.failed(true);
        self.keep_todo(seat);
        self.first = Some(key);
        Ok(())
    }

    /// The turn on the package uz was on before, else on the next approved
    /// one, if the board has one. A package whose body isn't the one
    /// approved is parked, not run.
    async fn package_step(&mut self, runner: &packages::Runner, has: &[String]) -> Option<Step> {
        if !self.has_account(runner).await {
            return None;
        }
        // Each refused package is parked; a few in a row are enough.
        for _ in 0..8 {
            let first = self.first.take();
            let taken = match runner.next(has, first.as_deref()).await {
                Ok(Some(taken)) => taken,
                Ok(None) => return None,
                Err(err) => {
                    if !std::mem::replace(&mut self.board_said, true) {
                        note(&format!("the board can't be read: {err:#}"));
                    }
                    return None;
                }
            };
            self.run.get_or_insert_with(Run::new);
            let key = taken["key"].as_str().unwrap_or_default().to_string();
            seat().keep(Some(&key));
            alive::hold(&key);
            let again = first.as_ref() == Some(&key);
            if again {
                note(&format!("taking {key} up again"));
            }
            // Its log for the answers, and its links; what's checked is what
            // the turn gets.
            let package = match runner.show(&key).await {
                Ok(package) => package,
                Err(err) => {
                    note(&format!(
                        "{key}: its log can't be read ({err:#}); without it"
                    ));
                    taken
                }
            };
            if let Some(why) = packages::unapproved(&package) {
                note(&format!("{key} refused: {why}"));
                let (question, options) = packages::refusal(&key, &why);
                if let Err(err) = runner.park(&key, &question, &options).await {
                    note(&format!("parking {key} failed: {err:#}"));
                }
                keep(&format!("refused {key}: {why}"));
                log(&key, Did::Parked, &format!("refused: {why}"));
                seat().keep(None);
                alive::let_go(&key);
                continue;
            }
            // Its own repository now; another it names once the turn asks.
            let way = match package["repo"].as_str() {
                None => None,
                Some(repo) => match runner.let_in(&key, Some(repo)).await {
                    Ok(way) => Some(way),
                    Err(err) if packages::settled(&err) => {
                        note(&format!("{key}: no way to push to {repo}: {err}"));
                        let (question, options) = packages::shut_out(repo, &err);
                        if let Err(err) = runner.park(&key, &question, &options).await {
                            note(&format!("parking {key} failed: {err:#}"));
                        }
                        log(&key, Did::Parked, &format!("no way to push to {repo}"));
                        seat().keep(None);
                        alive::let_go(&key);
                        continue;
                    }
                    Err(err) => {
                        let why = format!("Its turn didn't begin: no way into {repo} yet: {err:#}");
                        self.not_begun(runner, &package, &why).await;
                        return None;
                    }
                },
            };
            let title = package["title"].as_str().unwrap_or_default().to_string();
            let checkouts = packages::Checkouts::find(seat().nth);
            trace::begin(&package, &checkouts.forge);
            if let Some(way) = &way
                && let Err(err) = trace::let_in(way)
            {
                note(&format!("{key}: keeping what it pushes with: {err:#}"));
            }
            // Cut off as it ran out, or used up while it was answered.
            if budget::gone(&package) {
                let kept = budget::save(&key, package["repo"].as_str()).await;
                trace::end();
                if !park_past_budget(runner, &key, &kept).await {
                    let why = "Its budget is used up, and it isn't parked for that";
                    self.not_begun(runner, &package, why).await;
                    return None;
                }
                seat().keep(None);
                alive::let_go(&key);
                self.record(&key, &title, "parked");
                continue;
            }
            note(&format!(
                "{key} {title} (approved by {}{})",
                packages::who(&package, &package["approved_by"]),
                match package["repo"].as_str() {
                    Some(repo) => format!(", in {repo}"),
                    None => String::new(),
                }
            ));
            let turns = packages::turns(&package);
            if turns >= STUCK_AFTER
                && !self.todo.triaged.contains(&key)
                && !self.todo.again.contains(&key)
            {
                note(&format!("{key}: its turn number {turns}"));
                // Kept now: a turn that takes uz down with it is reviewed too.
                self.todo.again.push(key.clone());
                self.keep_todo(seat());
            }
            // The disk of a workspace holds a few builds, not all of them.
            if ephemeral() {
                let root = checkouts.root.clone();
                let _ = tokio::task::spawn_blocking(move || room::make(&root)).await;
            }
            self.package = Some((key.clone(), title));
            set_package(Some(key.clone()));
            budget::begin(&package);
            let yes = granted(&packages::exchanges(&package));
            if !yes.is_empty() {
                let what: Vec<&str> = yes.iter().map(|k| k.what()).collect();
                note(&format!("you said yes to {}", what.join(", ")));
            }
            *GRANTED.lock().unwrap_or_else(|e| e.into_inner()) = yes;
            *SINCE.lock().unwrap_or_else(|e| e.into_inner()) = packages::first_taken(&package);
            return Some(Step::turn(packages::prompt(
                &package, &checkouts, again, has,
            )));
        }
        None
    }

    /// Gives `package` back, which uz took and couldn't begin on, and rests
    /// before it's tried again.
    async fn not_begun(&mut self, runner: &packages::Runner, package: &Value, why: &str) {
        let text = |name: &str| package[name].as_str().unwrap_or_default().to_string();
        let (key, title) = (text("key"), text("title"));
        note(&format!("{key}: {why}"));
        self.failed(false);
        self.keep_todo(seat());
        let end = End::Early(&cut(&redact(&one_line(why)), 500));
        self.after_package(runner, seat(), &key, &title, end).await;
        self.say_rest();
    }

    /// Whether the board has the account drive works under. Without it
    /// nothing uz made could get to a person, so it takes nothing.
    async fn has_account(&mut self, runner: &packages::Runner) -> bool {
        let why = match runner.has_account().await {
            Ok(true) => {
                self.account_said = false;
                return true;
            }
            Ok(false) => "the board has no forge account for drive yet; uz kube sync -t console \
                          on its cluster makes one"
                .to_string(),
            Err(err) => format!("asking the board for drive's forge account: {err:#}"),
        };
        if !std::mem::replace(&mut self.account_said, true) {
            note(&format!("not taking work packages: {why}"));
        }
        false
    }

    /// After a turn on a package: where it stands now. One still in progress
    /// is handed in for review with the turn's last reply as its summary, or
    /// given back to the backlog when the turn ended early.
    async fn after_package(
        &mut self,
        runner: &packages::Runner,
        seat: &Seat,
        key: &str,
        title: &str,
        end: End<'_>,
    ) {
        let mine = |todo: &Todo| todo.unhanded.iter().any(|(k, _)| k == key);
        if let End::Done(reply) = end {
            self.keep_summary(seat, key, reply);
        }
        let package = match runner.show(key).await {
            Ok(package) => package,
            Err(err) => {
                note(&format!("{key}: {err:#}"));
                Value::Null
            }
        };
        // The turn may have given it a better one.
        let title = package["title"].as_str().unwrap_or(title);
        let state = package["state"].as_str().unwrap_or("in_progress");
        if let (Some(run), Some(used)) = (self.run.as_mut(), budget::used(&package)) {
            run.used.insert(key.to_string(), used);
        }
        if let End::Done(_) = end
            && let Some((_, summary)) = self.todo.unhanded.iter_mut().find(|(k, _)| k == key)
        {
            summary.push_str(&after_summary(&package, key, seat));
            self.keep_todo(seat);
        }
        // Parked and answered while this turn still ran, another uz may be
        // on it by now: it's that one's to hand in.
        let other = match state {
            "in_progress" => seat.elsewhere(&package),
            _ => None,
        };
        // The board took it back if it didn't hear uz for a while: what's
        // done is handed in all the same. One the turn handed back itself
        // isn't done.
        let lost = state == "backlog" && packages::went_silent(&package);
        let state = match (state, end) {
            _ if other.is_some() => {
                let other = other.unwrap_or_default();
                note(&format!("{key} is with {other} now"));
                // The summary goes in its log.
                self.hand_in(runner, seat).await;
                seat.keep(None);
                format!("with {other}")
            }
            (_, End::Done(_)) if state == "in_progress" || lost => {
                seat.keep(None);
                self.hand_in(runner, seat).await;
                match mine(&self.todo) {
                    true => "in_progress".to_string(),
                    false => "review".to_string(),
                }
            }
            ("in_progress", End::Early(why)) => {
                let why = format!("{why}. {}", left_text(&package, seat));
                match runner.give_back(key, why.trim()).await {
                    Ok(()) => {
                        note(&format!(
                            "{key} is back in the backlog, and the first uz takes up when it \
                             goes on"
                        ));
                        "backlog".to_string()
                    }
                    // Kept on the seat, so it's given back later.
                    Err(err) => {
                        note(&format!("giving {key} back failed: {err:#}"));
                        state.to_string()
                    }
                }
            }
            _ => {
                note(&match state {
                    "parked" => format!("{key} parked: it waits for an answer on the board"),
                    _ => format!("{key} is {state} now"),
                });
                self.todo.unhanded.retain(|(k, _)| k != key);
                self.keep_todo(seat);
                if !lost {
                    seat.keep(None);
                }
                state.to_string()
            }
        };
        if !mine(&self.todo) {
            alive::let_go(key);
        }
        self.record(key, title, &state);
    }

    /// Hands in the packages whose turn is over, each with its summary. What
    /// the board can't take now stays for the next time, and outlives uz.
    async fn hand_in(&mut self, runner: &packages::Runner, seat: &Seat) {
        if self.todo.unhanded.is_empty() {
            return;
        }
        let mut left = Vec::new();
        for (key, summary) in std::mem::take(&mut self.todo.unhanded) {
            match hand_in(runner, seat, &key, &summary).await {
                Ok(how) => {
                    note(&format!("{key} {how}{}", pulls(runner, &key).await));
                    keep(&format!("{key} {how}"));
                    alive::let_go(&key);
                    self.unhanded_said = false;
                }
                Err(err) => {
                    if !std::mem::replace(&mut self.unhanded_said, true) {
                        note(&format!("handing {key} in failed, uz tries again: {err:#}"));
                    }
                    left.push((key, summary));
                }
            }
        }
        self.todo.unhanded = left;
        self.keep_todo(seat);
    }

    /// Silent, how long the turn uz sent took, as it `ended` or was
    /// stopped.
    fn took(&mut self, how: &str) {
        if let Some(since) = self.since.take()
            && silent()
        {
            let what = match &self.package {
                Some((key, _)) => format!("the turn on {key}"),
                None => "the turn".into(),
            };
            note(&format!(
                "{what} {how} after {}",
                super::elapsed(since.elapsed().as_secs())
            ));
        }
    }

    /// Keeps where a package turn ended, for the review and the digest.
    fn record(&mut self, key: &str, title: &str, state: &str) {
        let Some(run) = self.run.as_mut() else {
            return;
        };
        run.turns
            .push((key.to_string(), title.to_string(), state.to_string()));
        run.reviewed = false;
    }
}

/// How a turn on a package ended.
#[derive(Clone, Copy)]
enum End<'a> {
    /// At its end, with its last reply.
    Done(&'a str),
    /// Before it, and why.
    Early(&'a str),
}

/// Hands `key` in with its `summary`, and says how that went. An error is
/// one that may pass.
async fn hand_in(
    runner: &packages::Runner,
    seat: &Seat,
    key: &str,
    summary: &str,
) -> Result<&'static str> {
    let package = runner.show(key).await?;
    let ours = match package["state"].as_str().unwrap_or_default() {
        "in_progress" => seat.elsewhere(&package).is_none(),
        // Heard of again, uz has it, unless somebody did something with it
        // since.
        "backlog" => match runner.alive(key).await {
            Ok(()) => true,
            Err(err) if packages::moved(&err) => false,
            Err(err) => return Err(err),
        },
        // The board had it, and only its answer didn't get here.
        "review" | "done" | "dropped" => return Ok("is handed in"),
        _ => false,
    };
    if !ours {
        let said = format!(
            "A turn on it on {} came to its end, but the package had moved on before it was \
             handed in. Its summary:\n\n{summary}",
            seat.name
        );
        return match runner.note(key, &said).await {
            Err(err) if !packages::unfit(&err) && !packages::moved(&err) => Err(err),
            _ => Ok("moved on before it was handed in; the summary is in its log"),
        };
    }
    match runner.review(key, summary).await {
        Ok(()) => Ok("handed in for review"),
        // It never will take these words, and the work is done all the same.
        Err(err) if packages::unfit(&err) => {
            let instead = format!(
                "The turn came to its end, but the board refused its summary. It's the last \
                 reply of the turn's session, on the package or on {}.",
                seat.machine
            );
            note(&format!("{key}'s summary was refused: {err:#}"));
            runner.review(key, &instead).await?;
            Ok("handed in for review, without its summary, which the board refused")
        }
        Err(err) => Err(err),
    }
}

/// Parks `key` past its budget, `kept` saying where its work is; whether it
/// did.
async fn park_past_budget(runner: &packages::Runner, key: &str, kept: &str) -> bool {
    if let Err(err) = runner.over_budget(key, kept).await {
        note(&format!(
            "{key} went past its budget, and isn't parked for it: {err:#}"
        ));
        return false;
    }
    note(&format!("{key} went past its budget. {kept}"));
    keep(&format!("parked {key}: it went past its budget"));
    log(
        key,
        Did::Parked,
        "past its budget: the same again, or split the rest?",
    );
    true
}

/// What uz adds to the summary of a turn on `key`: what it saw live, what
/// isn't in a pull request, as it isn't pushed, and what the package took of
/// its budget.
fn after_summary(package: &Value, key: &str, seat: &Seat) -> String {
    let mut out = live::seen(key);
    let left = trace::left(key, &checkouts_of(package, seat));
    if !left.unpushed.is_empty() {
        out.push_str(&format!(
            "\n\nNot pushed, so in no pull request, only on {}: {}",
            seat.machine,
            left.unpushed.join("; ")
        ));
    }
    if let Some(line) = budget::line(package) {
        out.push_str(&format!("\n\n{line}"));
    }
    out
}

/// The checkouts a turn on `package` worked in: where it is now, and its
/// repository's.
fn checkouts_of(package: &Value, seat: &Seat) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::current_dir().into_iter().collect();
    if let Some(repo) = package["repo"].as_str() {
        dirs.push(packages::Checkouts::find(seat.nth).of(repo));
    }
    dirs
}

/// The pull requests `key` was handed in with, for the line that says so.
async fn pulls(runner: &packages::Runner, key: &str) -> String {
    let package = runner.show(key).await.unwrap_or_default();
    let links = package["links"].as_array().into_iter().flatten();
    let list: Vec<&str> = links
        .filter(|l| l["kind"] == "pr")
        .filter_map(|l| l["target"].as_str())
        .collect();
    match list.is_empty() {
        true => String::new(),
        false => format!(": {}", list.join(", ")),
    }
}

/// Where the work on `package` is so far, for whoever takes it next.
fn left_text(package: &Value, seat: &Seat) -> String {
    let key = package["key"].as_str().unwrap_or_default();
    let dirs: Vec<PathBuf> = package["repo"]
        .as_str()
        .map(|repo| packages::Checkouts::find(seat.nth).of(repo))
        .into_iter()
        .collect();
    let left = trace::left(key, &dirs);
    let mut out = Vec::new();
    if !left.pushed.is_empty() {
        out.push(format!("Pushed so far: {}.", left.pushed.join("; ")));
    }
    let mut here = left.unpushed;
    if !left.uncommitted.is_empty() {
        here.push(format!(
            "changes nobody committed in {}",
            left.uncommitted.join(", ")
        ));
    }
    if !here.is_empty() {
        out.push(format!("Only on {}: {}.", seat.machine, here.join("; ")));
    }
    out.join(" ")
}

/// Attaches a turn's session to `key`, with the commits it pushed and
/// what ran (#229).
async fn attach(runner: &packages::Runner, key: &str, trail: Trail) {
    let made = trace::made(key);
    let export = trace::export(&trail.export);
    let ran = trace::ran(&trail.export, &made);
    let commits: Vec<String> = made
        .iter()
        .filter(|m| m.pushed)
        .map(|m| m.target.clone())
        .collect();
    let agent = trace::agent();
    match runner
        .trace(key, &trail.session, &agent, &export, &ran, &commits)
        .await
    {
        Ok(()) => note(&format!(
            "{key}: session {} attached, {} pushed commit{} linked",
            trail.session,
            commits.len(),
            if commits.len() == 1 { "" } else { "s" }
        )),
        Err(err) => note(&format!(
            "{key}: attaching session {} failed: {err:#}",
            trail.session
        )),
    }
}

/// The packages `list` names, each with its log and who everyone in it
/// is; one whose log can't be read as the list has it.
async fn shown(runner: &packages::Runner, list: &[Value]) -> Vec<Value> {
    let shows = list.iter().take(20).map(|p| async move {
        let key = p["key"].as_str().unwrap_or_default();
        runner.show(key).await.unwrap_or_else(|_| p.clone())
    });
    futures_util::future::join_all(shows).await
}

/// The turn is on work package `key` now (or on none).
fn set_package(key: Option<String>) {
    if key.is_none() {
        trace::end();
    }
    GRANTED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    REFUSED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    live::forget();
    UNCOMMITTED_SAID.store(false, Ordering::Relaxed);
    WARNED.store(false, Ordering::Relaxed);
    LOOKED.store(false, Ordering::Relaxed);
    *SINCE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *PACKAGE.lock().unwrap_or_else(|e| e.into_inner()) = key;
}

fn current_package() -> Option<String> {
    PACKAGE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Keeps what the model did on a package, for the digest.
fn log(key: &str, what: Did, text: &str) {
    LOG.lock().unwrap_or_else(|e| e.into_inner()).push(Logged {
        key: key.to_string(),
        what,
        text: one_line(text),
    });
}

/// Why `command` may not run, for the model; None when it may. While uz
/// drives alone, what can't be undone is refused here, in code, not left
/// to the model, and the refusal parks the package with the command as the
/// question. A kind a person said yes to on the package runs.
pub(super) async fn refuses(command: &str) -> Option<String> {
    if !alone() {
        return None;
    }
    if let Some(why) = as_the_user(command) {
        note("refused the user's own login on the forge");
        return Some(why.into());
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let granted = GRANTED.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let (mut refusal, mut goes) = (None, Vec::new());
    for mut r in guard::check(command, &cwd, &guard::Disk) {
        if r.kind != Kind::Main && granted.contains(&r.kind) {
            continue;
        }
        if r.kind == Kind::Kube
            && let Some(key) = current_package()
        {
            let since = *SINCE.lock().unwrap_or_else(|e| e.into_inner());
            let work = cluster::Work { key: &key, since };
            match cluster::look(r.target.as_ref(), command, &work).await {
                Ok(what) => {
                    goes.push(what);
                    continue;
                }
                Err(why) => r.why = format!("{}; uz looked, and {why}", r.why),
            }
        }
        refusal = Some(r);
        break;
    }
    let Some(refusal) = refusal else {
        if let Some(key) = current_package().filter(|_| !goes.is_empty()) {
            say_deleted(&key, &goes.join(", ")).await;
        }
        return None;
    };
    note(&format!("refused {}: {}", refusal.kind.what(), refusal.why));
    // No question: the answer is the same for everyone.
    if refusal.kind == Kind::Main {
        let branch = current_package().map_or("the package's own branch".into(), |key| {
            format!("git push origin HEAD:refs/heads/{}", trace::goes_to(&key))
        });
        return Some(format!(
            "refused in code: {}. The primary branch takes nothing from drive directly. Push the \
             work to its own branch instead ({branch}), then call drive merge: it opens the pull \
             request and merges it, on the package's approval. Don't ask a person for it.",
            refusal.why
        ));
    }
    let head = format!(
        "refused in code: {} ({}). uz drives on its own and this can't be undone without a \
         person.",
        refusal.why,
        refusal.kind.what()
    );
    let Some(key) = current_package() else {
        return Some(format!(
            "{head} If the work needs it, drive park the package it is for with the question; \
             else take a way that doesn't need it."
        ));
    };
    // Mostly a scratch file the work can do without: no question for that,
    // until uz wants it a second time.
    if refusal.kind == Kind::Remove && !WARNED.swap(true, Ordering::Relaxed) {
        return Some(format!(
            "{head} Leave it where it is and carry on: a scratch file needs no cleaning up, and \
             one made under {} on this machine, by its whole path, can go. Nobody was asked. Only if the work \
             itself can't be done without removing this, run it again, and uz asks a person.",
            std::env::temp_dir().display()
        ));
    }
    // Mostly its own leftovers, which it can name so that uz sees it.
    if refusal.kind == Kind::Kube && !LOOKED.swap(true, Ordering::Relaxed) {
        let name = key.to_lowercase().replace('-', "");
        return Some(format!(
            "{head} Nobody was asked. What you made for {key} goes without a question when uz can \
             see that it's yours: made since {key} was first taken, with {name} in its name, like \
             {name}-test, and deleted by a plain `kubectl delete` with the names written out, no \
             variables, xargs or files. A leftover that doesn't fit that can stay: carry on, and \
             name it in your summary. Only if the work itself can't be done without this, run it \
             again, and uz asks a person."
        ));
    }
    let first = REFUSED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(refusal.kind);
    if !first {
        return Some(format!(
            "{head} {key} is parked with that question already. Finish what can be done \
             without it, then end your turn."
        ));
    }
    Some(match park_refused(&key, command, &refusal).await {
        Ok(()) => format!(
            "{head} uz parked {key} with the question on the board: a yes there lets the next \
             turn on it do {}. Don't route around the refusal. Finish what can be done without \
             it, then end your turn.",
            refusal.kind.what()
        ),
        Err(err) => format!(
            "{head} Parking {key} failed ({err:#}): drive park it with the question, then end \
             your turn."
        ),
    })
}

/// Says in the package's log what uz deletes from a cluster without asking.
async fn say_deleted(key: &str, what: &str) {
    let text = format!(
        "Deletes from the cluster without asking: {}",
        cut(what, 1500)
    );
    note(&format!("{key}: {}", cut(&text, 200)));
    log(key, Did::Decided, &text);
    let said = match packages::runner() {
        Ok(runner) => runner.note(key, &text).await,
        Err(err) => Err(err),
    };
    if let Err(err) = said {
        note(&format!("{key}: its log doesn't say so: {err:#}"));
    }
}

/// Parks the package with a refused command as the question, its kind's
/// mark last, so a yes on the board lets the next turn on it run it.
async fn park_refused(key: &str, command: &str, r: &Refusal) -> Result<()> {
    let question = format!(
        "May uz run this? It is {}: {}.\n\n```bash\n{}\n```\n\nuz refuses this in code while \
         it drives alone (uzcode/uzcode#231).\n{}",
        r.kind.what(),
        r.why,
        cut(&redact(command.trim()), 1500),
        refused_mark(r.kind)
    );
    let options = [
        format!(
            "Yes: uz may do {} on its next turn on this package",
            r.kind.what()
        ),
        "No: take another way".to_string(),
    ];
    packages::runner()?.park(key, &question, &options).await?;
    let what = format!("may uz run `{}`?", one_line(&redact(command)));
    note(&format!("{key} parked: {}", cut(&what, 100)));
    keep(&format!("parked {key}: {what}"));
    log(key, Did::Parked, &what);
    Ok(())
}

fn refused_mark(kind: Kind) -> String {
    format!("{MARK_REFUSED}{} -->", kind.tag())
}

/// The kinds of refused steps the user said yes to: the first reply after
/// uz's last question about each starts with a yes (or 1, its first option).
fn granted(comments: &[Value]) -> BTreeSet<Kind> {
    let body = |c: &Value| c["body"].as_str().unwrap_or_default().to_string();
    Kind::ALL
        .into_iter()
        .filter(|&kind| {
            let mark = refused_mark(kind);
            let Some(asked) = comments.iter().rposition(|c| body(c).contains(&mark)) else {
                return false;
            };
            comments[asked + 1..]
                .iter()
                .find(|c| !body(c).contains(MARK))
                .is_some_and(|c| yes(&body(c)))
        })
        .collect()
}

/// Whether a reply says yes.
fn yes(reply: &str) -> bool {
    let first = reply
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_end_matches(|c: char| ".,!:)".contains(c))
        .to_lowercase();
    matches!(
        first.as_str(),
        "1" | "yes" | "y" | "ok" | "okay" | "sure" | "go" | "approve" | "approved" | "lgtm"
    )
}

/// A command with the passwords and tokens in it taken out, for the board.
fn redact(command: &str) -> String {
    static URL: OnceLock<regex::Regex> = OnceLock::new();
    static NAMED: OnceLock<regex::Regex> = OnceLock::new();
    let url = URL
        .get_or_init(|| regex::Regex::new(r"(://[^/\s:@]+:)[^@\s]+@").expect("the regex is valid"));
    let named = NAMED.get_or_init(|| {
        regex::Regex::new(
            r"(?i)((?:password|passwd|pass|token|secret|api[_-]?key|auth)[\w-]*(?:=|:\s*|\s+))[^\s'\x22]+",
        )
        .expect("the regex is valid")
    });
    let command = url.replace_all(command, "${1}***@");
    named.replace_all(&command, "${1}***").into_owned()
}

/// A turn on the board is starting (true) or over: nobody is at the
/// terminal while it runs.
pub(super) fn set_alone(on: bool) {
    ALONE.store(on, Ordering::Relaxed);
}

/// Nobody is at the terminal: nothing may wait on the user.
pub(super) fn alone() -> bool {
    ALONE.load(Ordering::Relaxed)
}

/// What `ask_user` gives back when nobody is at the terminal, straight away.
pub(super) fn unattended(question: &str, options: &[String]) -> String {
    let pick = match options.first() {
        Some(first) => format!(
            "Your own pick stands: \"{first}\", unless you said another \
                                option is best."
        ),
        None => "Answer it yourself.".to_string(),
    };
    format!(
        "Nobody is at the terminal to answer \"{}\": uz drives on its own, and the people \
         who approve and answer work with you through the board, when they come by, with the \
         last word on anything you decide. {pick} If the choice can be undone later, go ahead \
         with it and write it in the package's log with drive decide (what you chose, why, \
         and how to change it), then carry on: forgiveness, not permission. If it can't be \
         undone (deleting data, an outside party, money, something only a person has, like a \
         credential or a hardware key), don't do it: call drive park with the question and \
         its options, finish what can be done without it, and end your turn; uz goes on with \
         the next package and comes back to this one once someone answers.",
        one_line(question)
    )
}

/// Says what the run did: printed, kept in the state directory, handed to
/// the next suggestion, and written in the log of every package it names,
/// where whoever looks at them reads it (not on Forgejo: ADR-0005).
async fn digest(run: Run) {
    let logged = std::mem::take(&mut *LOG.lock().unwrap_or_else(|e| e.into_inner()));
    if run.turns.is_empty() && logged.is_empty() {
        return;
    }
    // Each package's last word in the run, in the order uz got to them.
    let mut ended: Vec<(String, String, String)> = Vec::new();
    for (key, title, state) in &run.turns {
        ended.retain(|(k, _, _)| k != key);
        ended.push((key.clone(), title.clone(), state.clone()));
    }
    let said = |state: &str| match state {
        "review" => "handed in for review".to_string(),
        "parked" => "parked, waiting for an answer".to_string(),
        "in_progress" => "done, and still to be handed in".to_string(),
        "backlog" => "back in the backlog".to_string(),
        other => format!("now {other}"),
    };
    let mine = |what: Did| -> Vec<String> {
        logged
            .iter()
            .filter(|l| l.what == what)
            .map(|l| format!("- {}: {}", l.key, cut(&l.text, 300)))
            .collect()
    };
    let section = |title: &str, lines: Vec<String>| {
        if lines.is_empty() {
            format!("{title}: none\n")
        } else {
            format!("{title}:\n{}\n", lines.join("\n"))
        }
    };
    let (decided, parked, proposed) = (mine(Did::Decided), mine(Did::Parked), mine(Did::Proposed));
    let mut text = format!(
        "Drive digest of {}, {} to {}\n\n",
        seat().name,
        run.started.format("%Y-%m-%d %H:%M"),
        chrono::Local::now().format("%Y-%m-%d %H:%M")
    );
    text.push_str(&section(
        "Worked on",
        ended
            .iter()
            .map(|(key, title, state)| {
                let used = run.used.get(key).map(|used| format!(" ({used} so far)"));
                format!(
                    "- {key} {title}: {}{}",
                    said(state),
                    used.unwrap_or_default()
                )
            })
            .collect(),
    ));
    let merged = mine(Did::Merged);
    if !merged.is_empty() {
        text.push_str(&section("Merged, on their approval", merged));
    }
    text.push_str(&section(
        "Decided on its own (in their logs)",
        decided.clone(),
    ));
    text.push_str(&section("Parked with a question", parked.clone()));
    let left = mine(Did::Left);
    if !left.is_empty() {
        text.push_str(&section(
            "Left for a uz that has what it takes, or until a set time",
            left,
        ));
    }
    text.push_str(&section("Proposed, waiting for approval", proposed.clone()));
    let counts = format!(
        "{} worked on, {} handed in, {} decided, {} parked, {} proposed",
        ended.len(),
        run.handed_in().len(),
        decided.len(),
        parked.len(),
        proposed.len()
    );
    eprintln!("\n{text}");
    if let Some(dir) = super::state_dir().map(|d| d.join("drive-digest")) {
        // Two uz on one machine may end a run in the same minute.
        let nth = match seat().nth {
            1 => String::new(),
            n => format!("-{n}"),
        };
        let file = dir.join(format!(
            "{}{nth}.md",
            chrono::Local::now().format("%Y-%m-%d-%H%M")
        ));
        if std::fs::create_dir_all(&dir).is_ok() && std::fs::write(&file, &text).is_ok() {
            note(&format!("digest kept in {}", file.display()));
        }
    }
    keep(&format!("digest: {counts}"));
    if let Ok(runner) = packages::runner() {
        let mut keys: Vec<&str> = ended.iter().map(|(k, _, _)| k.as_str()).collect();
        for l in &logged {
            if !keys.contains(&l.key.as_str()) {
                keys.push(&l.key);
            }
        }
        let event = cut(&text, 12_000);
        for key in keys {
            if let Err(err) = runner.note(key, &event).await {
                note(&format!("the digest didn't go in {key}'s log: {err:#}"));
            }
        }
    }
    *DIGEST.lock().unwrap_or_else(|e| e.into_inner()) = Some(text);
}

/// The strings in the list `args[name]`.
fn strings_in(args: &Value, name: &str) -> Vec<String> {
    args[name]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

/// `drive needs`: this uz lacks what `key` takes. The package the turn is
/// on goes back to the backlog, with what it did on a remote, for a uz that
/// has it; one in the backlog waits for such a uz.
async fn need(key: &str, args: &Value) -> Result<String> {
    let key = crate::work::package_key(key)?;
    let needs = crate::work::needs_of(&strings_in(args, "needs"))?;
    if needs.is_empty() {
        bail!("needs takes needs: {}", crate::work::NEEDS_HOW);
    }
    // Tested now: what was there as the turn began may be gone, or be
    // there since.
    let has = has::again(&needs).await;
    let lacks = has::lacks(&needs, &has);
    if lacks.is_empty() {
        bail!(
            "this uz has {}, tested just now, so another one would do no better. If it fails \
             in spite of that, fix it, or drive park with the error",
            needs.join(", ")
        );
    }
    let runner = packages::runner()?;
    let mine = current_package().as_deref() == Some(key.as_str());
    let why = with_work(runner, &key, args).await?;
    runner.need(&key, &lacks, &why, &has).await?;
    let takes = lacks.join(", ");
    note(&format!("{key} left for a uz that has {takes}"));
    keep(&format!("left {key} for a uz that has {takes}"));
    log(&key, Did::Left, &format!("it takes {takes}"));
    Ok(match mine {
        true => format!(
            "{key} is back in the backlog, for a uz that has {takes}. Do nothing more on it: \
             another uz may be on it already. End your turn with a short summary."
        ),
        false => format!("{key} waits for a uz that has {takes}"),
    })
}

/// The note that goes with `key` as it's handed back: the model's own, and
/// for the package the turn is on, where its work so far is. An error while
/// some of that is only on this machine, since another uz may go on with it.
async fn with_work(runner: &packages::Runner, key: &str, args: &Value) -> Result<String> {
    let mut why = args["note"].as_str().unwrap_or_default().trim().to_string();
    if current_package().as_deref() != Some(key) {
        return Ok(why);
    }
    let package = runner.show(key).await?;
    let left = trace::left(key, &checkouts_of(&package, seat()));
    let branch = trace::goes_to(key);
    if !left.unpushed.is_empty() {
        bail!(
            "{key} isn't handed back yet: these commits are only on this machine, where \
             the next uz can't get them: {}. Push them to a branch (git push origin \
             HEAD:refs/heads/{branch}), then call this again",
            left.unpushed.join("; ")
        );
    }
    let told = UNCOMMITTED_SAID.swap(true, Ordering::Relaxed);
    if !left.uncommitted.is_empty() && !told {
        bail!(
            "{key} isn't handed back yet: there are changes nobody committed in {}. \
             Commit what's yours and push it to the branch {branch}, then call this \
             again. Leave what isn't yours as it is",
            left.uncommitted.join(", ")
        );
    }
    if !left.pushed.is_empty() {
        why.push_str(&format!("\n\nIts work so far: {}", left.pushed.join("; ")));
    }
    Ok(why.trim().to_string())
}

/// `drive wait`: `key` can only go on after a set time. The package the turn
/// is on goes back to the backlog until then, with what it did on a remote;
/// one in the backlog stays there.
async fn wait(key: &str, args: &Value) -> Result<String> {
    let arg = |k: &str| args[k].as_str().unwrap_or_default().trim().to_string();
    let key = crate::work::package_key(key)?;
    let (until, what) = (arg("until"), arg("what"));
    if until.is_empty() || what.is_empty() {
        bail!(
            "wait needs until ({}) and what it waits for",
            crate::work::UNTIL_HOW
        );
    }
    let until = crate::work::until_of(&until, chrono::Utc::now())?;
    let runner = packages::runner()?;
    let mine = current_package().as_deref() == Some(key.as_str());
    let why = with_work(runner, &key, args).await?;
    runner.hold(&key, &until.to_rfc3339(), &what, &why).await?;
    let waits = format!(
        "waits until {}, for: {what}",
        until.format("%Y-%m-%d %H:%M UTC")
    );
    note(&format!("{key} {waits}"));
    keep(&format!("{key} {waits}"));
    log(&key, Did::Left, &format!("it {waits}"));
    Ok(match mine {
        true => format!(
            "{key} is back in the backlog and {waits}. uz takes it up by itself after that, \
             its approval and answers still standing. Do nothing more on it, and end your turn \
             with a short summary."
        ),
        false => format!("{key} {waits}"),
    })
}

/// The `drive` tool: `remember`, `decide`, `park`, `needs`, `wait`, `title`,
/// `repo`, `merge`, `issue`, `comment`, `document`, `live` and `propose`.
pub(super) async fn tool(args: &Value) -> Result<String> {
    let arg = |k: &str| args[k].as_str().unwrap_or_default().trim().to_string();
    match arg("action").as_str() {
        "remember" => {
            let what = arg("note");
            if what.is_empty() {
                bail!("remember needs a note");
            }
            keep(&format!("note: {what}"));
            Ok("kept for the next suggestions".into())
        }
        "decide" | "park" | "needs" | "wait" => {
            let key = Some(arg("package"))
                .filter(|k| !k.is_empty())
                .or_else(current_package)
                .context("which package? give package (its key, like WP-7)")?;
            if arg("action") == "needs" {
                return need(&key, args).await;
            }
            if arg("action") == "wait" {
                return wait(&key, args).await;
            }
            package_tool(&key, arg("action") == "park", args).await
        }
        "title" => {
            let title = arg("title");
            if title.is_empty() {
                bail!("title needs the title");
            }
            let key = current_package().context("no turn on a package, so none to give a title")?;
            packages::runner()?.title(&key, &title).await?;
            note(&format!("{key} is titled {title}"));
            Ok(format!("{key} is called \"{title}\" now; carry on"))
        }
        "repo" => {
            let key =
                current_package().context("no turn on a package, so none to be let in for")?;
            let repo = Some(arg("repo")).filter(|r| !r.is_empty());
            let way = packages::runner()?.let_in(&key, repo.as_deref()).await?;
            trace::let_in(&way)?;
            note(&format!("{key}: let into {}", way.repo));
            Ok(format!(
                "git may push to {0} now, as {1}, on the branch {2}; its primary branch is {3}. \
                 Its address is {4}/{0}.git",
                way.repo, way.login, way.branch, way.base, way.forge
            ))
        }
        "merge" => merge().await,
        "issue" | "comment" => write_issue(arg("action") == "issue", args).await,
        "document" => hand_in_document(&arg("path"), &strings_in(args, "files")).await,
        "live" => look_live(&strings_in(args, "urls")).await,
        "propose" => propose(args).await,
        other => Err(anyhow!(
            "there is no drive action '{other}'; one of remember, decide, park, needs, wait, \
             title, repo, merge, issue, comment, document, live, propose"
        )),
    }
}

/// `drive merge`: what's pushed of the package the turn is on, merged into
/// the primary branches by the board. The package's approval is the yes to
/// it, so nobody is asked.
async fn merge() -> Result<String> {
    let key = current_package().context("no turn on a package, so nothing to merge")?;
    let runner = packages::runner()?;
    let left = trace::left(&key, &checkouts_of(&runner.show(&key).await?, seat()));
    if !left.unpushed.is_empty() {
        bail!(
            "nothing is merged yet: these commits aren't pushed: {}. git push origin {} first",
            left.unpushed.join("; "),
            trace::goes_to(&key)
        );
    }
    let merged = runner.merge(&key).await?;
    if merged.is_empty() {
        return Ok(format!(
            "nothing to merge: the primary branch has all that's pushed on {}",
            trace::goes_to(&key)
        ));
    }
    let merged = merged.join(", ");
    note(&format!("{key} merged: {merged}"));
    keep(&format!("merged {key}: {merged}"));
    log(&key, Did::Merged, &merged);
    Ok(format!(
        "merged {merged}. git fetch origin has it on the primary branch; carry on with what \
         comes after: deploy, install, and prove it (drive live for what a server runs now). \
         For another change, commit on top of \
         origin/HEAD, push the branch and merge again"
    ))
}

/// `drive issue` (`new`) and `drive comment`: the board writes it on the
/// forge as drive's own account, with a link to the package the turn is on.
async fn write_issue(new: bool, args: &Value) -> Result<String> {
    let arg = |k: &str| args[k].as_str().unwrap_or_default().trim().to_string();
    let key = current_package().context(
        "no turn on a package, so nothing to write on the forge for: propose a package instead",
    )?;
    let runner = packages::runner()?;
    let body = trace::hide(&arg("body"));
    let (did, at) = if new {
        let title = trace::hide(&arg("title"));
        if title.is_empty() {
            bail!("issue needs a title");
        }
        let repo = Some(arg("repo")).filter(|r| !r.is_empty());
        let made = runner.file_issue(&key, repo.as_deref(), &title, &body);
        ("filed", made.await?)
    } else {
        let issue = arg("issue");
        if issue.is_empty() || body.is_empty() {
            bail!("comment needs the issue (owner/name#N) and a body");
        }
        let close = args["close"] == true;
        let said = runner.say_on_issue(&key, &issue, &body, close);
        let did = if close { "closed" } else { "commented on" };
        (did, said.await?)
    };
    let done = format!("{did} {} as {}: {}", at.issue, at.login, at.url);
    note(&format!("{key} {done}"));
    keep(&format!("{key} {done}"));
    Ok(format!("{done}. It links to {key}"))
}

/// `drive document`: the Markdown file at `path`, with what it names and the
/// other `files`, as a page on the board for the package the turn is on.
async fn hand_in_document(path: &str, files: &[String]) -> Result<String> {
    let key = current_package().context("no turn on a package, so none to hand it in for")?;
    if path.is_empty() {
        bail!("document needs path: the Markdown file, its images and files beside it");
    }
    let document = document::read(&super::expand_home(path), files)?;
    let runner = packages::runner()?;
    let (version, title) = runner.deliver(&key, document.to_json()).await?;
    note(&format!("{key} handed in document {version}: {title}"));
    keep(&format!("handed in a document of {key}: {title}"));
    let at = match document::page(runner.api(), &key, version) {
        Some(page) => format!(" at {page}"),
        None => String::new(),
    };
    Ok(format!(
        "document {version} of {key}, \"{title}\", is on the board{at}, with {}. It stays as it \
         is: handing it in again makes the next one",
        document.with()
    ))
}

/// `drive live`: uz looks at each of `urls` itself, for the version the
/// server says it runs, and puts what it saw in the summary.
async fn look_live(urls: &[String]) -> Result<String> {
    let key = current_package().context("no turn on a package, so no summary to put it in")?;
    if urls.is_empty() {
        bail!("live needs urls: the servers to look at, like https://example.com");
    }
    let package = packages::runner()?.show(&key).await?;
    let tops = trace::tops(&checkouts_of(&package, seat()));
    let (mut saw, mut not) = (Vec::new(), Vec::new());
    for url in urls {
        match live::look(url, &key, &tops).await {
            Ok(line) => {
                note(&format!("{key} live: {line}"));
                saw.push(line);
            }
            Err(err) => not.push(format!("{err:#}")),
        }
    }
    let saw = match saw.is_empty() {
        true => String::new(),
        false => format!("uz puts this in your summary:\n{}", saw.join("\n")),
    };
    if !not.is_empty() {
        bail!("not seen live:\n{}\n{saw}", not.join("\n"));
    }
    Ok(saw)
}

/// `drive decide` and `drive park` on a work package: a decision goes in
/// its log, a question parks it on the board.
async fn package_tool(key: &str, parking: bool, args: &Value) -> Result<String> {
    let arg = |k: &str| args[k].as_str().unwrap_or_default().trim().to_string();
    let key = crate::work::package_key(key)?;
    let runner = packages::runner()?;
    let why = match arg("note") {
        n if n.is_empty() => String::new(),
        n => format!("\n\n{n}"),
    };
    if parking {
        let question = arg("question");
        if question.is_empty() {
            bail!("park needs the question");
        }
        let options: Vec<String> = args["options"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o.as_str().map(|o| o.trim().to_string()))
            .filter(|o| !o.is_empty())
            .collect();
        runner
            .park(&key, &format!("{question}{why}"), &options)
            .await?;
        note(&format!("{key} parked: {}", cut(&one_line(&question), 100)));
        keep(&format!("parked {key}: {question}"));
        log(&key, Did::Parked, &question);
        return Ok(if current_package().as_deref() == Some(key.as_str()) {
            format!(
                "{key} is parked with the question; it waits for an answer on the board. \
                 Finish what can be done without the answer, then end your turn."
            )
        } else {
            format!(
                "{key} is parked with the question; it waits for an answer on the board, and \
                 uz takes it once someone approved it with that answer."
            )
        });
    }
    let choice = arg("choice");
    if choice.is_empty() {
        bail!("decide needs the choice");
    }
    runner
        .note(&key, &format!("Decided: {choice}{why}"))
        .await?;
    note(&format!("{key} decided: {}", cut(&one_line(&choice), 100)));
    keep(&format!("decided on {key}: {choice}"));
    log(&key, Did::Decided, &choice);
    Ok(format!("written in {key}'s log; carry on"))
}

/// `drive propose`: a new package under uz's own name, waiting for a
/// person's approval.
async fn propose(args: &Value) -> Result<String> {
    let arg = |k: &str| args[k].as_str().unwrap_or_default().trim().to_string();
    let (title, body, repo) = (arg("title"), arg("body"), arg("repo"));
    if title.is_empty() || body.is_empty() {
        bail!("propose needs a title and a body");
    }
    let repo = Some(repo.as_str()).filter(|r| !r.is_empty());
    if repo.is_some_and(|r| r.split('/').filter(|p| !p.is_empty()).count() != 2) {
        bail!("propose takes repo as owner/name: where the work is done");
    }
    let needs = crate::work::needs_of(&strings_in(args, "needs"))?;
    let mut links = Vec::new();
    for key in args["packages"].as_array().into_iter().flatten() {
        let key = crate::work::package_key(key.as_str().unwrap_or_default())?;
        links.push(json!({"kind": "package", "target": key, "relation": "relates"}));
    }
    for issue in args["issues"].as_array().into_iter().flatten() {
        links.push(
            json!({"kind": "forgejo_issue", "target": issue.as_str().unwrap_or_default().trim()}),
        );
    }
    let place = |k: &str| Some(arg(k)).filter(|v| !v.is_empty());
    let made = packages::runner()?
        .propose(json!({
            "title": title, "body": body, "repo": repo, "needs": needs, "links": links,
            "project": place("project"), "part_of": place("part_of"),
        }))
        .await?;
    let key = made["key"].as_str().unwrap_or_default().to_string();
    note(&format!("proposed {key} {}", cut(&one_line(&title), 100)));
    keep(&format!("proposed {key}: {title}"));
    log(&key, Did::Proposed, &title);
    Ok(format!(
        "proposed {key} \"{title}\": it waits as a proposal until a person approves it"
    ))
}

/// The `drive` tool, for the model when `--drive` is on.
pub(super) fn tool_spec() -> Value {
    let string = |description: &str| json!({"type": "string", "description": description});
    let strings = |description: &str| json!({"type": "array", "items": {"type": "string"}, "description": description});
    json!({"type": "function", "function": {
        "name": "drive",
        "description": "uz drives this session (`uz --drive`): it takes approved work \
                        packages from the board, one by one, clearing the context between \
                        them. remember keeps a short note on what the user likes, wants or \
                        turned down, for later suggestions. While uz runs the board, nobody \
                        is at the terminal and people work with you through it: decide \
                        writes a choice you made yourself in a package's log (choice, note \
                        with why and how to change it), for anything that can be undone; \
                        park puts a question on a package (question, options, note) and holds \
                        it until a person answers on the board, for a step that can't be \
                        undone or needs something only a person has; needs says what a \
                        package takes that this machine lacks (needs, note), so it goes to a \
                        uz that has it: never park for that; wait holds a package that can \
                        only go on after a set time until then (until, what, note), and uz \
                        takes it up again by itself: never park to ask about the clock, and \
                        never sit it out. All four act on the package \
                        the turn is on, or on the one package names (the runway handles \
                        coming packages that way). title gives the package the turn is on a better \
                        title. repo has drive's forge account let into another \
                        repository the package names (repo), so git can push its branch \
                        there. merge has the work pushed on the package's branch merged into \
                        the primary branch, once its checks pass: the package's approval is the \
                        yes to it, so never park to ask for a merge, a push, a deploy or an \
                        install. issue files one on the forge (title, body, repo) and \
                        comment says something on one (issue, body, and close to close it), both \
                        from drive's own account and with a link to the package the turn is on: \
                        the way for all you write there, never fj or the user's login. \
                        document hands in a report, a plan or anything else people are to read, \
                        as a page on the board: a Markdown file (path) with the images and \
                        files it names beside it; handed in again it's the next one, and those \
                        before stay as they were. live has \
                        uz look at the servers a deploy went to (urls) \
                        for the version each one says it runs, and puts what it saw in your \
                        summary: only that makes a change live. propose makes a new package under uz's name \
                        (title, body, repo, and the packages and issues it comes from): first \
                        make sure that what it says is still true and that no open package \
                        covers it. It \
                        waits as a proposal until a person approves it: uz never approves.",
        "parameters": {"type": "object", "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "remember", "decide", "park", "needs", "wait", "title", "repo", "merge",
                    "issue", "comment", "document", "live", "propose",
                ],
                "description": "what to do",
            },
            "package": string("for decide, park, needs and wait, the package's key (WP-7); without \
                               it, the package the turn is on"),
            "needs": strings(&format!(
                "for needs, what the package takes that this uz lacks; for propose, what a uz \
                 has to have to take it, when it's out of the ordinary; {}",
                crate::work::NEEDS_HOW
            )),
            "until": string(&format!("for wait, {}", crate::work::UNTIL_HOW)),
            "what": string("for wait, what it waits for, in one short plain line, as people read \
                            it on the board"),
            "choice": string("for decide, what you chose, in a line"),
            "question": string("for park, the question, in a line"),
            "options": strings("for park, the answers to pick from, the best first"),
            "note": string("for remember, what to keep, in one line; for decide, why and how \
                            to change it later; for park, why it can't go on without a person; \
                            for needs and wait, what's done and what's left"),
            "title": string("for title and propose, the package's title: one short line, 80 \
                             characters at most; for issue, the issue's"),
            "issue": string("for comment, the issue, as owner/name#N"),
            "close": json!({"type": "boolean", "description": "for comment, close the issue with it"}),
            "body": string(&format!(
                "for issue and comment, the text in Markdown; for propose, the prompt a turn \
                 gets once a person approved it. {}",
                crate::work::PLAIN
            )),
            "project": string("for propose, the result it is for: the key of a project (P-3), or \
                               a new result in a few plain words; without it, the project of the \
                               first of packages"),
            "part_of": string("for propose, the key of the package it is a part of: it goes in \
                               that one's project, and that one waits for it"),
            "repo": string("for propose, owner/name of the repo the work is done in; left out only \
                            when it can't be told; for repo, the one to be let into; for issue, \
                            where it's filed, the package's own without it"),
            "path": string("for document, the Markdown file. It's shown as text, tables, code and \
                            images: HTML in it shows as it's written, and an image from the web \
                            as a link, so put each image in a file beside it"),
            "files": strings("for document, files that go with it though its text names none of \
                              them, by their path from its directory"),
            "urls": strings("for live, the servers' addresses, like https://example.com; uz asks \
                             each at /version, or at the path you give"),
            "packages": strings("for propose, the keys of the packages it comes from"),
            "issues": strings("for propose, the Forgejo issues it is for, as owner/name#N"),
        }, "required": ["action"]},
    }})
}

/// The "what next" turn: the user is at the terminal, so it suggests from
/// the board what waits on them.
async fn suggest_prompt(first: bool) -> String {
    let on_board = matches!(packages::runner(), Ok(runner) if runner.list(None).await.is_ok());
    let board = match packages::runner() {
        Ok(runner) => match runner.list(None).await {
            Ok(board) => {
                let parked: Vec<Value> = board
                    .iter()
                    .filter(|p| p["state"] == "parked")
                    .cloned()
                    .collect();
                let parked = shown(runner, &parked).await;
                format!(
                    "The board, what waits on people first:\n{}",
                    packages::board_lines(&board, &parked)
                )
            }
            Err(err) => format!("The board can't be read: {err:#}"),
        },
        Err(err) => format!(
            "There is no board uz can take work from: {err:#}. Until there is, uz runs \
             nothing on its own."
        ),
    };
    let known = match known() {
        k if k.is_empty() => "Nothing yet: this is the first time.".to_string(),
        k => k,
    };
    let secrets = match missing_secrets().await {
        Some(missing) => format!(
            "\n\nThese secrets uz's commands read can't be had with nobody there: the keyring \
             lacks them (`uz secret keyring check`):\n{missing}\nA run on the board would stall \
             on them. The user is here now, so make them part of your one question: offer to \
             copy them into the keyring now. On a yes, run `uz secret keyring sync` yourself: a \
             desktop dialog asks for the YubiKey's PIN, once. For one that isn't in any store \
             yet, ask for it in the same question."
        ),
        None => String::new(),
    };
    let mut when = if first {
        "The session just started; the user hasn't said anything yet.".to_string()
    } else {
        "The user's last task (above) is done.".to_string()
    };
    if let Some(digest) = DIGEST.lock().unwrap_or_else(|e| e.into_inner()).take() {
        when = format!(
            "{when} uz ran the board on its own before; its digest, which the user has \
             seen:\n\n{}",
            cut(&digest, 6000)
        );
    }
    if on_board {
        return board_suggest_prompt(&when, &board, &known);
    }
    format!(
        "[uz --drive] What next? You drive this session: read the user and suggest what they \
         most likely want to do now, so all they have to do is say yes.\n\n{when}\n\n\
         {board}{secrets}\n\nWhat uz has learned about the user, the newest last:\n{known}\n\n\
         People act at the edges of the work and uz runs the rest on its own: they approve a \
         proposal into the backlog, answer a parked question, accept what was handed in or \
         send it back with notes. First work out what makes sense, quietly: what waits on \
         them longest, what unblocks the most, what they picked and turned down before. Look \
         around if it helps (uz work show KEY, git log), but briefly. Then call ask_user \
         once: the options are your picks, the best first, each a short line with why; the \
         last option is \"not now\". When they pick one, do it with `uz work`, which acts as \
         them, with their own login: show them what they decide on first (uz work show KEY); \
         `uz work answer KEY --option N`, or with their own words; `uz work accept KEY`, or \
         `uz work reopen KEY <their notes>`, `uz work comment KEY <their words>` (on one in review it sends it back too); `uz work approve KEY --sha SHA` only with the \
         sha of the body they read. When nothing waits on them, offer to turn Forgejo issues \
         into proposals (`uz work draft owner/name#N`: written by a model with no tools, \
         under their name, for them to approve), or ask what they want. When they give you \
         a task instead, do it. When they say \"not now\", end the turn with a word, nothing \
         more. When you learn something that will hold (what they care about, what they \
         never want), call drive remember."
    )
}

/// The "what next" turn once there is a board: people steer through it
/// alone, so the picks go on it as proposals and the questions on the
/// packages they're about; nothing is asked at the terminal.
fn board_suggest_prompt(when: &str, board: &str, known: &str) -> String {
    format!(
        "[uz --drive] What next? Nothing on the board is ready for uz to run. People steer uz \
         through the board alone: they approve proposals into the backlog, answer parked \
         questions and accept or reopen what was handed in, there, when they come by. So \
         don't ask at the terminal: no ask_user.\n\n{when}\n\n{board}\n\nWhat uz has \
         learned about the user, the newest last:\n{known}\n\nWork out quietly what they \
         most likely want done next: what unblocks the most, what follows from what they \
         picked and turned down before, the open issues of the milestones they follow. Look \
         around if it helps, briefly. Then put it on the board: each pick (three at most, \
         none the board has already) as a proposal with drive propose, with the project it's \
         for, and the packages and issues it comes from. {PLAIN} A question only a person can answer goes on the package it's \
         about with drive park. Then end the turn with one short line naming what you put \
         on the board. When the user gives you a task at the terminal instead, do it."
    )
}

/// A Forgejo and a token for its API: where `uz work draft` reads issues.
struct Forge {
    /// `https://git.example.com`.
    base: String,
    token: String,
}

/// The forge `uz work draft` reads `owner/name#N` from, found once.
fn forge() -> Result<&'static Forge> {
    static FORGE: OnceLock<std::result::Result<Forge, String>> = OnceLock::new();
    FORGE
        .get_or_init(|| find_forge().map_err(|e| format!("{e:#}")))
        .as_ref()
        .map_err(|e| anyhow!("{e}"))
}

fn find_forge() -> Result<Forge> {
    let scope = match crate::flag::value(None, "--drive-repo") {
        Some(scope) => scope,
        None => origin().context(
            "no forge to read issues from: set --drive-repo (UZ_DRIVE_REPO, drive_repo: under \
             uz:) to a forge, or start uz in a repo whose origin is on a Forgejo",
        )?,
    };
    let (base, _, _) =
        parse_scope(&scope).with_context(|| format!("'{scope}' is not on a forge"))?;
    let token = forge_token(&base)?;
    Ok(Forge { base, token })
}

/// Drive's token for the forge at `base`: `UZ_DRIVE_TOKEN`, else
/// forgejo-cli's.
pub fn forge_token(base: &str) -> Result<String> {
    let host = base.split("://").nth(1).unwrap_or(base);
    let token = match std::env::var("UZ_DRIVE_TOKEN") {
        Ok(token) if !token.trim().is_empty() => token,
        _ => fj_token(host).with_context(|| {
            format!("no token for {host}: set UZ_DRIVE_TOKEN or log in with fj")
        })?,
    };
    Ok(token.trim().to_string())
}

/// What a command gets while nobody is at the terminal, so nothing waits on
/// one: git asks no password and opens no editor, ssh no askpass, gpg's
/// pinentry and sudo's askpass aren't pointed at the user's terminal. The
/// commands already run in a session of their own, with no terminal to read
/// a passphrase from (see `start` in chat.rs). And `uz work` only reads the
/// board, whoever's login the machine still has.
const QUIET: &[(&str, Option<&str>)] = &[
    ("GIT_TERMINAL_PROMPT", Some("0")),
    ("GIT_ASKPASS", Some("false")),
    ("SSH_ASKPASS_REQUIRE", Some("never")),
    ("GIT_EDITOR", Some("true")),
    ("GIT_SEQUENCE_EDITOR", Some("true")),
    ("EDITOR", Some("true")),
    ("VISUAL", Some("true")),
    ("GPG_TTY", None),
    ("SUDO_ASKPASS", None),
    (crate::work::DRIVE_ALONE_VAR, Some("1")),
];

/// Where the gpg that never asks lives, first on a lone command's PATH.
fn shim_dir() -> Option<PathBuf> {
    super::state_dir().map(|d| d.join("drive-bin"))
}

/// Writes `gpg` and `gpg2` into `dir`, each the real one found on `path`
/// with `--pinentry-mode error`: a key that needs a passphrase or a card's
/// PIN fails straight away instead of a pinentry waiting for the night.
/// And `cargo`, which has the uz of this machine build one at a time: each
/// build takes all the cores and memory it gets. And `fj`, which only reads
/// on `forge`, the host of drive's own. Whether at least one is there.
fn write_shims(dir: &Path, path: &[PathBuf], forge: &str) -> bool {
    let mut any = false;
    for name in ["gpg", "gpg2", "cargo", "fj"] {
        let Some(real) = path
            .iter()
            .map(|d| d.join(name))
            .find(|p| p.is_file() && !p.starts_with(dir))
        else {
            continue;
        };
        let real = real.to_string_lossy();
        if real.contains('\'') {
            continue;
        }
        let script = match name {
            "cargo" => {
                let lock = dir.join("build.lock").to_string_lossy().into_owned();
                if lock.contains('\'') {
                    continue;
                }
                CARGO_SHIM
                    .replace("@CARGO@", &real)
                    .replace("@LOCK@", &lock)
            }
            "fj" if forge.contains('\'') => continue,
            "fj" => FJ_SHIM.replace("@FJ@", &real).replace("@FORGE@", forge),
            _ => format!(
                "#!/bin/sh\n# uz --drive: nobody is at the terminal, so gpg asks no passphrase \
                 or PIN.\nexec '{real}' --pinentry-mode error \"$@\"\n"
            ),
        };
        let file = dir.join(name);
        if std::fs::read_to_string(&file).ok().as_deref() != Some(script.as_str())
            && write_program(&file, &script).is_err()
        {
            continue;
        }
        any = true;
    }
    any
}

/// `cargo` for the uz that drive: what builds waits for the build of any
/// other one here. What such a build runs itself (a test that calls cargo)
/// has the lock already, and `-o` keeps it from what a build leaves running,
/// like sccache's server. `cargo run` may run for good, so it doesn't wait.
const CARGO_SHIM: &str = r#"#!/bin/sh
# uz --drive: the uz side by side on this machine build one at a time.
for arg; do
    case $arg in
    -* | +*) ;;
    *) break ;;
    esac
done
case $arg in
b | build | c | check | clippy | t | test | bench | d | doc | rustc | install | nextest)
    if [ -z "$UZ_BUILD_LOCKED" ] && command -v flock >/dev/null; then
        export UZ_BUILD_LOCKED=1
        flock -n '@LOCK@' true ||
            echo "uz: another uz on this machine is building; this waits for its turn" >&2
        exec flock -o '@LOCK@' '@CARGO@' "$@"
    fi
    ;;
esac
exec '@CARGO@' "$@"
"#;

/// `fj` for a uz that drives alone. It's signed in as the machine's user,
/// whose name must not be on what uz writes: on drive's forge it only reads,
/// and says what writes there instead. What it doesn't know is a write.
/// Another forge has to be named, as fj takes this one from the checkout.
const FJ_SHIM: &str = r#"#!/bin/sh
# uz --drive: what uz writes on the forge comes from its own account, not
# from the login fj has here.
host= noun= reads= skip=
for arg; do
    if [ -n "$skip" ]; then
        [ "$skip" != host ] || host=$arg
        skip=
        continue
    fi
    case $arg in
    --) break ;;
    -h | --help) exec '@FJ@' "$@" ;;
    -H | --host) skip=host ;;
    --host=*) host=${arg#*=} ;;
    -H*) host=${arg#-H} host=${host#=} ;;
    -C | --cwd | --style | -R | --remote | -r | --repo) skip=value ;;
    -*) ;;
    *)
        [ -z "$reads" ] || continue
        if [ -z "$noun" ]; then
            noun=$arg
            case $arg in version | whoami | completion | help) reads=yes ;; esac
            continue
        fi
        case $arg in
        # What its own verb comes after.
        asset | block | depend | gpg | key | label | labels | member | repo | review | secrets | \
            team | variables) ;;
        activity | browse | checkout | clone | contents | download | followers | following | \
            list | members | orgs | readme | repos | search | star-status | status | tasks | \
            templates | view | watch-status) reads=yes ;;
        *) reads=no ;;
        esac
        ;;
    esac
done
host=${host#*://} host=${host%%/*}
if [ "$reads" = yes ] || [ -z "$noun" ] ||
    { [ -n "$host" ] && [ -n '@FORGE@' ] && [ "$host" != '@FORGE@' ]; }; then
    exec '@FJ@' "$@"
fi
echo "uz: fj would write this as the user of this machine, so it didn't run. On" \
    "'@FORGE@' you write as uz's own account: drive issue files one, drive comment" \
    "says something on one and can close it, drive merge opens and merges a pull request." \
    "What none of them does you can't do there: say so in your summary. For another" \
    "forge, name it with -H." >&2
exit 1
"#;

/// The host of the forge drive has its account on; empty when it isn't known.
fn forge_host() -> &'static str {
    static HOST: OnceLock<String> = OnceLock::new();
    HOST.get_or_init(|| {
        let forge = crate::work::forge().unwrap_or_default();
        forge.split("://").last().unwrap_or_default().to_string()
    })
}

/// Why `command` may not run when it goes to the user's own login on a
/// forge past the `fj` above: to its token, or to fj by its path.
fn as_the_user(command: &str) -> Option<&'static str> {
    static FJ: OnceLock<regex::Regex> = OnceLock::new();
    let by_path = FJ.get_or_init(|| {
        regex::Regex::new(r#"(?:^|[\s;&|(`"'])[~$\w{}./-]*/fj["']?[ \t]+[\w-]"#).expect("a regex")
    });
    let token = command.contains("forgejo-cli") && command.contains("keys.json");
    (token || by_path.is_match(command)).then_some(
        "refused in code: that is the login of this machine's user on the forge, and what uz \
         does there comes from its own account. To read, call fj by its name alone. To write, \
         drive issue files one, drive comment says something on one and can close it, and drive \
         merge opens and merges a pull request. What none of them does you can't do there: say \
         so in your summary. Don't ask a person for it.",
    )
}

/// Writes an executable, whole or not at all: other uz may run it now.
fn write_program(file: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = file.parent().unwrap_or(Path::new("/"));
    std::fs::create_dir_all(dir)?;
    let mut new = tempfile::NamedTempFile::new_in(dir)?;
    std::io::Write::write_all(&mut new, text.as_bytes())?;
    new.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o755))?;
    // Closed before it's in place, as a file open for writing can't run.
    new.into_temp_path().persist(file)?;
    Ok(())
}

/// Sets a command's environment for whether anyone is at the terminal:
/// alone, [`QUIET`] and the gpg shim go in; else what they changed goes back
/// to uz's own, as the commands' environment carries over from one to the
/// next.
pub(super) fn quiet_env(env: &mut Vec<(OsString, OsString)>) {
    let shims = shim_dir();
    let shims = shims.as_deref().map(|dir| (dir, forge_host()));
    quiet_env_in(env, alone(), shims, |k| std::env::var_os(k));
    let board = on().then(packages::runner).and_then(Result::ok);
    board_env(env, board.map(packages::Runner::api));
    trace::env(env);
}

/// Tells `uz work` in a command which board drive is on, so it reads there
/// with drive's own access and needs no login of the user's. Where the board
/// is, never the key.
fn board_env(env: &mut Vec<(OsString, OsString)>, api: Option<&str>) {
    env.retain(|(k, _)| k != crate::work::DRIVE_BOARD_VAR);
    if let Some(api) = api {
        env.push((crate::work::DRIVE_BOARD_VAR.into(), api.into()));
    }
}

fn quiet_env_in(
    env: &mut Vec<(OsString, OsString)>,
    alone: bool,
    shims: Option<(&Path, &str)>,
    own: impl Fn(&str) -> Option<OsString>,
) {
    let set = |env: &mut Vec<(OsString, OsString)>, key: &str, value: Option<OsString>| {
        env.retain(|(k, _)| k != key);
        if let Some(value) = value {
            env.push((key.into(), value));
        }
    };
    let get = |env: &[(OsString, OsString)], key: &str| {
        env.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };
    for (key, ours) in QUIET {
        let ours = ours.map(OsString::from);
        if alone {
            set(env, key, ours);
        } else if get(env, key) == ours && own(key) != ours {
            set(env, key, own(key));
        }
    }
    let path: Vec<PathBuf> = get(env, "PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    let mut rest: Vec<PathBuf> = path
        .iter()
        .filter(|d| shims.is_none_or(|(s, _)| d.as_path() != s))
        .cloned()
        .collect();
    if let Some((shims, forge)) = shims
        && alone
        && write_shims(shims, &rest, forge)
    {
        rest.insert(0, shims.to_path_buf());
    }
    if rest != path
        && let Ok(joined) = std::env::join_paths(&rest)
    {
        set(env, "PATH", Some(joined));
    }
}

/// A "what next" turn is starting (true) or over.
pub(super) fn suggesting(on: bool) {
    SUGGESTING.store(on, Ordering::Relaxed);
}

/// The user answered a question: kept when a suggestion asked it.
pub(super) fn asked(question: &str, options: &[String], answer: &str) {
    if !on() || !SUGGESTING.load(Ordering::Relaxed) {
        return;
    }
    let options = if options.is_empty() {
        String::new()
    } else {
        format!(" (offered: {})", options.join(" | "))
    };
    keep(&format!(
        "asked \"{}\"{options}; the user said \"{}\"",
        one_line(question),
        one_line(answer)
    ));
}

/// Where what uz learns about the user is kept.
fn known_path() -> Option<PathBuf> {
    // A test's words aren't the user's.
    if cfg!(test) {
        return None;
    }
    super::state_dir().map(|d| d.join("drive.md"))
}

/// A dated line at the end of `drive.md`.
fn keep(line: &str) {
    let Some(path) = known_path() else { return };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let line = format!(
        "- {} {}\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M"),
        one_line(line)
    );
    use std::io::Write;
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut f| f.write_all(line.as_bytes()));
}

/// The newest lines of `drive.md`.
fn known() -> String {
    let text = known_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(KNOWN_LINES)..].join("\n")
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// At most `max` bytes of `text`, cut on a char boundary.
fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// The `missing` lines of `uz secret keyring check`: the secrets uz's
/// commands need that can't be had with nobody there. `None` when none is
/// missing, or the check can't run. It never prompts: no terminal, and it
/// never runs gpg.
async fn missing_secrets() -> Option<String> {
    let run = tokio::process::Command::new("uz")
        .args(["secret", "keyring", "check"])
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(60), run)
        .await
        .ok()?
        .ok()?;
    let missing: Vec<&str> = std::str::from_utf8(&out.stdout)
        .ok()?
        .lines()
        .filter(|l| l.starts_with("missing"))
        .collect();
    (!out.status.success() && !missing.is_empty()).then(|| missing.join("\n"))
}

/// Puts the waiting proposals in plain words and the open packages in
/// projects, as uz-drive ([`crate::work::rewrite`]): `keys`, or with none
/// every proposal that's too long and every package that's in no project.
/// `dry` only says what it would write.
pub async fn rewrite(keys: &[String], model: Option<&str>, dry: bool) -> Result<String> {
    use crate::work::{self, rewrite as plain};
    let key = |p: &Value| p["key"].as_str().unwrap_or_default().to_string();
    let runner = packages::runner()?;
    let mut board = runner.board().await?;
    let keys = keys
        .iter()
        .map(|k| work::package_key(k))
        .collect::<Result<BTreeSet<String>>>()?;
    let picked = |p: &Value| keys.contains(&key(p));
    let mut long: Vec<&Value> = plain::long(&board);
    if !keys.is_empty() {
        long = plain::open(&board);
        long.retain(|p| p["state"] == "proposal" && picked(p));
    }
    let mut to: std::collections::BTreeMap<String, Value> = Default::default();
    let mut left: Vec<String> = Vec::new();
    let marker = work::marker(&board.to_string());
    for some in long.chunks(plain::AT_ONCE) {
        let mut some = some.to_vec();
        let mut wrong: Vec<String> = Vec::new();
        for _ in 0..plain::TRIES {
            let asked: Vec<String> = some.iter().map(|p| key(p)).collect();
            eprintln!("rewriting {}", asked.join(", "));
            let mut user = plain::prompt(&some, &marker);
            if !wrong.is_empty() {
                user += &format!(
                    "\nYour last answer couldn't be taken: {}\n",
                    wrong.join("; ")
                );
            }
            let written = super::text_only(&plain::system(), &user, model).await?;
            let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
            let good;
            (good, wrong) = plain::parse(&written.text, &asked);
            for p in good {
                some.retain(|s| key(s) != p.key);
                to.insert(p.key, json!({"title": p.title, "body": p.body}));
            }
            if some.is_empty() {
                break;
            }
        }
        left.append(&mut wrong);
    }
    // Sorted by what they're called now.
    for p in board["packages"].as_array_mut().into_iter().flatten() {
        if let Some(new) = to.get(p["key"].as_str().unwrap_or_default()) {
            p["title"] = new["title"].clone();
        }
    }
    let mut lone = plain::alone(&board);
    lone.retain(|p| keys.is_empty() || picked(p));
    if !lone.is_empty() {
        eprintln!("sorting {} packages into projects", lone.len());
        let asked: Vec<String> = lone.iter().map(|p| key(p)).collect();
        let asked: BTreeSet<&str> = asked.iter().map(String::as_str).collect();
        let there: BTreeSet<&str> = board["projects"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["key"].is_string())
            .filter_map(|p| p["title"].as_str())
            .collect();
        let (grouped, _) = work::ask(
            plain::GROUP,
            &plain::group_prompt(&board, &marker),
            model,
            |reply| plain::groups(reply, &asked, &there),
        )
        .await?;
        for (key, project) in grouped {
            to.entry(key).or_insert_with(|| json!({}))["project"] = json!(project);
        }
    }
    let mut out = String::new();
    for (key, to) in to {
        if !dry {
            runner.rewrite(&key, to.clone()).await?;
        }
        let said = |k: &str| to[k].as_str().unwrap_or_default().to_string();
        out += &format!("{key} {}\n", said("title"));
        if !said("project").is_empty() {
            out += &format!("  for: {}\n", said("project"));
        }
        for line in said("body").lines().filter(|l| !l.trim().is_empty()) {
            out += &format!("  {line}\n");
        }
    }
    if !left.is_empty() {
        out += &format!("\nNot rewritten: {}\n", left.join("; "));
    }
    if out.is_empty() {
        out = "Nothing to do: every proposal is short, and every package has its place.\n".into();
    }
    Ok(out)
}

/// Issue `n` of `repo` and all its comments, as the forge has them: on
/// `host` when given (with forgejo-cli's token for it, or `UZ_DRIVE_TOKEN`
/// when it's drive's own forge), else on the forge drive reads. For
/// `uz work draft`, which hands them only to a model with no tools.
pub async fn read_issue(host: Option<&str>, repo: &str, n: u64) -> Result<(Value, Vec<Value>)> {
    let own = forge();
    let other;
    let forge = match (host, &own) {
        (None, Ok(forge)) => *forge,
        (Some(host), Ok(forge)) if forge.host().eq_ignore_ascii_case(host) => *forge,
        (Some(host), _) => {
            let token = fj_token(host).with_context(|| {
                format!("no token for {host}: log in there with fj (fj -H {host} auth login)")
            })?;
            other = Forge {
                base: format!("https://{host}"),
                token: token.trim().to_string(),
            };
            &other
        }
        (None, Err(err)) => {
            bail!("{err:#}; or give the issue as its URL, https://<forge>/{repo}/issues/{n}")
        }
    };
    let issue = forge.get(&format!("/repos/{repo}/issues/{n}")).await?;
    if !issue["pull_request"].is_null() {
        bail!("{repo}#{n} is a pull request, not an issue");
    }
    let comments = match forge
        .get(&format!("/repos/{repo}/issues/{n}/comments"))
        .await?
    {
        Value::Array(list) => list,
        _ => Vec::new(),
    };
    Ok((issue, comments))
}

impl Forge {
    fn host(&self) -> &str {
        self.base.split("://").nth(1).unwrap_or(&self.base)
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let url = format!("{}/api/v1{path}", self.base);
        let what = format!("GET {path}");
        let resp = super::client()
            .get(url)
            .header("Authorization", format!("token {}", self.token))
            .header("Accept", "application/json")
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .with_context(|| what.clone())?;
        let status = resp.status();
        let text = resp.text().await.with_context(|| what.clone())?;
        if !status.is_success() {
            bail!("{what}: {} {}", status.as_u16(), cut(text.trim(), 300));
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).with_context(|| format!("{what}: not JSON"))
    }
}

/// The `origin` URL of the repo uz runs in.
fn origin() -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["config", "--get", "remote.origin.url"])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !url.is_empty()).then_some(url)
}

/// forgejo-cli's token for `host`, from its `keys.json`.
fn fj_token(host: &str) -> Option<String> {
    let data = std::env::var_os("XDG_DATA_HOME")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))?;
    let text = std::fs::read_to_string(data.join("forgejo-cli/keys.json")).ok()?;
    let keys: Value = serde_json::from_str(&text).ok()?;
    keys["hosts"][host]["token"].as_str().map(String::from)
}

/// The base URL, and the owner and name when given, of a forge written as
/// `host`, `host/owner` or `host/owner/name`, as an https URL, as
/// `git@host:owner/name.git` or as `ssh://git@host:port/owner/name`.
type Scope = (String, Option<String>, Option<String>);

fn parse_scope(scope: &str) -> Option<Scope> {
    let scope = scope.trim().trim_end_matches('/');
    let scope = scope.strip_suffix(".git").unwrap_or(scope);
    let (scheme, rest) = if let Some(rest) = scope.strip_prefix("https://") {
        ("https", rest.to_string())
    } else if let Some(rest) = scope.strip_prefix("http://") {
        ("http", rest.to_string())
    } else if let Some(rest) = scope.strip_prefix("ssh://") {
        let rest = rest.split_once('@').map_or(rest, |(_, r)| r);
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = host.split(':').next()?;
        ("https", format!("{host}/{path}"))
    } else if let Some((user_host, path)) = scope.split_once(':')
        && !path.starts_with('/')
        && user_host.contains('@')
    {
        let host = user_host.split_once('@')?.1;
        ("https", format!("{host}/{path}"))
    } else {
        ("https", scope.to_string())
    };
    let mut parts = rest.split('/').filter(|p| !p.is_empty());
    let host = parts.next()?;
    // A host has a dot or a port, or is localhost: `uzcode/uzcode` is not one.
    if !(host.contains('.') || host.contains(':') || host == "localhost") {
        return None;
    }
    let owner = parts.next().map(String::from);
    let name = parts.next().map(String::from);
    if parts.next().is_some() {
        return None;
    }
    Some((format!("{scheme}://{host}"), owner, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comment(login: &str, body: &str) -> Value {
        json!({"user": {"login": login}, "body": body})
    }

    #[test]
    fn a_look_at_the_board_is_logged_by_column() {
        let board = [
            json!({"key": "WP-1", "state": "done"}),
            json!({"key": "WP-2", "state": "proposal"}),
            json!({"key": "WP-3", "state": "proposal"}),
            json!({"key": "WP-4", "state": "parked"}),
        ];
        assert_eq!(
            counts(&board),
            "backlog 0 · in_progress 0 · proposal 2 · parked 1 · review 0"
        );
    }

    #[test]
    fn a_look_says_what_is_for_another_uz() {
        let board = [
            json!({"key": "WP-1", "state": "backlog", "needs": ["kube:core", "os:linux"]}),
            json!({"key": "WP-2", "state": "backlog", "needs": ["os:linux"]}),
            json!({"key": "WP-3", "state": "proposal", "needs": ["hw:yubikey"]}),
        ];
        let has = ["os:linux".to_string()];
        assert_eq!(
            for_others(&board, &has),
            " · for another uz: WP-1 (kube:core)"
        );
        assert_eq!(for_others(&board[1..], &has), "");
    }

    #[test]
    fn a_look_says_what_waits_for_a_time() {
        let held = |until: &str| json!({"key": "WP-1", "state": "backlog", "held_until": until, "held_for": "a day off"});
        assert_eq!(
            for_later(&[held("2126-01-31T14:30:00Z")]),
            " · for later: WP-1 (waits until 2126-01-31 14:30 UTC, for: a day off)"
        );
        assert_eq!(for_later(&[held("2026-01-31T14:30:00Z")]), "");
    }

    #[test]
    fn a_yes_after_a_refusal_lets_its_kind_run() {
        let asked = format!(
            "{}\n{MARK_PARK}\nMay uz run this?",
            refused_mark(Kind::Main)
        );
        let other = format!(
            "{}\n{MARK_PARK}\nMay uz run this?",
            refused_mark(Kind::Drop)
        );
        let yes = [comment("uz", &asked), comment("evgnomon", "1")];
        assert_eq!(granted(&yes), BTreeSet::from([Kind::Main]));
        let yes = [comment("uz", &asked), comment("evgnomon", "Yes, push it.")];
        assert_eq!(granted(&yes), BTreeSet::from([Kind::Main]));
        let no = [
            comment("uz", &asked),
            comment("evgnomon", "2: open a PR instead"),
        ];
        assert!(granted(&no).is_empty());
        let none = [comment("uz", &asked)];
        assert!(granted(&none).is_empty());
        // A yes to an older question doesn't stand for a newer one.
        let again = [
            comment("uz", &asked),
            comment("evgnomon", "yes"),
            comment("uz", &asked),
        ];
        assert!(granted(&again).is_empty());
        // Each kind is its own question.
        let both = [
            comment("uz", &asked),
            comment("evgnomon", "ok"),
            comment("uz", &other),
            comment("evgnomon", "no"),
        ];
        assert_eq!(granted(&both), BTreeSet::from([Kind::Main]));
    }

    #[test]
    fn a_refused_command_goes_on_the_board_without_its_secrets() {
        assert_eq!(
            redact("psql postgres://uz:hunter2@db/uz -c 'drop table x'"),
            "psql postgres://uz:***@db/uz -c 'drop table x'"
        );
        assert_eq!(
            redact("PGPASSWORD=hunter2 psql --token abc -c x"),
            "PGPASSWORD=*** psql --token *** -c x"
        );
        assert_eq!(redact("git push origin main"), "git push origin main");
    }

    #[tokio::test]
    async fn nothing_is_refused_with_someone_at_the_terminal() {
        assert!(!alone());
        assert_eq!(refuses("git push --force origin main").await, None);
    }

    fn scope(base: &str, owner: Option<&str>, name: Option<&str>) -> Option<Scope> {
        Some((base.into(), owner.map(String::from), name.map(String::from)))
    }

    #[test]
    fn reads_every_way_a_forge_or_repo_is_written() {
        let repo = scope("https://git.example.com", Some("uzcode"), Some("uzcode"));
        assert_eq!(parse_scope("git.example.com/uzcode/uzcode"), repo);
        assert_eq!(
            parse_scope("https://git.example.com/uzcode/uzcode.git"),
            repo
        );
        assert_eq!(parse_scope("https://git.example.com/uzcode/uzcode/"), repo);
        assert_eq!(parse_scope("git@git.example.com:uzcode/uzcode.git"), repo);
        assert_eq!(
            parse_scope("ssh://git@git.example.com:2222/uzcode/uzcode.git"),
            repo
        );
        assert_eq!(
            parse_scope("http://localhost:3000/a/b"),
            scope("http://localhost:3000", Some("a"), Some("b"))
        );
        // The whole forge, and one owner's repos on it.
        assert_eq!(
            parse_scope("git.example.com"),
            scope("https://git.example.com", None, None)
        );
        assert_eq!(
            parse_scope("https://git.example.com/rasanak"),
            scope("https://git.example.com", Some("rasanak"), None)
        );
        assert_eq!(parse_scope("uzcode/uzcode"), None);
        assert_eq!(parse_scope("git.example.com/a/b/c"), None);
    }

    #[test]
    fn a_run_reviews_what_it_handed_in_once_each() {
        let mut d = Drive {
            run: Some(Run::new()),
            ..Drive::default()
        };
        d.record("WP-1", "one", "review");
        d.record("WP-2", "two", "parked");
        d.record("WP-1", "one", "review");
        d.record("WP-3", "three", "in_progress");
        let run = d.run.as_ref().unwrap();
        assert_eq!(run.handed_in(), ["WP-1"]);
        assert!(!run.reviewed);
        // Nothing is kept without a run.
        let mut idle = Drive::default();
        idle.record("WP-1", "one", "review");
        assert!(idle.run.is_none());
    }

    /// A board with one package, `WP-7`, that moves as the API moves it.
    struct Board {
        package: Mutex<Value>,
        /// What it was sent: `return {"why":..}`.
        got: Mutex<Vec<(String, Value)>>,
        /// What it answers a call to a path that ends so with, instead.
        refuses: Mutex<Option<(&'static str, u16)>>,
    }

    impl Board {
        async fn start(state: &str, worker: &str) -> (std::sync::Arc<Board>, packages::Runner) {
            let board = std::sync::Arc::new(Board {
                package: Mutex::new(json!({
                    "key": "WP-7", "title": "It", "state": state, "worker": worker, "events": [],
                })),
                got: Mutex::default(),
                refuses: Mutex::default(),
            });
            let app = axum::Router::new()
                .fallback(Board::answer)
                .with_state(board.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await });
            (
                board,
                packages::Runner::new(api, "key".into(), "dev", "box"),
            )
        }

        async fn answer(
            axum::extract::State(board): axum::extract::State<std::sync::Arc<Board>>,
            uri: axum::http::Uri,
            body: String,
        ) -> (axum::http::StatusCode, String) {
            let code = |n| axum::http::StatusCode::from_u16(n).unwrap();
            let what = uri.path().rsplit('/').next().unwrap().to_string();
            let refuses = *board.refuses.lock().unwrap();
            // A 403 is something before the API that reads the words.
            let hit = |status| status != 403 || body.contains("Did it.");
            if let Some((_, status)) = refuses.filter(|(path, s)| what == *path && hit(*s)) {
                return (code(status), json!({"detail": "no"}).to_string());
            }
            let mut p = board.package.lock().unwrap();
            if what == "WP-7" {
                return (code(200), p.to_string());
            }
            let body: Value = serde_json::from_str(&body).unwrap_or_default();
            board.got.lock().unwrap().push((what.clone(), body));
            let (from, to) = match what.as_str() {
                "events" => return (code(204), String::new()),
                "return" => ("in_progress", "backlog"),
                "review" => ("in_progress", "review"),
                "alive" if p["state"] == "backlog" => ("backlog", "in_progress"),
                "alive" => ("in_progress", "in_progress"),
                other => panic!("the board has no {other} here"),
            };
            if p["state"] != from || p["worker"] != "dev" {
                return (code(409), json!({"detail": "it moved"}).to_string());
            }
            p["state"] = json!(to);
            (code(200), p.to_string())
        }

        fn set(&self, name: &str, to: Value) {
            self.package.lock().unwrap()[name] = to;
        }

        fn refuse(&self, what: Option<(&'static str, u16)>) {
            *self.refuses.lock().unwrap() = what;
        }

        fn state(&self) -> String {
            let p = self.package.lock().unwrap();
            p["state"].as_str().unwrap().to_string()
        }

        fn list(&self) -> Vec<Value> {
            vec![self.package.lock().unwrap().clone()]
        }

        /// What it was sent since the last look.
        fn got(&self) -> Vec<(String, Value)> {
            std::mem::take(&mut self.got.lock().unwrap())
        }

        fn paths(&self) -> Vec<String> {
            self.got().into_iter().map(|(what, _)| what).collect()
        }
    }

    /// The uz on the first seat in `dir`, as it starts.
    fn started(dir: &Path) -> (Drive, Seat) {
        let seat = Seat::take("dev", Some(dir.to_path_buf()));
        let drive = Drive {
            todo: seat.todo(),
            ..Drive::default()
        };
        (drive, seat)
    }

    #[tokio::test]
    async fn a_turn_that_ends_early_gives_its_package_back_with_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        let (board, runner) = Board::start("in_progress", "dev").await;
        let (mut d, seat) = started(dir.path());
        seat.keep(Some("WP-7"));
        let end = End::Early("The turn failed: no model answers");
        d.after_package(&runner, &seat, "WP-7", "It", end).await;
        assert_eq!(board.state(), "backlog");
        let got = board.got();
        assert_eq!(got.len(), 1, "{got:?}");
        let why = got[0].1["why"].as_str().unwrap();
        assert!(
            why.starts_with("The turn failed: no model answers."),
            "{why}"
        );
        // It's what this uz takes first when it goes on.
        d.take_back(&runner, &seat, &board.list(), &[])
            .await
            .unwrap();
        assert_eq!(d.first.as_deref(), Some("WP-7"));
        assert!(board.got().is_empty());

        // The board out of reach right then, uz gives it back later.
        board.set("state", json!("in_progress"));
        board.refuse(Some(("return", 503)));
        d.after_package(&runner, &seat, "WP-7", "It", end).await;
        let list = board.list();
        assert!(d.take_back(&runner, &seat, &list, &[]).await.is_err());
        assert_eq!(board.state(), "in_progress");
        board.refuse(None);
        d.take_back(&runner, &seat, &list, &[]).await.unwrap();
        assert_eq!(board.state(), "backlog");

        // Another uz on it by now keeps it.
        board.set("state", json!("in_progress"));
        board.set("worker", json!("dev-2"));
        board.got();
        d.after_package(&runner, &seat, "WP-7", "It", end).await;
        assert!(board.got().is_empty());
        assert_eq!(seat.kept(), None);
    }

    #[tokio::test]
    async fn a_uz_that_was_killed_gives_back_what_it_was_on_as_it_starts() {
        let dir = tempfile::tempdir().unwrap();
        let (board, runner) = Board::start("in_progress", "dev").await;
        let (d, seat) = started(dir.path());
        seat.keep(Some("WP-7"));
        drop((d, seat));

        let (mut d, seat) = started(dir.path());
        d.take_back(&runner, &seat, &board.list(), &[])
            .await
            .unwrap();
        assert_eq!(board.state(), "backlog");
        let got = board.got();
        assert!(
            got[0].1["why"].as_str().unwrap().contains("was cut off"),
            "{got:?}"
        );
        assert_eq!(d.first.as_deref(), Some("WP-7"));
        // A restart is no reason to rest; one after another is.
        assert_eq!(d.rests(), None);
        drop((d, seat));
        board.set("state", json!("in_progress"));
        let (mut d, seat) = started(dir.path());
        d.take_back(&runner, &seat, &board.list(), &[])
            .await
            .unwrap();
        assert!(d.rests().is_some());

        // One another uz took is that one's.
        board.set("state", json!("in_progress"));
        board.set("worker", json!("someone"));
        d.take_back(&runner, &seat, &board.list(), &[])
            .await
            .unwrap();
        assert_eq!((d.first, seat.kept()), (None, None));
    }

    #[test]
    fn turns_that_fail_in_a_row_rest_longer_each_time() {
        let mut d = Drive::default();
        let mut minutes = Vec::new();
        for _ in 0..5 {
            d.failed(false);
            minutes.push(d.rests().unwrap().as_secs().div_ceil(60));
        }
        assert_eq!(minutes, [1, 5, 15, 60, 60]);
        // A clock set back doesn't make it rest for good.
        d.todo.rests_until += 1_000_000;
        assert_eq!(d.rests().unwrap().as_secs(), 3600);
    }

    #[tokio::test]
    async fn a_summary_outlives_the_uz_that_couldnt_hand_it_in() {
        let dir = tempfile::tempdir().unwrap();
        let (board, runner) = Board::start("in_progress", "dev").await;
        let (mut d, seat) = started(dir.path());
        seat.keep(Some("WP-7"));
        board.refuse(Some(("review", 503)));
        d.after_package(&runner, &seat, "WP-7", "It", End::Done("Did it."))
            .await;
        assert_eq!(board.state(), "in_progress");
        d.hand_in(&runner, &seat).await;
        assert_eq!(d.todo.unhanded.len(), 1);
        drop((d, seat));

        // It isn't taken for a turn that was cut off.
        let (mut d, seat) = started(dir.path());
        d.take_back(&runner, &seat, &board.list(), &[])
            .await
            .unwrap();
        assert_eq!(board.state(), "in_progress");
        board.refuse(None);
        d.hand_in(&runner, &seat).await;
        assert_eq!(board.state(), "review");
        assert_eq!(
            board.got(),
            [("review".to_string(), json!({"summary": "Did it."}))]
        );
        assert_eq!(seat.todo(), Todo::default());
    }

    #[tokio::test]
    async fn a_summary_gets_to_the_board_whatever_became_of_its_package() {
        let dir = tempfile::tempdir().unwrap();
        let (board, runner) = Board::start("backlog", "dev").await;
        let (mut d, seat) = started(dir.path());
        // Taken back while the board didn't hear uz: it's on it again.
        board.set(
            "events",
            json!([{"kind": "update", "from_state": "in_progress", "to_state": "backlog",
                    "worker": null, "body": "dev went silent"}]),
        );
        let done = End::Done("Did it.");
        d.after_package(&runner, &seat, "WP-7", "It", done).await;
        assert_eq!(board.state(), "review");
        assert_eq!(board.paths(), ["alive", "review"]);

        // Another uz took it: it's that one's, and the log has the summary.
        board.set("state", json!("in_progress"));
        board.set("worker", json!("dev-2"));
        d.after_package(&runner, &seat, "WP-7", "It", done).await;
        let got = board.got();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, "events");
        assert!(got[0].1["body"].as_str().unwrap().ends_with("Did it."));
        assert_eq!(board.state(), "in_progress");
        assert!(d.todo.unhanded.is_empty());

        // The turn parked it itself.
        board.set("state", json!("parked"));
        d.after_package(&runner, &seat, "WP-7", "It", done).await;
        assert!(board.got().is_empty() && d.todo.unhanded.is_empty());
    }

    #[tokio::test]
    async fn words_the_board_refuses_dont_hold_a_package_in_progress() {
        let (board, runner) = Board::start("in_progress", "dev").await;
        board.refuse(Some(("review", 403)));
        let seat = Seat::take("dev", None);
        hand_in(&runner, &seat, "WP-7", "Did it.").await.unwrap();
        assert_eq!(board.state(), "review");
        let got = board.got();
        let summary = got[0].1["summary"].as_str().unwrap();
        assert!(
            summary.contains("the board refused its summary"),
            "{summary}"
        );
    }

    #[tokio::test]
    async fn decide_park_and_title_need_a_package_and_a_repo_is_owner_name() {
        let park = json!({"action": "park", "question": "Delete it?"});
        let err = tool(&park).await.unwrap_err().to_string();
        assert!(err.contains("which package?"), "{err}");
        let title = json!({"action": "title", "title": "Board speed"});
        let err = tool(&title).await.unwrap_err().to_string();
        assert!(err.contains("no turn on a package"), "{err}");
        let document = json!({"action": "document", "path": "report.md"});
        let err = tool(&document).await.unwrap_err().to_string();
        assert!(err.contains("no turn on a package"), "{err}");
        let propose = json!({"action": "propose", "title": "t", "body": "b", "repo": "uzcode"});
        let err = tool(&propose).await.unwrap_err().to_string();
        assert!(err.contains("owner/name"), "{err}");
        for gone in ["follow", "new_milestone", "move_issue", "close_milestone"] {
            let err = tool(&json!({"action": gone}))
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("no drive action"), "{gone}: {err}");
        }
        let spec = tool_spec().to_string();
        assert!(!spec.contains("milestone"), "{spec}");
    }

    #[test]
    fn alone_nothing_a_command_runs_waits_on_a_terminal() {
        let dir = std::env::temp_dir().join(format!("uz-drive-test-{}", std::process::id()));
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("gpg"), "").unwrap();
        let shims = dir.join("shims");
        let s = |v: &str| OsString::from(v);
        let path = s(&bin.display().to_string());
        let start = vec![
            (s("PATH"), path.clone()),
            (s("EDITOR"), s("vim")),
            (s("GPG_TTY"), s("/dev/pts/1")),
        ];
        let own = |k: &str| match k {
            "EDITOR" => Some(s("vim")),
            "GPG_TTY" => Some(s("/dev/pts/1")),
            _ => None,
        };
        let get = |env: &[(OsString, OsString)], k: &str| {
            env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone())
        };
        let mut env = start.clone();
        quiet_env_in(&mut env, true, Some((&shims, "")), own);
        assert_eq!(get(&env, "EDITOR"), Some(s("true")));
        assert_eq!(get(&env, "GIT_TERMINAL_PROMPT"), Some(s("0")));
        assert_eq!(get(&env, "GPG_TTY"), None);
        let alone = crate::work::DRIVE_ALONE_VAR;
        assert_eq!(get(&env, alone), Some(s("1")));
        let first = std::env::split_paths(&get(&env, "PATH").unwrap()).next();
        assert_eq!(first.as_deref(), Some(shims.as_path()));
        let shim = std::fs::read_to_string(shims.join("gpg")).unwrap();
        assert!(shim.contains("--pinentry-mode error"), "{shim}");
        // Back with the user: what changed goes back to uz's own.
        quiet_env_in(&mut env, false, Some((&shims, "")), own);
        assert_eq!(get(&env, "EDITOR"), Some(s("vim")));
        assert_eq!(get(&env, "GPG_TTY"), Some(s("/dev/pts/1")));
        assert_eq!(get(&env, "GIT_TERMINAL_PROMPT"), None);
        assert_eq!(get(&env, alone), None);
        assert_eq!(get(&env, "PATH"), Some(path));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_command_knows_which_board_drive_is_on() {
        let mut env = vec![("HOME".into(), "/home/ada".into())];
        let start = env.clone();
        for api in ["https://api.old.example", "https://api.example.com"] {
            board_env(&mut env, Some(api));
            assert_eq!(env.len(), 2, "{env:?}");
            assert_eq!(env[1].0, crate::work::DRIVE_BOARD_VAR);
            assert_eq!(env[1].1, api);
        }
        board_env(&mut env, None);
        assert_eq!(env, start);
    }

    #[test]
    fn the_uz_of_a_machine_build_one_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let (bin, shims) = (dir.path().join("bin"), dir.path().join("shims"));
        let ran = dir.path().join("ran");
        // A cargo that says when it begins and ends, and runs one inside.
        let real = format!(
            "#!/bin/sh\necho begin $1 >> '{0}'\nsleep 0.2\n\
             [ \"$1\" != test ] || '{1}/cargo' build\necho end $1 >> '{0}'\n",
            ran.display(),
            shims.display()
        );
        write_program(&bin.join("cargo"), &real).unwrap();
        assert!(write_shims(&shims, std::slice::from_ref(&bin), ""));
        let start = |args: &[&str]| {
            std::process::Command::new(shims.join("cargo"))
                .args(args)
                .env_remove("UZ_BUILD_LOCKED")
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        // A command another test is starting may hold the new files open for
        // writing until it runs, and such a file can't run.
        let warm = || {
            std::process::Command::new(shims.join("cargo"))
                .arg("warm")
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        assert!((0..50).any(|_| warm()));
        std::fs::remove_file(&ran).unwrap();
        for mut child in [start(&["check"]), start(&["check"])] {
            assert!(child.wait().unwrap().success());
        }
        let text = std::fs::read_to_string(&ran).unwrap();
        assert_eq!(text, "begin check\nend check\n".repeat(2));
        // A build inside a build has the lock already.
        assert!(start(&["test"]).wait().unwrap().success());
        let text = std::fs::read_to_string(&ran).unwrap();
        assert!(text.ends_with("begin test\nbegin build\nend build\nend test\n"));
    }

    #[test]
    fn alone_fj_only_reads_on_drives_own_forge() {
        let dir = tempfile::tempdir().unwrap();
        let (bin, shims) = (dir.path().join("bin"), dir.path().join("shims"));
        write_program(&bin.join("fj"), "#!/bin/sh\necho ran\n").unwrap();
        let fj = |forge: &str, line: &str| {
            assert!(write_shims(&shims, std::slice::from_ref(&bin), forge));
            let args: Vec<&str> = line.split(' ').collect();
            // Another test may hold the new file open as it starts a command.
            let out = (0..50).find_map(|_| {
                let fj = std::process::Command::new(shims.join("fj"))
                    .args(&args)
                    .output();
                fj.ok().filter(|o| o.status.code() != Some(126))
            });
            let out = out.unwrap();
            let ran = out.stdout == b"ran\n";
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            assert_eq!(ran, out.status.success(), "{line}: {said}");
            assert!(ran || said.contains("drive issue files one"), "{said}");
            ran
        };
        let ours = "git.example.com";
        for reads in [
            "whoami",
            "issue view 5",
            "-H git.example.com issue view 5 comments",
            "issue -R origin search -r a/b -s all create",
            "--style minimal pr status",
            "issue depend list 5",
            "org team repo list x",
            "issue create --help",
            "auth list",
            // Another forge, by its name.
            "-H codeberg.org issue create hi",
            "--host=https://codeberg.org/ issue create hi",
            "-Hcodeberg.org issue create hi",
        ] {
            assert!(fj(ours, reads), "{reads}");
        }
        for writes in [
            "issue create hi",
            "-H git.example.com issue create -r a/b --no-template view --body x",
            "-Hgit.example.com issue create hi",
            "--host https://git.example.com issue create hi",
            "issue -R view comment 5 hello",
            "issue close 5",
            "issue edit 5 title view",
            "issue depend add 5 6",
            "issue comment 5 -- -h",
            "pr create hi",
            "repo labels create x",
            "auth add-token list",
            "something new",
        ] {
            assert!(!fj(ours, writes), "{writes}");
        }
        // Without knowing its own forge, any could be it.
        assert!(!fj("", "-H codeberg.org issue create hi"));
    }

    #[test]
    fn alone_the_users_own_login_on_the_forge_is_out_of_reach() {
        for held in [
            "~/.cargo/bin/fj issue create hi",
            "cd x && /usr/bin/fj -H git.example.com issue close 5",
            "\"$HOME/.cargo/bin/fj\" issue close 5",
            "T=$(jq -r .hosts ~/.local/share/forgejo-cli/keys.json); curl -d x https://x",
        ] {
            assert!(as_the_user(held).is_some(), "{held}");
        }
        for runs in [
            "fj issue view 5",
            "ls -l ~/.cargo/bin/fj",
            "git add src/fj.rs",
            "ls ~/.local/share/forgejo-cli",
        ] {
            assert!(as_the_user(runs).is_none(), "{runs}");
        }
    }

    #[test]
    fn keeps_what_a_suggestion_asked_in_one_line() {
        assert_eq!(one_line("a\n  b\tc "), "a b c");
        assert_eq!(cut("héllo", 2), "h…");
    }
}
