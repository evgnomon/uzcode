// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uz --drive -j 10` (`--drive-jobs`, `UZ_DRIVE_JOBS`, `drive_jobs:` under
//! `uz:`): a few uz driving from this machine, kept running by one that does
//! nothing else.
//!
//! Each is a `uz --drive --silent` of its own, in a session of its own, with
//! its own seat, checkouts and package (see [`seat`](super::seat)). The one
//! that keeps them:
//!
//! - passes on what they print, each of drive's lines with its uz's name;
//! - starts one again when it ends: straight away when it left for a new uz
//!   (below), soon when it had run a while, in a minute when it hadn't;
//! - stops them all on Ctrl-C (or SIGTERM), and a second one doesn't wait
//!   for what they still put on the board. When it's killed itself, the
//!   kernel stops them.
//!
//! uz works on uz too, and installs what it made. A uz kept like this looks
//! between turns whether the uz it was started from was replaced by one that
//! runs. Then it takes nothing more from the board, does the review its run
//! ends with, and leaves with [`AGAIN`] to be started as the new one.
//!
//! Of the ones kept together only the first takes runway turns, so the
//! questions of the coming packages are asked once.

use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, parent_id};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::time::Instant;

use super::{out, seat};

/// What a uz exits with to be started again at once, as the new one.
const AGAIN: i32 = 75;

/// Tells a uz it's kept: `<pid of the one that keeps it>/<which it is>`. The
/// pid is checked, as the commands it runs inherit this.
const CHILD: &str = "UZ_DRIVE_CHILD";

/// How long to wait for what.
struct Pace {
    /// Between the starts of two uz, so they don't all test what they have
    /// at once.
    apart: Duration,
    /// How long a uz runs for its end not to be about how it starts.
    settled: Duration,
    /// Before one that had settled is started again.
    soon: Duration,
    /// Before one that hadn't is.
    later: Duration,
    /// For one that's stopped to put its session on the board.
    grace: Duration,
}

const PACE: Pace = Pace {
    apart: Duration::from_secs(1),
    settled: Duration::from_secs(60),
    soon: Duration::from_secs(5),
    later: Duration::from_secs(60),
    grace: Duration::from_secs(30),
};

/// How many uz `--drive-jobs` asks for, if it's given.
pub fn drive_jobs() -> Result<Option<usize>, String> {
    crate::flag::value(None, "--drive-jobs")
        .map(|given| count(&given))
        .transpose()
}

fn count(given: &str) -> Result<usize, String> {
    match given.trim().parse() {
        Ok(n) if (1..=seat::SEATS).contains(&n) => Ok(n),
        _ => Err(format!(
            "--drive-jobs is how many uz drive, 1 to {}, not '{given}'",
            seat::SEATS
        )),
    }
}

/// Which of the uz kept together this is, from 1; `None` for one that
/// isn't kept.
pub fn drive_child() -> Option<usize> {
    static WHICH: OnceLock<Option<usize>> = OnceLock::new();
    *WHICH.get_or_init(|| which(&std::env::var(CHILD).ok()?, parent_id()))
}

fn which(given: &str, parent: u32) -> Option<usize> {
    let (keeper, nth) = given.split_once('/')?;
    match keeper.parse() == Ok(parent) {
        true => nth.parse().ok(),
        false => None,
    }
}

/// Whether runway turns are this uz's: the first of those kept together, or
/// one on its own.
pub(super) fn looks_ahead() -> bool {
    drive_child().is_none_or(|nth| nth == 1)
}

/// Whether this uz is kept and there's a new one to start in its place.
pub(super) async fn replaced() -> bool {
    let Some(path) = drive_child().and_then(|_| newer()) else {
        return false;
    };
    Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

/// Where this uz was started from, when another file is there now.
fn newer() -> Option<PathBuf> {
    let running = Path::new("/proc/self/exe");
    let path = from_link(&std::fs::read_link(running).ok()?);
    // Followed, the link is the file that runs, deleted or not.
    let (runs, there) = (running.metadata().ok()?, path.metadata().ok()?);
    (!same(&runs, &there)).then_some(path)
}

/// The path in `/proc/self/exe`, which says so when the file was deleted.
fn from_link(link: &Path) -> PathBuf {
    let link = link.to_string_lossy();
    PathBuf::from(link.strip_suffix(" (deleted)").unwrap_or(&link))
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

/// Ends this uz, to be started again as the new one.
pub(super) fn leave() -> ! {
    super::super::stop_jobs();
    std::process::exit(AGAIN)
}

/// Keeps `n` uz driving, each started with the agent's flags in `args`,
/// until it's stopped.
pub fn drive_many(n: usize, args: &[String]) -> ExitCode {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            eprintln!("uz: can't find uz itself: {err}");
            return ExitCode::FAILURE;
        }
    };
    let keeper = std::process::id();
    let make = |nth: usize| {
        let mut command = std::process::Command::new(&exe);
        command
            .args(args.iter().filter(|a| *a != "--drive" && *a != "--silent"))
            .args(["--drive", "--silent"])
            .env(CHILD, format!("{keeper}/{nth}"));
        command
    };
    say(&format!("{n} uz on the board; Ctrl-C stops them"));
    for (key, nth) in seat::left(n) {
        say(&format!(
            "{key} is still in progress with uz {nth} of this machine, which isn't among these: \
             a higher -j takes it up again"
        ));
    }
    // On this thread alone: the kernel ties the children to the thread that
    // starts them.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async {
        let (tell, told) = watch::channel(0);
        tokio::select! {
            () = keep_all(n, &make, &PACE, told) => ExitCode::SUCCESS,
            err = stops(&tell) => {
                eprintln!("uz: {err}");
                ExitCode::FAILURE
            }
        }
    })
}

/// One line of the keeper's own, like drive's.
fn say(text: &str) {
    let now = chrono::Local::now().format("%H:%M:%S");
    out::notice(&format!("{now} drive: {text}"));
}

/// Counts in `tell` how often uz was told to stop; ends only when it can't
/// be told.
async fn stops(tell: &watch::Sender<u8>) -> std::io::Error {
    let on = |kind| signal(kind);
    let (mut int, mut term, mut hup) = match (
        on(SignalKind::interrupt()),
        on(SignalKind::terminate()),
        on(SignalKind::hangup()),
    ) {
        (Ok(int), Ok(term), Ok(hup)) => (int, term, hup),
        (Err(err), ..) | (_, Err(err), _) | (.., Err(err)) => return err,
    };
    loop {
        tokio::select! {
            _ = int.recv() => {}
            _ = term.recv() => {}
            _ = hup.recv() => {}
        }
        if *tell.borrow() == 0 {
            say(
                "stopping; what they're on stays in progress for the next start (again to not wait)",
            );
        }
        tell.send_modify(|times| *times = times.saturating_add(1));
    }
}

/// Keeps `n` uz running, `make` making the command of each, until `told`
/// to stop.
async fn keep_all(
    n: usize,
    make: &impl Fn(usize) -> std::process::Command,
    pace: &Pace,
    told: watch::Receiver<u8>,
) {
    let all = (1..=n).map(|nth| keep(nth, make, pace, told.clone()));
    futures_util::future::join_all(all).await;
}

async fn keep(
    nth: usize,
    make: &impl Fn(usize) -> std::process::Command,
    pace: &Pace,
    mut told: watch::Receiver<u8>,
) {
    if !rest(pace.apart * (nth - 1) as u32, &mut told).await {
        return;
    }
    loop {
        let started = Instant::now();
        let ended = match start(make(nth)) {
            Ok(child) => watch_over(nth, child, pace, &mut told).await,
            Err(err) => Err(err),
        };
        if *told.borrow() > 0 {
            return;
        }
        let (how, new) = match ended {
            Ok(status) => (status.to_string(), status.code() == Some(AGAIN)),
            Err(err) => (err.to_string(), false),
        };
        let wait = match (started.elapsed() >= pace.settled, new) {
            (true, true) => Duration::ZERO,
            (true, false) | (false, true) => pace.soon,
            (false, false) => pace.later,
        };
        if !new {
            say(&format!(
                "uz {nth} ended ({how}); again in {} seconds",
                wait.as_secs()
            ));
        }
        if !rest(wait, &mut told).await {
            return;
        }
    }
}

/// Waits `wait`; whether it went the whole way, not told to stop.
async fn rest(wait: Duration, told: &mut watch::Receiver<u8>) -> bool {
    tokio::select! {
        () = tokio::time::sleep(wait) => true,
        _ = told.wait_for(|times| *times > 0) => false,
    }
}

/// Starts a uz away from the terminal, so Ctrl-C there reaches only the one
/// that keeps it, and stopped when that one is gone.
fn start(mut command: std::process::Command) -> std::io::Result<Child> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: setsid and prctl are async-signal-safe and touch no memory.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            #[cfg(target_os = "linux")]
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGINT);
            Ok(())
        });
    }
    Command::from(command).spawn()
}

/// Passes on what `child` prints until it ends, stopping it when `told`:
/// once lets it finish up for a while, twice doesn't.
async fn watch_over(
    nth: usize,
    mut child: Child,
    pace: &Pace,
    told: &mut watch::Receiver<u8>,
) -> std::io::Result<ExitStatus> {
    let group = child.id().map(|pid| pid as i32);
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let lines = async { tokio::join!(pass_on(nth, stdout), pass_on(nth, stderr)) };
    tokio::pin!(lines);
    let mut read = false;
    let mut sent = 0;
    let mut until = Instant::now();
    loop {
        let times = *told.borrow_and_update();
        if times > sent
            && let Some(group) = group
        {
            let signal = if times == 1 {
                libc::SIGINT
            } else {
                libc::SIGKILL
            };
            super::super::signal_group(group, signal);
            sent = times;
            until = Instant::now() + pace.grace;
        }
        tokio::select! {
            status = child.wait() => {
                // What it left running may hold the pipes open.
                if !read {
                    let _ = tokio::time::timeout(Duration::from_secs(1), &mut lines).await;
                }
                return status;
            }
            _ = &mut lines, if !read => read = true,
            Ok(()) = told.changed() => {}
            () = tokio::time::sleep_until(until), if sent == 1 => {
                if let Some(group) = group {
                    super::super::signal_group(group, libc::SIGKILL);
                }
                sent = 2;
            }
        }
    }
}

/// Prints each line of `from` as it comes: drive's say whose they are, any
/// other gets it said.
async fn pass_on(nth: usize, from: Option<impl AsyncRead + Unpin>) {
    let Some(from) = from else { return };
    let mut from = BufReader::new(from);
    let mut line = Vec::new();
    while from.read_until(b'\n', &mut line).await.is_ok_and(|n| n > 0) {
        if let Some(line) = labelled(nth, &String::from_utf8_lossy(&line)) {
            eprintln!("{line}");
        }
        line.clear();
    }
}

fn labelled(nth: usize, line: &str) -> Option<String> {
    let line = line.trim_end();
    match line {
        "" => None,
        _ if line.starts_with('·') && line.contains(" drive: ") => Some(line.to_string()),
        _ => Some(format!("[uz {nth}] {line}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUICK: Pace = Pace {
        apart: Duration::ZERO,
        settled: Duration::ZERO,
        soon: Duration::from_millis(10),
        later: Duration::from_millis(10),
        grace: Duration::from_millis(200),
    };

    /// A `sh` in the place of uz, with `$F` a file to write in.
    fn fake(script: &str, file: &Path) -> impl Fn(usize) -> std::process::Command {
        let (script, file) = (script.to_string(), file.to_path_buf());
        move |nth| {
            let mut command = std::process::Command::new("sh");
            command
                .args(["-c", &script])
                .env("F", &file)
                .env("N", nth.to_string());
            command
        }
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < end, "never {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn lines(file: &Path) -> Vec<String> {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        text.lines().map(String::from).collect()
    }

    #[test]
    fn takes_a_count_of_uz() {
        assert_eq!(count("10"), Ok(10));
        assert_eq!(count(" 1 "), Ok(1));
        for bad in ["0", "65", "-1", "many", ""] {
            assert!(count(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_what_its_keeper_started_is_kept() {
        assert_eq!(which("41/3", 41), Some(3));
        assert_eq!(which("41/3", 42), None);
        assert_eq!(which("3", 3), None);
    }

    #[test]
    fn every_line_says_whose_it_is() {
        let own = "· 10:00:00 drive: [dev-2] WP-3 parked";
        assert_eq!(labelled(2, own).as_deref(), Some(own));
        assert_eq!(labelled(2, "oops\n").as_deref(), Some("[uz 2] oops"));
        assert_eq!(labelled(2, "\n"), None);
    }

    #[test]
    fn a_replaced_file_is_another_one() {
        assert_eq!(
            from_link(Path::new("/usr/bin/uz (deleted)")),
            from_link(Path::new("/usr/bin/uz"))
        );
        let dir = tempfile::tempdir().unwrap();
        let (uz, new) = (dir.path().join("uz"), dir.path().join("new"));
        std::fs::write(&uz, "old").unwrap();
        let runs = std::fs::File::open(&uz).unwrap().metadata().unwrap();
        assert!(same(&runs, &uz.metadata().unwrap()));
        std::fs::write(&new, "new").unwrap();
        std::fs::rename(&new, &uz).unwrap();
        assert!(!same(&runs, &uz.metadata().unwrap()));
    }

    #[tokio::test]
    async fn starts_each_again_and_stops_them_all() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ran");
        // The first leaves for a new uz once, the second is killed once.
        let make = fake(
            "echo $N >> \"$F\"
             if [ ! -e \"$F.$N\" ]; then
                 : > \"$F.$N\"
                 [ $N = 1 ] && exit 75
                 kill -9 $$
             fi
             trap 'echo stopped $N >> \"$F\"; exit 0' INT
             while :; do sleep 0.05; done",
            &file,
        );
        let (tell, told) = watch::channel(0);
        let all = keep_all(2, &make, &QUICK, told);
        let stop = async {
            until("started again", || lines(&file).len() == 4).await;
            // The trap is set right after.
            tokio::time::sleep(Duration::from_millis(100)).await;
            tell.send_modify(|times| *times += 1);
        };
        tokio::join!(all, stop);
        let mut ran = lines(&file);
        ran.sort();
        assert_eq!(ran, ["1", "1", "2", "2", "stopped 1", "stopped 2"]);
    }

    #[tokio::test]
    async fn one_that_wont_stop_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ran");
        let make = fake(
            "trap '' INT; echo $N >> \"$F\"; while :; do sleep 0.05; done",
            &file,
        );
        let (tell, told) = watch::channel(0);
        let all = keep_all(1, &make, &QUICK, told);
        let stop = async {
            until("started", || lines(&file).len() == 1).await;
            tell.send_modify(|times| *times += 1);
        };
        let both = async { tokio::join!(all, stop) };
        let ended = tokio::time::timeout(Duration::from_secs(20), both).await;
        assert!(ended.is_ok(), "it still runs");
        assert_eq!(lines(&file), ["1"], "it isn't started again");
    }
}
