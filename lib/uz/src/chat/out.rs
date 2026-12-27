// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Where the chat's output goes: the terminal. `uz agent serve` runs this
//! same uz on a pseudo-terminal of its own, so a web page gets exactly what a
//! terminal would (see `serve`). A session of `uz --remote` has no terminal:
//! there it all goes to `uz --remote` as events instead (see `headless`).

use std::io::{IsTerminal, Write};
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use super::headless;
use super::hl::Highlighter;
use serde_json::json;

/// Counts what is printed here, so a call's line can tell it is still the
/// last one on the screen.
static PRINTED: AtomicU64 = AtomicU64::new(0);

fn printed() {
    PRINTED.fetch_add(1, Ordering::Relaxed);
}

/// A turn whose output nobody reads is running (`uz --drive --silent`):
/// only [`notice`] prints.
static MUTED: AtomicBool = AtomicBool::new(false);

/// Mutes the chat's output (`true`) or turns it back on.
pub(super) fn mute(on: bool) {
    MUTED.store(on, Ordering::Relaxed);
}

fn muted() -> bool {
    MUTED.load(Ordering::Relaxed)
}

/// A status line that prints even while the output is muted: drive's own.
pub(super) fn notice(text: &str) {
    let muted = MUTED.swap(false, Ordering::Relaxed);
    note(text);
    MUTED.store(muted, Ordering::Relaxed);
}

/// The reply's highlighting, when stdout is a terminal and NO_COLOR is unset.
static HL: LazyLock<Option<Mutex<Highlighter>>> = LazyLock::new(|| {
    (std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal())
        .then(|| Mutex::new(Highlighter::default()))
});

/// Whether a spinner can turn: stderr is a terminal.
pub(super) fn tty() -> bool {
    !headless::on() && std::io::stderr().is_terminal()
}

/// A status line: `· text` on the terminal, over the spinner when one is
/// turning (subagents note what they do while it does); it comes back on
/// the line after.
pub(super) fn note(text: &str) {
    if muted() {
        return;
    }
    printed();
    if headless::on() {
        return headless::emit(json!({"type": "note", "text": text}));
    }
    if tty() {
        eprintln!("\r\x1b[2K· {text}");
    } else {
        eprintln!("· {text}");
    }
}

/// A command's status line, `· title`, which [`Call::done`] finishes with
/// how it went: `· title  ✓ 0.4s` or `· title  ✗ exit 1  2.1s`.
pub(super) struct Call {
    title: String,
    mark: u64,
    since: Instant,
}

pub(super) fn call(title: &str) -> Call {
    note(title);
    Call {
        title: title.to_string(),
        mark: PRINTED.load(Ordering::Relaxed),
        since: Instant::now(),
    }
}

impl Call {
    /// The command ended with `status`. On the terminal its line gets the
    /// outcome put on it when nothing was printed after it (its output, a
    /// note); otherwise the outcome comes on a line of its own, the title
    /// again in front.
    pub(super) fn done(self, status: ExitStatus) {
        if muted() {
            return;
        }
        let color = tty() && std::env::var_os("NO_COLOR").is_none();
        let outcome = outcome(status, self.since.elapsed(), color);
        if headless::on() {
            return headless::emit(json!({
                "type": "note_end",
                "title": self.title,
                "text": headless::plain(&outcome),
            }));
        }
        let last = PRINTED.load(Ordering::Relaxed) == self.mark;
        // `· title` took one line only if it was narrower than the screen.
        let one_line = self.title.chars().count() + 2 < super::columns();
        if tty() && last && one_line {
            printed();
            eprintln!("\r\x1b[2K\x1b[1A\r\x1b[2K· {}  {outcome}", self.title);
        } else {
            note(&format!("{}  {outcome}", self.title));
        }
    }
}

/// `✓ 0.4s`, `✗ exit 1  2.1s` or `✗ signal 9  1m 03s`, the mark in green or
/// red and the time dimmed when `color`.
fn outcome(status: ExitStatus, took: Duration, color: bool) -> String {
    let took = match took.as_secs() {
        0..10 => format!("{:.1}s", took.as_secs_f64()),
        secs => super::elapsed(secs),
    };
    let (mark, code, why) = match (status.success(), status.code()) {
        (true, _) => ("✓", "32", String::new()),
        (false, Some(code)) => ("✗", "31", format!(" exit {code}")),
        (false, None) => (
            "✗",
            "31",
            format!(" signal {}", status.signal().unwrap_or_default()),
        ),
    };
    if color {
        format!("\x1b[{code}m{mark}{why}\x1b[0m  \x1b[2m{took}\x1b[0m")
    } else {
        format!("{mark}{why}  {took}")
    }
}

/// Text that is already laid out, like a list of models.
pub(super) fn raw(text: &str) {
    if muted() {
        return;
    }
    printed();
    if headless::on() {
        return headless::emit(json!({"type": "raw", "text": headless::plain(text)}));
    }
    eprint!("{text}");
}

/// A piece of the model's reply as it streams in.
pub(super) fn text(text: &str) {
    if muted() {
        return;
    }
    printed();
    if headless::on() {
        return headless::emit(json!({"type": "text", "text": text}));
    }
    match HL.as_ref() {
        Some(hl) => print!("{}", hl.lock().unwrap().push(text)),
        None => print!("{text}"),
    }
    let _ = std::io::stdout().flush();
}

/// What the reply's highlighting still holds back, printed: the reply ended
/// or was stopped.
pub(super) fn text_end() {
    if muted() {
        return;
    }
    if let Some(hl) = HL.as_ref() {
        print!("{}", hl.lock().unwrap().finish());
        let _ = std::io::stdout().flush();
    }
}

/// The model's reply is complete.
pub(super) fn reply_end() {
    if muted() {
        return;
    }
    printed();
    if headless::on() {
        return headless::emit(json!({"type": "reply_end"}));
    }
    text_end();
    println!("\n");
}

/// What a command prints, as it comes or as job_output reads it.
pub(super) fn output(job: usize, bytes: &[u8]) {
    if muted() {
        return;
    }
    printed();
    if headless::on() {
        let text = headless::plain(&String::from_utf8_lossy(bytes));
        return headless::emit(json!({"type": "output", "job": job, "text": text}));
    }
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(bytes);
    let _ = err.flush();
}

/// A file about to be written or edited, from `before` to `after`.
pub(super) fn diff(path: &str, before: &str, after: &str) {
    if muted() {
        return;
    }
    printed();
    if headless::on() {
        let text = super::diff::render(before, after, false);
        return headless::emit(json!({"type": "diff", "path": path, "text": text}));
    }
    eprint!(
        "{}",
        super::diff::render(before, after, super::diff::color())
    );
}

/// The screen and its scrollback are cleared.
pub(super) fn clear() {
    printed();
    if headless::on() {
        return headless::emit(json!({"type": "clear"}));
    }
    print!("\x1b[H\x1b[2J\x1b[3J");
    let _ = std::io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_says_how_it_went() {
        let ok = ExitStatus::from_raw(0);
        let failed = ExitStatus::from_raw(1 << 8);
        let killed = ExitStatus::from_raw(9);
        let ms = Duration::from_millis;
        assert_eq!(outcome(ok, ms(420), false), "✓  0.4s");
        assert_eq!(outcome(failed, ms(2100), false), "✗ exit 1  2.1s");
        assert_eq!(outcome(killed, ms(63_000), false), "✗ signal 9  1m 03s");
        assert_eq!(
            outcome(ok, ms(420), true),
            "\x1b[32m✓\x1b[0m  \x1b[2m0.4s\x1b[0m"
        );
    }
}
