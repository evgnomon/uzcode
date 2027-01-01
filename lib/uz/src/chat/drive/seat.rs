// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Which uz this is, among the ones that drive.
//!
//! Any number of `uz --drive` may take work from one board, on different
//! machines, in workspaces (`uz ws up NAME --drive`) or side by side on one
//! machine. Each has a name, sent with every call to the board, so a
//! package says which uz is on it and no other one moves it meanwhile. The
//! name is `--drive-name` (`UZ_DRIVE_NAME`, `drive_name:` under `uz:`), else
//! the machine's, which in a workspace is the workspace's.
//!
//! On one machine each uz takes a seat, a lock it holds for as long as it
//! runs: the first goes by the plain name, the next by `name-2` and so on,
//! and those work in checkouts of their own. The seat also keeps which
//! package its uz is on, so one that was cut off (a restart, a pod that
//! moved) gives that package back and takes it up again before any other;
//! and what its uz has yet to do ([`Todo`]), like a summary to hand in.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The most uz side by side on one machine.
pub(super) const SEATS: usize = 64;
/// The most characters of a name, short of the board's 64 for the seat's
/// number.
const NAME_CHARS: usize = 60;

/// What a uz has yet to do, kept so it outlives it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Todo {
    /// The packages whose turn is over, each with its summary, that the
    /// board doesn't have yet.
    pub unhanded: Vec<(String, String)>,
    /// The packages that keep coming back: a triage turn is due.
    pub again: Vec<String>,
    /// Those a triage turn has looked at.
    pub triaged: BTreeSet<String>,
    /// How many turns in a row failed or were cut off.
    pub failed: usize,
    /// Until when uz takes nothing because of it, in Unix time.
    pub rests_until: i64,
}

pub(super) struct Seat {
    /// How the board knows this uz.
    pub name: String,
    /// The machine or workspace it runs on, which others may share.
    pub machine: String,
    /// 1 for the first on this machine.
    pub nth: usize,
    dir: Option<PathBuf>,
    /// Held until uz exits.
    lock: Option<File>,
}

/// This uz's seat, taken the first time it's asked for.
pub(super) fn seat() -> &'static Seat {
    static SEAT: OnceLock<Seat> = OnceLock::new();
    SEAT.get_or_init(|| {
        let name = crate::flag::value(None, "--drive-name").unwrap_or_else(crate::remote::hostname);
        Seat::take(
            &name,
            super::super::state_dir().map(|d| d.join("drive-seats")),
        )
    })
}

/// `name` as the board takes it: letters, digits, `.`, `_`, `-` and `@`.
fn clean(name: &str) -> String {
    let name: String = name
        .trim()
        .chars()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() || "._-@".contains(c) => c,
            _ => '-',
        })
        .take(NAME_CHARS)
        .collect();
    match name.is_empty() {
        true => "uz".into(),
        false => name,
    }
}

impl Seat {
    /// The first free seat in `dir`; without one to lock in, the first.
    pub(super) fn take(name: &str, dir: Option<PathBuf>) -> Seat {
        let (nth, lock) = dir
            .as_deref()
            .and_then(free)
            .map_or((1, None), |(n, f)| (n, Some(f)));
        let name = clean(name);
        Seat {
            name: match nth {
                1 => name,
                n => format!("{name}-{n}"),
            },
            machine: clean(&crate::remote::hostname()),
            nth,
            dir,
            lock,
        }
    }

    fn file(&self) -> Option<PathBuf> {
        Some(self.dir.as_ref()?.join(format!("{}.package", self.nth)))
    }

    /// Keeps the package this uz is on, or that it's on none.
    pub(super) fn keep(&self, key: Option<&str>) {
        let Some(file) = self.file() else { return };
        let _ = match key {
            Some(key) => std::fs::write(&file, key),
            None => std::fs::remove_file(&file),
        };
    }

    /// The package the uz on this seat was on last, if it wasn't done.
    pub(super) fn kept(&self) -> Option<String> {
        let key = std::fs::read_to_string(self.file()?).ok()?;
        Some(key.trim().to_string()).filter(|k| !k.is_empty())
    }

    /// What the uz on this seat had yet to do.
    pub(super) fn todo(&self) -> Todo {
        let read = || {
            let file = self.dir.as_ref()?.join(format!("{}.todo", self.nth));
            serde_json::from_str(&std::fs::read_to_string(file).ok()?).ok()
        };
        read().unwrap_or_default()
    }

    /// Keeps what there is yet to do, whole or not at all.
    pub(super) fn keep_todo(&self, todo: &Todo) -> std::io::Result<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let new = dir.join(format!("{}.todo.new", self.nth));
        std::fs::write(&new, serde_json::to_string(todo)?)?;
        std::fs::rename(&new, dir.join(format!("{}.todo", self.nth)))
    }

    /// Whether `package` is with this uz.
    pub(super) fn has(&self, package: &Value) -> bool {
        package["worker"].as_str() == Some(self.name.as_str())
    }

    /// The other uz `package` is with, if it is.
    pub(super) fn elsewhere<'a>(&self, package: &'a Value) -> Option<&'a str> {
        package["worker"].as_str().filter(|w| *w != self.name)
    }
}

/// Closing the file isn't enough: a command another thread is starting right
/// then holds a copy of it until it runs, and the lock with it.
impl Drop for Seat {
    fn drop(&mut self) {
        if let Some(lock) = &self.lock {
            let _ = lock.unlock();
        }
    }
}

/// The number and the lock of the first seat in `dir` nobody holds.
fn free(dir: &Path) -> Option<(usize, File)> {
    std::fs::create_dir_all(dir).ok()?;
    (1..=SEATS).find_map(|n| {
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!("{n}.lock")))
            .ok()?;
        lock.try_lock().ok()?;
        Some((n, lock))
    })
}

/// The packages kept on free seats beyond the first `n` free ones, each with
/// its seat's number: the next `n` uz started here won't take those up.
pub(super) fn left(n: usize) -> Vec<(String, usize)> {
    let dir = super::super::state_dir().map(|d| d.join("drive-seats"));
    dir.map(|d| left_in(&d, n)).unwrap_or_default()
}

fn left_in(dir: &Path, n: usize) -> Vec<(String, usize)> {
    let is_free = |nth: &usize| match File::open(dir.join(format!("{nth}.lock"))) {
        // Unlocked, not only closed, as below.
        Ok(lock) => lock.try_lock().is_ok() && lock.unlock().is_ok(),
        Err(_) => true,
    };
    let kept = |nth: usize| {
        let key = std::fs::read_to_string(dir.join(format!("{nth}.package"))).ok()?;
        Some((key.trim().to_string(), nth)).filter(|(key, _)| !key.is_empty())
    };
    (1..=SEATS)
        .filter(is_free)
        .skip(n)
        .filter_map(kept)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn says_which_packages_too_few_uz_leave_behind() {
        let dir = tempfile::tempdir().unwrap();
        let take = || Seat::take("dev", Some(dir.path().to_path_buf()));
        let (one, two, three) = (take(), take(), take());
        two.keep(Some("WP-7"));
        three.keep(Some("WP-9"));
        assert_eq!(left_in(dir.path(), 0), [], "each is still on its own");
        drop((two, three));
        assert_eq!(left_in(dir.path(), 1), [("WP-9".to_string(), 3)]);
        assert_eq!(left_in(dir.path(), 2), []);
        drop(one);
        assert_eq!(left_in(dir.path(), 2), [("WP-9".to_string(), 3)]);
    }

    #[test]
    fn each_uz_on_a_machine_has_a_seat_of_its_own() {
        let dir = std::env::temp_dir().join(format!("uz-seats-{}", std::process::id()));
        let take = || Seat::take("dev", Some(dir.clone()));
        let (one, two) = (take(), take());
        assert_eq!((one.name.as_str(), one.nth), ("dev", 1));
        assert_eq!((two.name.as_str(), two.nth), ("dev-2", 2));

        // What each is on is its own, and outlives it.
        one.keep(Some("WP-7"));
        two.keep(Some("WP-8"));
        drop(one);
        let again = take();
        assert_eq!(again.name, "dev");
        assert_eq!(again.kept().as_deref(), Some("WP-7"));
        again.keep(None);
        assert_eq!(again.kept(), None);
        let todo = Todo {
            unhanded: vec![("WP-7".into(), "Did it.".into())],
            failed: 2,
            ..Todo::default()
        };
        again.keep_todo(&todo).unwrap();
        assert_eq!(two.todo(), Todo::default());
        drop(again);
        let again = take();
        assert_eq!(again.todo(), todo);
        assert_eq!(two.kept().as_deref(), Some("WP-8"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_name_is_one_the_board_takes() {
        assert_eq!(clean("dev-1"), "dev-1");
        assert_eq!(clean("ada@laptop.local"), "ada@laptop.local");
        assert_eq!(clean(" my box/ü "), "my-box--");
        assert_eq!(clean(""), "uz");
        assert_eq!(clean(&"a".repeat(80)).len(), NAME_CHARS);
    }

    #[test]
    fn knows_its_own_packages() {
        let seat = Seat::take("dev", None);
        assert!(seat.has(&json!({"worker": "dev"})));
        assert_eq!(seat.elsewhere(&json!({"worker": "dev"})), None);
        assert!(!seat.has(&json!({"worker": "dev-2"})));
        assert_eq!(seat.elsewhere(&json!({"worker": "dev-2"})), Some("dev-2"));
        // Taken by one that gave no name, or an API that keeps none.
        for unnamed in [json!({"worker": null}), json!({})] {
            assert!(!seat.has(&unnamed));
            assert_eq!(seat.elsewhere(&unnamed), None);
        }
    }
}
