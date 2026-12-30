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
//! moved) takes that package up again instead of leaving it in progress.

use serde_json::Value;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The most uz side by side on one machine.
const SEATS: usize = 64;
/// The most characters of a name, short of the board's 64 for the seat's
/// number.
const NAME_CHARS: usize = 60;

pub(super) struct Seat {
    /// How the board knows this uz.
    pub name: String,
    /// The machine or workspace it runs on, which others may share.
    pub machine: String,
    /// 1 for the first on this machine.
    pub nth: usize,
    dir: Option<PathBuf>,
    /// Held until uz exits.
    _lock: Option<File>,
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
    fn take(name: &str, dir: Option<PathBuf>) -> Seat {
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
            _lock: lock,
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

    /// Whether `package` is with this uz.
    pub(super) fn has(&self, package: &Value) -> bool {
        package["worker"].as_str() == Some(self.name.as_str())
    }

    /// The other uz `package` is with, if it is.
    pub(super) fn elsewhere<'a>(&self, package: &'a Value) -> Option<&'a str> {
        package["worker"].as_str().filter(|w| *w != self.name)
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
