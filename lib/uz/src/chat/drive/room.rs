// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Room on the disk for the next package's build, in a throwaway machine.
//!
//! cargo never deletes what an older `Cargo.lock` or profile left in
//! `target`: the four uz driving on one machine had 870 GB of it after two
//! days, some ten times what one build needs. A workspace's disk is 40 GB
//! (#277). So before its turn on a package, a uz there with less free than a
//! build may add removes the build output of its own checkouts. Nothing
//! else goes, and never during a turn.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::note;
use crate::fs::human;

/// What has to be free for a turn to keep what was built before: a change of
/// a dependency in `Cargo.lock` builds 11 GB anew beside the 20 a full
/// build, test and lint of uzcode takes, and a tenth of the disk stays free.
/// From an empty `target` the 20 fit as well.
const NEEDED: u64 = 15 << 30;

/// Makes room under `root`, where drive's checkouts are as `owner/name`.
pub(super) fn make(root: &Path) {
    let Some((free, size)) = space(root) else {
        return;
    };
    if enough(free, size) {
        return;
    }
    for target in outputs(root) {
        if let Err(err) = std::fs::remove_dir_all(&target) {
            note(&format!("removing {}: {err}", target.display()));
        }
    }
    if let Some((now, _)) = space(root)
        && now > free
    {
        note(&format!(
            "the disk had {} free: removed old build output, now {}",
            human(free),
            human(now)
        ));
    }
}

/// Whether a build fits in `free` of a disk of `size`. One too small for
/// that starts each package with at least half of it.
fn enough(free: u64, size: u64) -> bool {
    free >= NEEDED.min(size / 2)
}

/// The `target` of each checkout under `root` that cargo made: it marks
/// them with a CACHEDIR.TAG.
fn outputs(root: &Path) -> Vec<PathBuf> {
    let below = |dir: &Path| -> Vec<PathBuf> {
        let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
        entries
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .collect()
    };
    below(root)
        .iter()
        .flat_map(|owner| below(owner))
        .map(|checkout| checkout.join("target"))
        .filter(|t| !t.is_symlink() && t.join("CACHEDIR.TAG").is_file())
        .collect()
}

/// The bytes free to this user on the disk `path` is on, and its size.
fn space(path: &Path) -> Option<(u64, u64)> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs only reads the path and fills the struct it's given.
    let stat = unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut stat) != 0 {
            return None;
        }
        stat
    };
    let block = stat.f_frsize as u64;
    Some((stat.f_bavail as u64 * block, stat.f_blocks as u64 * block))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_fits_or_the_old_output_goes() {
        let gb = 1 << 30;
        assert!(enough(16 * gb, 40 * gb));
        assert!(!enough(12 * gb, 40 * gb));
        // A disk that never has that much free isn't emptied every time.
        assert!(enough(6 * gb, 10 * gb));
        assert!(!enough(4 * gb, 10 * gb));
    }

    #[test]
    fn only_what_cargo_made_in_a_checkout_goes() {
        let root = std::env::temp_dir().join(format!("uz-room-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = |path: &str| {
            let dir = root.join(path);
            std::fs::create_dir_all(&dir).unwrap();
            dir
        };
        let built = dir("ada/app/target");
        std::fs::write(built.join("CACHEDIR.TAG"), "").unwrap();
        // A directory of the repository's own by that name, and a link.
        dir("ada/site/target");
        std::os::unix::fs::symlink(&built, dir("ada/other").join("target")).unwrap();
        assert_eq!(outputs(&root), [built]);
        assert!(space(&root).is_some_and(|(free, size)| free <= size));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
