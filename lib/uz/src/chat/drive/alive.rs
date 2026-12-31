// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Telling the board, every minute, that this uz is still on its package.
//!
//! In progress on the board means a uz is on it now (ADR-0005). The board
//! takes a package back once its uz has said nothing for a while, so uz says
//! it from when it takes one until it's handed in, parked or given back:
//! through the turn, and while a summary waits to be handed in.

use std::collections::BTreeSet;
use std::sync::{Mutex, Once};
use std::time::Duration;
use tokio::sync::Notify;

use super::{note, packages};

/// How often; the board waits a good many of these before it gives up.
const EVERY: Duration = Duration::from_secs(60);

/// The packages this uz is on: the turn's, and those to be handed in.
static HELD: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
static TAKEN: Notify = Notify::const_new();

/// uz is on `key` from now on, and says so at once.
pub(super) fn hold(key: &str) {
    static START: Once = Once::new();
    HELD.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.to_string());
    if let Ok(on) = tokio::runtime::Handle::try_current() {
        START.call_once(|| drop(on.spawn(forever())));
    }
    TAKEN.notify_one();
}

/// uz isn't on `key` any more.
pub(super) fn let_go(key: &str) {
    HELD.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
}

fn held() -> Vec<String> {
    let held = HELD.lock().unwrap_or_else(|e| e.into_inner());
    held.iter().cloned().collect()
}

async fn forever() {
    // Said once, until the board hears uz again.
    let mut said = false;
    loop {
        if let Ok(runner) = packages::runner() {
            let missed = say(runner, &held()).await;
            if let Some(err) = &missed
                && !said
            {
                note(&format!("the board doesn't hear uz is at work: {err}"));
            }
            said = missed.is_some();
        }
        tokio::select! {
            () = tokio::time::sleep(EVERY) => {}
            () = TAKEN.notified() => {}
        }
    }
}

/// Says uz is on each of `keys`; why the board didn't hear it, if so. That
/// one is somebody else's now, or parked, is no news here: uz finds out as
/// its turn ends.
async fn say(runner: &packages::Runner, keys: &[String]) -> Option<String> {
    let mut missed = None;
    for key in keys {
        if let Err(err) = runner.alive(key).await
            && !packages::moved(&err)
        {
            missed = Some(format!("{err:#}"));
        }
    }
    missed
}
