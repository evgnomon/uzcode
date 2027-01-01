// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `net_forget`: an hourly systemd user timer running `uz net forget`, so a
//! server that left a cluster is forgotten here without anyone asking. On a
//! machine with no cluster in its kubeconfig it does nothing.

use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::modules::{copy, file, system};
use crate::configure::vars::{Profile, Vars};

const UNITS: &[&str] = &["uz-net-forget.service", "uz-net-forget.timer"];
/// Said out loud, so `uz sync -t net_forget` runs them on a machine whose
/// `sync:` list doesn't have the role.
const TAGS: &[&str] = &["net_forget"];

pub fn tasks(plan: &mut Plan, v: &Vars) {
    let files = v.role("net_forget").join("files");
    let wanted = v.profile != Profile::DevContainer;
    let reason = "not on the dev_container profile";

    plan.add(
        Task::new(
            "net_forget/install",
            "Install the timer that forgets servers that left",
        )
        .tags(TAGS)
        .when(wanted, reason)
        .run(move |ctx| async move {
            let units = ctx.vars().home.join(".config/systemd/user");
            let mut outcome = file::directory(&ctx, &units, Some(0o755), false).await?;
            for unit in UNITS {
                let (from, to) = (files.join(unit), units.join(unit));
                let step = copy::copy(&ctx, &from, &to, Some(0o644), false).await?;
                outcome = outcome.and(step);
            }
            Ok(outcome)
        }),
    );

    plan.add(
        Task::new("net_forget/timer", "Enable that timer")
            .tags(TAGS)
            .after(["net_forget/install"])
            .when(wanted, reason)
            .run(|ctx| async move {
                if !system::user_manager_running(&ctx).await? {
                    return Ok(Outcome::Skipped("no systemd user instance".into()));
                }
                let mut outcome = Outcome::Ok;
                if ctx.deps_changed() {
                    outcome = system::user_daemon_reload(&ctx).await?;
                }
                Ok(outcome.and(system::user_enable_now(&ctx, "uz-net-forget.timer").await?))
            }),
    );
}
