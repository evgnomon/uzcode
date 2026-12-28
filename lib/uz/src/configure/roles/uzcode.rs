// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! `uzcode`: clone, update, build, install and link the uzcode checkout.
//! uz itself comes as a binary and never needs the checkout; this role is
//! for working on uzcode.
//!
//! Vim links against the installed libpython, so Python is installed
//! before the whole tree is built. The packages, Rust and the mise tools it needs are
//! pulled in with it (`REQUIRES` in `roles/mod.rs`).

use crate::configure::engine::{Outcome, Plan, Task};
use crate::configure::modules::git;
use crate::configure::modules::system::make;
use crate::configure::roles::{apt, mise, rust};
use crate::configure::vars::Vars;

pub fn tasks(plan: &mut Plan, v: &Vars) {
    // `uzcode_repo`, see `crate::endpoints`.
    let repo = v.endpoints.repo.clone_url();
    plan.add(
        Task::new("uzcode/clone", format!("Clone {repo}"))
            .tags(&["uzcode"])
            // git comes with the build packages, and the same checkout may be
            // in the user's `git_repos` as well.
            .after([
                apt::BUILD_DEPS.to_string(),
                format!("git/clone:{}*", v.endpoints.repo.path),
            ])
            .run(move |ctx| async move {
                let spec = git::Checkout {
                    repo: &repo,
                    dest: &ctx.vars().uzcode_dir,
                    ..git::Checkout::default()
                };
                spec.run(&ctx).await
            }),
    );

    // A checkout with local commits or on a branch without upstream stays
    // where it is.
    plan.add(
        Task::new("uzcode/pull", "Fast-forward the uzcode checkout")
            .tags(&["uzcode"])
            .after(["uzcode/clone"])
            .ignore_errors()
            .run(|ctx| async move {
                let dir = ctx.vars().uzcode_dir.display().to_string();
                let head = || {
                    ctx.cmd("git")
                        .args(["-C", &dir, "rev-parse", "HEAD"])
                        .read_only()
                        .output()
                };
                let before = head().await?.stdout;
                // Never prompt: a passphrase asked for amid the parallel
                // progress lines looks like a hang. Without a key in the
                // agent the pull fails and the checkout stays where it is.
                ctx.cmd("git")
                    .args(["-C", &dir, "pull", "--ff-only"])
                    .env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes")
                    .env("GIT_TERMINAL_PROMPT", "0")
                    .output()
                    .await?;
                Ok(Outcome::changed(head().await?.stdout != before))
            }),
    );

    plan.add(
        Task::new("uzcode/submodules", "Check out the uzcode submodules")
            .tags(&["uzcode"])
            .after(["uzcode/pull"])
            .run(|ctx| async move {
                let dir = ctx.vars().uzcode_dir.display().to_string();
                let status = ctx
                    .cmd("git")
                    .args(["-C", &dir, "submodule", "status", "--recursive"])
                    .read_only()
                    .output()
                    .await?;
                // `-` is not initialised, `+` is at another commit.
                if !status.stdout.lines().any(|l| l.starts_with(['-', '+'])) {
                    return Ok(Outcome::Ok);
                }
                ctx.cmd("git")
                    .args(["-C", &dir, "submodule", "update", "--init", "--recursive"])
                    .run_step()
                    .await
            }),
    );

    plan.add(
        Task::new("uzcode/python", "Build and install Python")
            .tags(&["uzcode"])
            .after(["uzcode/submodules", apt::BUILD_DEPS])
            .sudo()
            .run(|ctx| async move {
                let dir = ctx.vars().uzcode_dir.join("lib/python");
                let built = make(&ctx, &dir, None, false).await?;
                let installed = make(&ctx, &dir, Some("install"), true).await?;
                if installed == Outcome::Changed {
                    ctx.cmd("ldconfig").sudo().output().await?;
                }
                Ok(built.and(installed))
            }),
    );

    plan.add(
        Task::new("uzcode/build", "Build uzcode")
            .tags(&["uzcode"])
            .after(["uzcode/python", rust::MUSL, mise::TOOLS])
            .run(|ctx| async move { make(&ctx, &ctx.vars().uzcode_dir, None, false).await }),
    );
    plan.add(
        Task::new("uzcode/install", "Install uzcode")
            .tags(&["uzcode"])
            .after(["uzcode/build"])
            .sudo()
            .run(|ctx| async move {
                make(&ctx, &ctx.vars().uzcode_dir, Some("install"), true).await
            }),
    );
    plan.add(
        Task::new("uzcode/link", "Link uzcode")
            .tags(&["uzcode"])
            .after(["uzcode/install"])
            .run(
                |ctx| async move { make(&ctx, &ctx.vars().uzcode_dir, Some("link"), false).await },
            ),
    );
}
