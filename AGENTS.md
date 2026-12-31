<!--
License-Identifier: HGL
Copyright (C) The uzcode Authors (see AUTHORS)
-->

# AGENTS.md

General rules for working in the uzcode project.


# General rules for working in the uzcode project:
* Remove if's inside make files to keep them short.
* Long logic should be implemented in scripts, not make files.
* Prefer Rust-native solutions in the Rust code. Call HTTP APIs directly with `reqwest` (rustls) instead of running `curl`, a vendor CLI (`cf`, `hcloud`, ...) or `dig`, and use a crate before shelling out to a tool. Keep crates that build static for musl (like `uz`) free of C: use reqwest's `rustls-no-provider` with the pure-Rust `rustls-graviola` provider, not the default aws-lc or ring. The daemon (`uzcoded`) is the exception: it only runs on Debian-family hosts, so C dependencies are fine there (see `lib/daemon/AGENTS.md`). Only run external programs when they are the thing being managed (`kubectl`, `helm`, `systemctl`, ...).
* uz ships as a binary and a .deb, so no uz binary may need the uzcode checkout: never read from, link into or clone it at run time. Files a binary needs are built into it (see `lib/uz/src/configure/AGENTS.md`).
* Each time you change a component and the task is done, build and install that component only: `make` and then `sudo make install` in its own directory (e.g. `lib/uz`), not the top-level `make`, which builds every component.
* Builds run on the machine I'm working at, so leave it room to stay responsive: on a workstation, run every build, test and lint at low priority and on about half the cores, `CARGO_BUILD_JOBS=$(($(nproc) / 2)) nice -n 19 make` (the same in front of `cargo`), and only one at a time, subagents' included. Don't count on `ionice`: it does nothing with the NVMe disk's `none` scheduler, so fewer jobs is what keeps the disk and memory free.
* After changing the console (`lib/console`), deploy it once the task is done: `make` and then `make deploy` in `lib/console` (see `lib/console/AGENTS.md`).

# Flags
* A flag always has three ways to be given: on the command line (`--no-shell`), as an environment variable (`UZ_NO_SHELL=1`), and in the user config (`no_shell: true` under `uz:` in `config.yaml`). The command line wins over the environment, the environment over the config.
* Environment variables for flags always start with `UZ_`.
* Read flags with `uz::flag::on` rather than looking at the arguments yourself, so all three ways work.
* Never ask me for what uz can work out itself: `uz --drive` picks its own work (by priority, time in the queue, what's started), so no flag, number or name to tell it which project or package is next.

# Docs, README and such:
* use a friendly language in a friendly way, that means "here's something I made that might be useful for you", instead of acting like you're some big giant new startup coming to change the world.
* be a seller.

# Architecture: the uzcode daemon (lib/daemon)
* Every host runs one service, `uzcode.service`, running one binary: `uzcoded run`.
* Features are modules of that daemon in `lib/daemon/src/daemon/` (implement `Module`, add it to `modules()`); the WireGuard mesh is the first. A new feature (k8s, log collection, ...) is a new module, not a new service or binary.
* Each module sets its part of the host up itself once its preconditions are there, and retries until they are. It logs what it's waiting for and never fails the service.
* `uz daemon install` only puts `uzcoded` and the unit on a host. The control node only delivers files (`uzcoded join`, one bundle section per module, e.g. `uz net mesh apply`).
* No Ansible role or playbook for installing. See `lib/daemon/AGENTS.md` for details.

# Nothing may depend on one machine
* `evgnomon/config` (`~/.config/uzcode`) is being decommissioned (#274). Assume nothing from the machine you're on: not its `~/.config/uzcode`, its keyring, its `~/.ssh` or its logins. Access to `core` and to the vault has to be enough for everything uz does.
* So a new setting doesn't get its home in `~/.config/uzcode`. A secret goes in the vault, and `vault-sync` delivers it. What isn't secret goes in a ConfigMap on `core`, in the namespace of what reads it, never in the vault. There is no config repo for the cluster, and there won't be one.
* When something does depend on this machine, or would after your change, stop and ask me before you build on it: what depends on it, the options, and the one you recommend.
* The section below is how it works until then, for the settings that are already there.

# The user's config
* The user config is `~/.config/uzcode` (a link to `config` in the user's source home: `UZ_SRC_HOME`, `~/src/github.com/<user>` by default).
* Settings a command makes for a host or service (firewall allow-lists and their DDNS names, mesh, DNS, kube values, ...) are stored in the user config first (for a host, its `inventory/host_vars/<host>.yml`) and delivered from there. A host or a provider never holds the only copy: a new setting comes with the stored place it lives, and a way to deliver it again (`apply`) and to take in what a host has now (`save`).

# Git
* Use `git commit -s` to sign your commits.
* Issues go on git.clusterlean.com, never GitHub: `fj -H git.clusterlean.com issue create -r uzcode/uzcode --no-template "<title>" --body-file <file>`. The repository there is `uzcode/uzcode`.
* `origin` is https://git.clusterlean.com/uzcode/uzcode.git; GitHub is the `github` remote. For now `origin` has both as push URLs, so `git push` goes to both: keep it that way until told otherwise.
* Build and install after git pull, and before `git push` (see above).
* Unless I say otherwise, a finished task ends with a commit and a `git push`, and the issue it was for is updated: closed when it's done (a `Fixes #N` line in the commit closes it on push; check it did), or a comment saying what's done and what's left.

# Issues
* Issues go on git.clusterlean.com, not GitHub: `fj -H git.clusterlean.com issue create -R origin "TITLE" --body-file FILE`.
* Keep issues small enough to close in one session, so they close often. When an issue (or what's left of it) won't be done in this session, split it: put each part that's left in an issue of its own.
  * Each new issue starts with a link back to where it came from ("Part 2 of #3"), names related issues (#N), and carries over the context it needs.

# Answering me
* Finish the task yourself: don't end with what's left for me; do what's needed and drop what can be ignored, without mentioning it; what can wait goes into an issue.
* Never hand me commands to run, in a reply or an issue. When something stops you (a credential you can't reach, a missing tool, a step only done by hand today), build the capability to do it yourself and use it: find another source you already have access to (the cluster's own Secrets, the inventory, the user config), write the script, the `uz` command or the test that does it. Each blocker is a capability to add so you can take more work from me. Ask me only for what no capability can give you: a decision, or a physical thing like a hardware key.
* When I ask what's open, at risk or left to do, list only what is: a gap, an exposure, something that needs me. Leave out what already works as designed, and reassurance like "if X happens, Y handles it". If nothing is open, say so in one line.

# Working directory
* Note the directory you received the prompt in. When the task is done, `cd` back to it, so the user isn't left in the last directory you switched to.
