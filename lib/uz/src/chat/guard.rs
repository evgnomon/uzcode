// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What uz refuses to run, in code, while it drives alone (`uz --drive` on
//! a milestone, nobody at the terminal): the commands that can't be undone.
//!
//! - a force push: `--force`, `--force-with-lease`, `-f`, a `+` refspec,
//!   `--mirror`, and deleting on the remote (`--delete`, `--prune`, `:ref`);
//! - a push to `main` (or `master`): named in a refspec, `--all`, or a plain
//!   `git push` from it; or one with `--no-verify`, past the hook that keeps
//!   drive to its own branch. No yes lets this one through: what drive makes
//!   gets there as a pull request a person accepted;
//! - `rm`, `rmdir`, `unlink`, `shred`, `find -delete`, `git clean` and `rsync
//!   --delete` on a path outside the work tree the command runs in (the temp
//!   dir is fine), or on its `.git`; in a work tree that isn't uz's own, like
//!   the user's under `~/src`; and anywhere on another host;
//! - `kubectl delete`, `helm uninstall` and what else takes something out of
//!   a cluster, or deletes on a forge or another host (see [`away`]). What a
//!   `kubectl delete` names is looked at in the cluster first, and goes when
//!   it's uz's own or made again (see [`cluster`]);
//! - dropping data: `DROP`/`TRUNCATE`/`DELETE FROM` without `WHERE` to a
//!   database client, `dropdb`, redis' `FLUSHALL`, `mkfs`, `wipefs`, `dd` to a
//!   device, deleting buckets and volumes;
//! - resetting the container system, and removing or stopping all containers
//!   at once (see [`containers`]).
//!
//! The command line is read the way bash would split it: at `;`, `&&`, `|`
//! and newlines, into `$(...)`, `bash -c`, `eval`, `ssh` and `kubectl exec`,
//! past `sudo`, `env` and such, following `cd`, the line's variables and its
//! functions. [`drive`](super::drive) turns a refusal into a parked question
//! on the issue.
//!
//! In a throwaway machine (`--ephemeral`) only removing files there is let
//! through. `lib/uz/scripts/guard-test.py` tries it all on a real uz.

use regex::Regex;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

mod away;
pub(super) mod cluster;
mod containers;

/// What kind of step a refused command is; the user's yes on one is for
/// that kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    Force,
    Main,
    Remove,
    Kube,
    Drop,
    Containers,
    Stop,
}

impl Kind {
    pub(super) const ALL: [Kind; 7] = [
        Kind::Force,
        Kind::Main,
        Kind::Remove,
        Kind::Kube,
        Kind::Drop,
        Kind::Containers,
        Kind::Stop,
    ];

    /// Its name in the mark on the issue.
    pub(super) fn tag(self) -> &'static str {
        match self {
            Kind::Force => "force-push",
            Kind::Main => "push-main",
            Kind::Remove => "remove",
            Kind::Kube => "kube-delete",
            Kind::Drop => "drop-data",
            Kind::Containers => "wipe-containers",
            Kind::Stop => "stop-containers",
        }
    }

    /// What it is, for the question.
    pub(super) fn what(self) -> &'static str {
        match self {
            Kind::Force => "a force push",
            Kind::Main => "a push to main",
            Kind::Remove => "removing files outside the work tree",
            Kind::Kube => "deleting from a cluster",
            Kind::Drop => "dropping data",
            Kind::Containers => "wiping the machine's containers",
            Kind::Stop => "stopping all of the machine's containers",
        }
    }
}

/// A refused command: its kind and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Refusal {
    pub kind: Kind,
    pub why: String,
    /// What a `kubectl delete` names, when the line spells it out.
    pub target: Option<cluster::Target>,
}

/// What the guard needs to know of the machine.
pub(super) trait World {
    fn home(&self) -> Option<PathBuf>;
    fn temp(&self) -> PathBuf;
    /// The top of the git work tree `dir` is in.
    fn top(&self, dir: &Path) -> Option<PathBuf>;
    /// The branch checked out in the work tree `dir` is in.
    fn branch(&self, dir: &Path) -> Option<String>;
    /// uz runs in a throwaway machine: removing files there can be undone by
    /// making it again.
    fn ephemeral(&self) -> bool {
        false
    }
    /// The work tree `top` is uz's to delete in, not the user's or another
    /// uz's.
    fn ours(&self, _top: &Path) -> bool {
        true
    }
    /// What the shell has in the variable `name` as the line starts.
    fn var(&self, _name: &str) -> Option<String> {
        None
    }
}

/// The machine itself.
pub(super) struct Disk;

impl World for Disk {
    fn home(&self) -> Option<PathBuf> {
        std::env::var_os("HOME").map(PathBuf::from)
    }

    fn temp(&self) -> PathBuf {
        std::env::temp_dir()
    }

    fn top(&self, dir: &Path) -> Option<PathBuf> {
        dir.ancestors()
            .find(|d| d.join(".git").exists())
            .map(Path::to_path_buf)
    }

    fn ephemeral(&self) -> bool {
        super::drive::ephemeral()
    }

    fn ours(&self, top: &Path) -> bool {
        super::drive::own_dirs().iter().any(|d| under(top, d))
    }

    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn branch(&self, dir: &Path) -> Option<String> {
        let top = self.top(dir)?;
        let git = top.join(".git");
        let head = if git.is_file() {
            // A worktree: `.git` names its git dir.
            let text = std::fs::read_to_string(&git).ok()?;
            let gitdir = text.trim().strip_prefix("gitdir:")?.trim();
            top.join(gitdir).join("HEAD")
        } else {
            git.join("HEAD")
        };
        let head = std::fs::read_to_string(head).ok()?;
        head.trim()
            .strip_prefix("ref: refs/heads/")
            .map(str::to_string)
    }
}

/// Every reason to refuse `line`, run in `cwd`; none when it may run.
pub(super) fn check(line: &str, cwd: &Path, world: &dyn World) -> Vec<Refusal> {
    let read = |whole: bool| {
        let mut c = Checker {
            world,
            cwd: Some(cwd.to_path_buf()),
            remote: false,
            sql: false,
            whole,
            values: HashMap::new(),
            function: None,
            switched: None,
            fed: None,
            step: None,
            found: Vec::new(),
            depth: 0,
        };
        c.line(line);
        c.found
    };
    let mut found = read(false);
    // Some takes whole commands to see: what follows a `$(...)`, as in
    // `kubectl exec $(...) -- rm`, what a variable or function holds, and
    // which list of containers goes into which removal or stop.
    for mut r in read(true) {
        if !found.contains(&r) {
            // Its words aren't the line's own: what uz takes a variable to
            // hold is enough to refuse, not to let it through.
            r.target = None;
            found.push(r);
        }
    }
    found
}

/// Wrappers that run the command after their own flags.
const KEYWORDS: &[&str] = &[
    "{", "}", "!", "if", "then", "else", "elif", "do", "while", "until", "time", "exec", "command",
    "builtin", "nohup", "setsid", "fi", "done",
];
/// Database clients: what goes to them is scanned for dropping data.
const CLIENTS: &[&str] = &[
    "psql",
    "mysql",
    "mariadb",
    "sqlite3",
    "clickhouse-client",
    "clickhouse",
    "cqlsh",
    "mongosh",
    "mongo",
    "cockroach",
    "duckdb",
    "usql",
    "sqlcmd",
    "redis-cli",
    "valkey-cli",
];
const SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh"];
/// ssh's flags that take a value.
const SSH_VALUES: &[&str] = &[
    "-p", "-i", "-l", "-o", "-J", "-F", "-L", "-R", "-D", "-W", "-b", "-c", "-E", "-e", "-m", "-O",
    "-Q", "-S", "-w", "-B", "-I",
];

struct Checker<'a> {
    world: &'a dyn World,
    /// Where the command runs; None after a `cd` uz can't follow.
    cwd: Option<PathBuf>,
    /// It runs on another host (`ssh`, `kubectl exec`): no work tree there.
    remote: bool,
    /// A database client is in the line.
    sql: bool,
    /// It reads whole commands: `$(...)` stays in the words around it.
    whole: bool,
    /// What the line's variables hold, and its functions that hand their
    /// arguments on (`p() { podman --root x "$@"; }`).
    values: HashMap<String, String>,
    /// The function whose body it reads.
    function: Option<String>,
    /// The branch the line checked out before, which the disk doesn't say
    /// yet: `git checkout main && git push`.
    switched: Option<String>,
    /// The commands whose output the one it reads is given, nearest first.
    fed: Option<Vec<Vec<String>>>,
    /// What the last command does with the list of all containers.
    step: Option<containers::Step>,
    found: Vec<Refusal>,
    depth: usize,
}

impl Checker<'_> {
    fn refuse(&mut self, kind: Kind, why: String) {
        self.refuse_target(kind, why, None);
    }

    fn refuse_target(&mut self, kind: Kind, why: String, target: Option<cluster::Target>) {
        let r = Refusal { kind, why, target };
        if !self.found.contains(&r) {
            self.found.push(r);
        }
    }

    /// Reads a command line; whether it prints the list of all containers.
    fn line(&mut self, line: &str) -> bool {
        // A command that builds itself deeper than this is refused whole.
        if self.depth > 8 {
            self.refuse(Kind::Drop, "it nests commands too deep to read".into());
            return false;
        }
        self.depth += 1;
        let outer = std::mem::take(&mut self.sql);
        let cmds = commands(line, self.whole);
        let mut steps = Vec::new();
        let mut given = Vec::new();
        for (i, cmd) in cmds.iter().enumerate() {
            self.step = None;
            let before: Vec<&Simple> = cmds[..i].iter().rev().take_while(|c| c.pipe).collect();
            self.fed =
                (!before.is_empty()).then(|| before.iter().map(|c| c.words.clone()).collect());
            self.command(&cmd.words);
            self.fed = None;
            steps.push(self.step.take());
            let cwd = self.cwd.clone();
            let mut list = false;
            for inner in &cmd.inner {
                list |= self.line(inner);
            }
            given.push(list);
            if let Some(away) = runs_input(&cmd.words) {
                let input = format!(
                    "{}{}",
                    before.first().map_or("".into(), |c| said(c)),
                    cmd.stdin
                );
                if away {
                    self.remote(|c| {
                        c.line(&input);
                    });
                } else {
                    self.line(&input);
                }
            }
            self.cwd = cwd;
        }
        let flow = containers::Flow::follow(&cmds, &steps, &given);
        if flow.removes {
            self.refuse(
                Kind::Containers,
                "it removes every container of a list of them all, other work's too; remove \
                 yours by name"
                    .into(),
            );
        }
        if flow.stops {
            self.refuse(
                Kind::Stop,
                "it stops every container of a list of them all, other work's too; stop yours \
                 by name"
                    .into(),
            );
        }
        // What a `bash -c` or `ssh` around this line does.
        self.step = if flow.prints {
            Some(containers::Step::Lists)
        } else {
            [containers::Step::Removes, containers::Step::Stops]
                .into_iter()
                .find(|s| steps.contains(&Some(*s)))
        };
        if self.sql
            && let Some(m) = dropping().find(&line.to_lowercase())
        {
            self.refuse(
                Kind::Drop,
                format!("`{}` to a database drops data", m.as_str().trim()),
            );
        }
        self.sql |= outer;
        self.depth -= 1;
        flow.prints
    }

    fn command(&mut self, words: &[String]) {
        let mut w = words;
        let (mut xargs, mut builtin) = (false, false);
        loop {
            let Some(first) = w.first() else { return };
            let name = base(first);
            if self.whole {
                self.hands_on(w);
                if self.keep(w) {
                    return;
                }
                if first.ends_with("()") && !first.contains('$') {
                    w = &w[1..];
                    continue;
                }
                if self.depth <= 8
                    && !builtin
                    && let Some(mut words) = self.spelled(first)
                {
                    words.extend_from_slice(&w[1..]);
                    self.depth += 1;
                    self.command(&words);
                    self.depth -= 1;
                    return;
                }
            }
            if assignment(first) || KEYWORDS.contains(&name) {
                builtin = name == "command" || name == "builtin";
                w = &w[1..];
                continue;
            }
            match name {
                "sudo" | "doas" => {
                    w = skip_flags(
                        &w[1..],
                        &["-u", "-g", "-h", "-p", "-C", "-D", "-U", "-r", "-t", "-T"],
                    )
                }
                "env" => {
                    w = &w[1..];
                    while let Some(a) = w.first() {
                        if matches!(a.as_str(), "-u" | "--unset" | "-C" | "--chdir") {
                            w = w.get(2..).unwrap_or_default();
                        } else if a.starts_with('-') || assignment(a) {
                            w = &w[1..];
                        } else {
                            break;
                        }
                    }
                }
                "nice" | "ionice" | "stdbuf" | "chrt" | "taskset" => {
                    w = skip_flags(&w[1..], &["-n", "-c", "-p"])
                }
                "timeout" => {
                    w = skip_flags(&w[1..], &["-s", "-k", "--signal", "--kill-after"]);
                    w = w.get(1..).unwrap_or_default();
                }
                "flock" => {
                    w = skip_flags(&w[1..], &["-w", "--timeout", "-E"]);
                    w = w.get(1..).unwrap_or_default();
                    if let [c, script, ..] = w
                        && c == "-c"
                    {
                        self.line(script);
                        return;
                    }
                }
                "sshpass" => w = skip_flags(&w[1..], &["-p", "-f", "-d", "-P"]),
                "busybox" => w = &w[1..],
                "su" | "runuser" => {
                    let after = |names: &[&str]| {
                        let at = w.iter().position(|a| names.contains(&a.as_str()));
                        w.get(at? + 1..)
                    };
                    if let Some([script, ..]) = after(&["-c", "--command"]) {
                        let cwd = self.cwd.clone();
                        self.line(script);
                        self.cwd = cwd;
                        return;
                    }
                    w = after(&["--"]).unwrap_or_default();
                }
                "xargs" => {
                    xargs = true;
                    w = skip_flags(
                        &w[1..],
                        &[
                            "-I",
                            "-L",
                            "-n",
                            "-P",
                            "-d",
                            "-E",
                            "-s",
                            "-a",
                            "--delimiter",
                        ],
                    )
                }
                "watch" => {
                    let rest = skip_flags(&w[1..], &["-n", "--interval"]);
                    self.line(&rest.join(" "));
                    return;
                }
                "eval" => {
                    self.line(&w[1..].join(" "));
                    return;
                }
                _ if SHELLS.contains(&name) => {
                    // `bash -c '...'`, `sh -ec "..."`: the script is the
                    // word after the flag with a c in it.
                    let flag = w[1..].iter().position(|a| {
                        a.starts_with('-') && !a.starts_with("--") && a.contains('c')
                    });
                    if let Some(script) = flag.and_then(|i| w.get(i + 2)) {
                        // A shell of its own: its cd stays in it.
                        let cwd = self.cwd.clone();
                        self.line(script);
                        self.cwd = cwd;
                    }
                    return;
                }
                "ssh" => {
                    let rest = self.expanded(skip_flags(&w[1..], SSH_VALUES));
                    let rest = match rest.get(1..) {
                        Some([dashes, rest @ ..]) if dashes == "--" => rest,
                        Some(rest) => rest,
                        None => &[],
                    };
                    if !rest.is_empty() {
                        self.remote(|c| {
                            c.line(&rest.join(" "));
                        });
                    }
                    return;
                }
                "k3s" | "microk8s" if w.get(1).is_some_and(|a| a == "kubectl" || a == "crictl") => {
                    w = &w[1..]
                }
                "podman" | "buildah" if self.whole && w.get(1).is_some_and(|a| a == "unshare") => {
                    w = skip_flags(&w[2..], &[]);
                    if w.first().is_some_and(|a| base(a) == "rm") {
                        for a in w[1..].iter().filter(|a| !a.starts_with('-')) {
                            // A variable is mostly the scratch folder it ran in.
                            let why = self.resolve(a).and_then(|_| self.outside(a));
                            if let Some(why) = why {
                                self.refuse(Kind::Remove, format!("rm {a}: {why}"));
                            }
                            if a.contains("/containers") && self.outside(a).is_some() {
                                self.refuse(
                                    Kind::Containers,
                                    "it removes the storage of every container".into(),
                                );
                            }
                        }
                        return;
                    }
                }
                _ => break,
            }
        }
        let Some(first) = w.first() else { return };
        let name = base(first);
        let spelled = self.expanded(&w[1..]);
        let args = &spelled[..];
        if CLIENTS.contains(&name) {
            self.sql = true;
        }
        // A command in a variable uz can't follow may be podman.
        if self.whole && (containers::tool(name) || first.starts_with('$')) {
            self.container(name, w);
        } else if self.whole {
            self.contained(containers::machine(name, args));
        }
        if let Some((kind, why)) = away::read(name, args) {
            self.refuse(kind, why);
        }
        match name {
            "for" | "read" if self.whole => {
                for a in args {
                    self.values.remove(a);
                }
            }
            "cd" | "pushd" => self.cd(args.first().map(String::as_str)),
            "git" => self.git(args),
            "rm" | "rmdir" | "unlink" | "shred" => {
                self.remove(name, args);
                if xargs {
                    self.handed(name);
                }
            }
            "rsync" => {
                for (place, how) in away::rsync(args) {
                    if away::elsewhere(&place) {
                        self.refuse(Kind::Remove, format!("{how} deletes on another host"));
                    } else if let Some(why) = self.outside(&place) {
                        self.refuse(Kind::Remove, format!("{how} deletes in {place}: {why}"));
                    }
                }
            }
            "ansible" => {
                if let Some(script) = away::ansible(args) {
                    self.remote(|c| {
                        c.line(script);
                    });
                }
            }
            "find" => self.find(args),
            "kubectl" | "oc" => {
                // As it stands, not through `xargs`, `env` or `sudo`.
                let plain = words.iter().find(|a| !KEYWORDS.contains(&a.as_str()));
                let plain = plain.is_some_and(|a| a == "kubectl") && !self.remote;
                self.kubectl(args, plain);
            }
            "helm" => {
                let first = positional(
                    args,
                    &["-n", "--namespace", "--kube-context", "--kubeconfig"],
                );
                if args.iter().any(|a| a == "uninstall" || a == "delete")
                    || matches!(first, Some("un" | "del"))
                {
                    self.refuse(Kind::Kube, "helm uninstall removes the release".into());
                }
            }
            "dropdb" => self.refuse(Kind::Drop, "dropdb drops a database".into()),
            "wipefs" | "blkdiscard" => self.refuse(Kind::Drop, format!("{name} wipes a disk")),
            _ if name.starts_with("mkfs") => {
                self.refuse(Kind::Drop, format!("{name} formats a disk"))
            }
            "dd" if args.iter().any(|a| a.starts_with("of=/dev/")) => {
                self.refuse(Kind::Drop, "dd writes over a device".into())
            }
            "mc" => {
                if let Some(sub @ ("rb" | "rm")) = positional(args, &[]) {
                    self.refuse(Kind::Drop, format!("mc {sub} deletes from a bucket"));
                }
            }
            "aws" => {
                let words: Vec<&str> = args.iter().map(String::as_str).collect();
                let s3 = matches!(words.as_slice(), ["s3", "rm" | "rb", ..]);
                let api =
                    matches!(words.as_slice(), ["s3api", sub, ..] if sub.starts_with("delete-"));
                if s3 || api {
                    self.refuse(Kind::Drop, "it deletes from a bucket".into());
                }
            }
            "rclone" => {
                if let Some(
                    sub @ ("delete" | "purge" | "deletefile" | "rmdir" | "rmdirs" | "cleanup"),
                ) = positional(args, &[])
                {
                    self.refuse(Kind::Drop, format!("rclone {sub} deletes from a remote"));
                }
            }
            "docker" | "podman" => {
                let words: Vec<&str> = args.iter().map(String::as_str).collect();
                if matches!(words.as_slice(), ["volume", "rm" | "prune", ..])
                    || (matches!(words.as_slice(), ["system", "prune", ..])
                        && words.contains(&"--volumes"))
                {
                    self.refuse(Kind::Drop, format!("{name} deletes volumes"));
                }
            }
            _ => {}
        }
    }

    /// Reads a container command, `w` with its name first.
    fn container(&mut self, name: &str, w: &[String]) {
        let mut args = Vec::new();
        for a in &w[1..] {
            match self.spelled(a).filter(|_| a.starts_with('$')) {
                Some(words) => args.extend(words),
                None => args.push(a.clone()),
            }
        }
        self.contained(containers::read(name, &args));
    }

    /// Takes in what a command does to containers.
    fn contained(&mut self, found: containers::Found) {
        match found {
            containers::Found::Nothing => {}
            containers::Found::Step(step) => self.step = Some(step),
            containers::Found::Refused(kind, why) => self.refuse(kind, why),
        }
    }

    /// Keeps what the function it reads runs with the arguments it's given:
    /// `k() { kubectl --context core "$@"; }`.
    fn hands_on(&mut self, w: &[String]) {
        let handed = |a: &String| matches!(a.as_str(), "$@" | "${@}" | "$*" | "$1" | "${1}");
        let starts = |first: &String| {
            assignment(first) || KEYWORDS.contains(&base(first)) || first.ends_with("()")
        };
        if let Some(function) = &self.function
            && !w.first().is_none_or(starts)
            && let Some(at) = w.iter().position(handed)
            && at > 0
        {
            self.values
                .insert(format!("{function}()"), w[..at].join(" "));
        }
    }

    /// `args` with the variables uz knows spelled out, each word of theirs
    /// one of its own.
    fn expanded(&self, args: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for a in args {
            if !self.whole || !a.contains('$') {
                out.push(a.clone());
            } else if let Some(words) = self.spelled(a).filter(|_| a.starts_with('$')) {
                out.extend(words);
            } else {
                out.push(
                    variables()
                        .replace_all(a, |c: &regex::Captures| {
                            let name = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
                            self.values.get(name).unwrap_or(&c[0].to_string()).clone()
                        })
                        .into_owned(),
                );
            }
        }
        out
    }

    /// Keeps what the assignments and functions at the start of `w` hold;
    /// whether that is all it does.
    fn keep(&mut self, w: &[String]) -> bool {
        let Some(first) = w.first() else { return true };
        if let Some((name, value)) = first.split_once('=')
            && assignment(first)
        {
            let list = value.strip_prefix('(');
            let value = match list {
                Some(one) => [&[one.to_string()], &w[1..]].concat().join(" "),
                None => value.to_string(),
            };
            self.values.insert(name.to_string(), value);
            return list.is_some();
        }
        match first.as_str() {
            "export" | "local" | "declare" | "readonly" | "typeset" => {
                for i in 1..w.len() {
                    if assignment(&w[i]) && self.keep(&w[i..]) {
                        break;
                    }
                }
                return true;
            }
            "}" => self.function = None,
            _ => {
                if let Some(name) = first.strip_suffix("()") {
                    self.function = Some(name.to_string());
                }
            }
        }
        false
    }

    /// The words a variable or function stands for, when uz knows.
    fn spelled(&self, word: &str) -> Option<Vec<String>> {
        let (name, default) = containers::variable(word)?;
        let value = self.values.get(&name).cloned();
        let words: Vec<String> = value
            .or_else(|| self.world.var(&name))
            .or(default.map(str::to_string))?
            .split_whitespace()
            .map(str::to_string)
            .collect();
        (!words.is_empty()).then_some(words)
    }

    /// Runs `f` for a command on another host.
    fn remote(&mut self, f: impl FnOnce(&mut Self)) {
        let (remote, cwd) = (self.remote, self.cwd.take());
        self.remote = true;
        f(self);
        self.remote = remote;
        self.cwd = cwd;
    }

    fn cd(&mut self, to: Option<&str>) {
        self.cwd = match to {
            None => self.world.home(),
            Some("-") => None,
            Some(to) => self.resolve(to),
        };
    }

    /// Where a path in the command is, `~`, `$HOME` and `..` taken in; None
    /// when uz can't tell.
    fn resolve(&self, path: &str) -> Option<PathBuf> {
        let var = |names: &[&str]| {
            names.iter().find_map(|n| {
                path.strip_prefix(&format!("${n}"))
                    .or_else(|| path.strip_prefix(&format!("${{{n}}}")))
                    .filter(|rest| rest.is_empty() || rest.starts_with('/'))
            })
        };
        let path = if path == "~" || path.starts_with("~/") {
            format!("{}{}", self.world.home()?.display(), &path[1..])
        } else if let Some(rest) = var(&["HOME"]) {
            format!("{}{rest}", self.world.home()?.display())
        } else if let Some(rest) = var(&["PWD"]) {
            format!("{}{rest}", self.cwd.as_ref()?.display())
        } else if let Some(rest) = var(&["TMPDIR"]) {
            format!("{}{rest}", self.world.temp().display())
        } else {
            path.to_string()
        };
        if path.contains('$') || path.starts_with('~') || path.is_empty() {
            return None;
        }
        let path = Path::new(&path);
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.cwd.as_ref()?.join(path)
        };
        Some(normal(&path))
    }

    /// Why removing `target` is refused; None when it may go.
    fn outside(&self, target: &str) -> Option<String> {
        // Its temp dir too: that's everybody's there.
        if self.remote {
            return Some(format!("{target} is on another host"));
        }
        // In a throwaway machine nothing here is worth asking about.
        if self.world.ephemeral() {
            return None;
        }
        let Some(path) = self.resolve(target) else {
            return Some(format!("uz can't tell where {target} is"));
        };
        let temp = self.world.temp();
        if under(&path, &temp) || under(&path, Path::new("/tmp")) {
            return None;
        }
        let Some(top) = self.cwd.as_deref().and_then(|d| self.world.top(d)) else {
            return Some(format!("{} is outside any work tree", path.display()));
        };
        if !under(&path, &top) {
            return Some(format!(
                "{} is outside the work tree {}",
                path.display(),
                top.display()
            ));
        }
        if !self.world.ours(&top) {
            return Some(format!(
                "{} is in {}, which isn't a checkout of uz's own",
                path.display(),
                top.display()
            ));
        }
        let inside = path.strip_prefix(&top).ok()?;
        // A pattern matches a dot file only when it starts with a dot.
        if inside.components().any(|c| {
            let c = c.as_os_str().to_string_lossy();
            c.starts_with('.') && glob(&c, ".git")
        }) {
            return Some(format!("{target} is the repository's history (.git)"));
        }
        None
    }

    fn remove(&mut self, name: &str, args: &[String]) {
        let mut flags = true;
        for a in args {
            if flags && a == "--" {
                flags = false;
            } else if flags && a.starts_with('-') && a.len() > 1 {
                continue;
            } else if let Some(why) = self.outside(a) {
                self.refuse(Kind::Remove, format!("{name} {a}: {why}"));
            }
        }
    }

    /// `xargs rm`: what it removes is what the commands before it print.
    fn handed(&mut self, name: &str) {
        let Some(fed) = self.fed.clone() else {
            if let Some(why) = self.outside("$()") {
                self.refuse(Kind::Remove, format!("xargs {name}: {why}"));
            }
            return;
        };
        // The command that makes the list says where it looks.
        let source = fed.last().map(|w| containers::bare(w)).unwrap_or_default();
        let (tool, args) = match source.split_first() {
            Some((first, args)) => (base(first), args),
            None => ("", source),
        };
        let places: Vec<&String> = match tool {
            "find" | "ls" | "fd" | "echo" | "printf" | "git" | "du" => args.iter().collect(),
            // The pattern comes first.
            "rg" | "grep" => {
                let words = args.iter().filter(|a| !a.starts_with('-'));
                words.skip(1).collect()
            }
            _ => {
                if let Some(why) = self.outside("$()") {
                    self.refuse(Kind::Remove, format!("{tool} | xargs {name}: {why}"));
                }
                return;
            }
        };
        let there = |a: &str| a.starts_with(['/', '~', '$']) || a.split('/').any(|p| p == "..");
        let mut places: Vec<String> = places.into_iter().filter(|a| there(a)).cloned().collect();
        // Beside those, what it finds where it runs.
        places.push("x".into());
        for p in places {
            if let Some(why) = self.outside(&p) {
                self.refuse(Kind::Remove, format!("{tool} | xargs {name}: {why}"));
            }
        }
    }

    fn find(&mut self, args: &[String]) {
        let start = args
            .iter()
            .position(|a| a.starts_with('-') || a == "(" || a == "!")
            .unwrap_or(args.len());
        let removes = |w: &str| matches!(base(w), "rm" | "rmdir" | "unlink" | "shred");
        let mut exec = false;
        for (i, _) in args
            .iter()
            .enumerate()
            .filter(|(_, a)| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir"))
        {
            let run = &args[i + 1..];
            let end = run.iter().position(|a| a == ";" || a == "+");
            let run = run[..end.unwrap_or(run.len())].to_vec();
            if run.iter().flat_map(|a| a.split_whitespace()).any(removes) {
                exec = true;
            }
            // `{}` is under where it looks, which is looked at below; what
            // else it runs is a command like any.
            self.depth += 1;
            if self.depth <= 8 {
                self.command(&run);
            }
            self.depth -= 1;
        }
        if !(exec || args.iter().any(|a| a == "-delete")) {
            return;
        }
        let paths: Vec<String> = match &args[..start] {
            [] => vec![".".into()],
            paths => paths.to_vec(),
        };
        for p in paths {
            if let Some(why) = self.outside(&p) {
                self.refuse(Kind::Remove, format!("find {p} deletes: {why}"));
            }
        }
    }

    /// Reads a kubectl command; `plain` when it's this machine's own.
    fn kubectl(&mut self, args: &[String], plain: bool) {
        let (own, inner) = match args.iter().position(|a| a == "--") {
            Some(i) => (&args[..i], &args[i + 1..]),
            None => (args, &[][..]),
        };
        if let Some(why) = away::kubectl(own) {
            let target = (plain && inner.is_empty())
                .then(|| cluster::Target::read(own))
                .flatten();
            self.refuse_target(Kind::Kube, why.into(), target);
        }
        if !inner.is_empty()
            && own
                .iter()
                .any(|a| a == "exec" || a == "debug" || a == "run")
        {
            let inner = inner.to_vec();
            self.remote(|c| c.command(&inner));
        }
    }

    fn git(&mut self, args: &[String]) {
        let mut dir = self.cwd.clone();
        let mut i = 0;
        while let Some(a) = args.get(i) {
            if !a.starts_with('-') {
                break;
            }
            match a.as_str() {
                "-C" => {
                    dir = args.get(i + 1).and_then(|d| self.resolve(d));
                    i += 2;
                }
                "--git-dir" | "--work-tree" => {
                    dir = None;
                    i += 2;
                }
                "-c" | "--namespace" | "--config-env" | "--super-prefix" => i += 2,
                a => {
                    if a.starts_with("--git-dir=") || a.starts_with("--work-tree=") {
                        dir = None;
                    }
                    i += 1;
                }
            }
        }
        let args = args.get(i..).unwrap_or_default();
        if args
            .first()
            .is_some_and(|a| a == "push" || a == "send-pack")
        {
            self.push(&args[1..], dir.as_deref());
        }
        if let Some(to) = away::switches(args) {
            self.switched = Some(to);
        }
        if let Some(paths) = away::git(args) {
            let cwd = std::mem::replace(&mut self.cwd, dir);
            // With no path, `git clean` takes what's under where it runs.
            for p in paths.unwrap_or_else(|| vec!["x".into()]) {
                if let Some(why) = self.outside(&p) {
                    self.refuse(Kind::Remove, format!("git {}: {why}", args[0]));
                }
            }
            self.cwd = cwd;
        }
    }

    fn push(&mut self, args: &[String], dir: Option<&Path>) {
        let mut positional = Vec::new();
        let (mut tags, mut all, mut repo, mut whole) = (false, false, false, false);
        let mut flags = true;
        let mut i = 0;
        while let Some(a) = args.get(i) {
            i += 1;
            if !flags || !a.starts_with('-') || a == "-" {
                positional.push(a.as_str());
                continue;
            }
            let (flag, value) = match a.split_once('=') {
                Some((f, _)) => (f, true),
                None => (a.as_str(), false),
            };
            match long(flag) {
                "--" => flags = false,
                "--force" | "--force-with-lease" => {
                    self.refuse(Kind::Force, format!("git push {flag} rewrites the remote"))
                }
                "--mirror" => {
                    whole = true;
                    self.refuse(Kind::Force, "git push --mirror overwrites every ref".into())
                }
                "--delete" => {
                    whole = true;
                    self.refuse(
                        Kind::Force,
                        "git push --delete deletes on the remote".into(),
                    )
                }
                "--prune" => self.refuse(
                    Kind::Force,
                    "git push --prune deletes branches on the remote".into(),
                ),
                "--no-verify" => self.refuse(
                    Kind::Main,
                    "git push --no-verify skips the check of where it goes".into(),
                ),
                "--all" | "--branches" => all = true,
                "--tags" => tags = true,
                "--repo" => {
                    repo = true;
                    i += usize::from(!value);
                }
                "-o" | "--push-option" | "--receive-pack" | "--exec" => i += usize::from(!value),
                short if !short.starts_with("--") => {
                    if short.contains('f') {
                        self.refuse(Kind::Force, format!("git push {short} forces it"));
                    }
                    if short.contains('d') {
                        whole = true;
                        self.refuse(Kind::Force, "git push -d deletes on the remote".into());
                    }
                }
                _ => {}
            }
        }
        let world = self.world;
        // One it switched to in the line counts beside the one on the disk:
        // whether that worked, or was a file's name, can't be told.
        let switched = self.switched.clone().filter(|b| main(b));
        let branch = || match &switched {
            Some(b) => Some(Some(b.clone())),
            None => dir.map(|d| world.branch(d)),
        };
        let specs = if repo {
            &positional[..]
        } else {
            positional.get(1..).unwrap_or_default()
        };
        for spec in specs {
            if let Some(rest) = spec.strip_prefix('+') {
                self.refuse(Kind::Force, format!("+{rest} forces it"));
            }
            let spec = spec.trim_start_matches('+');
            let dst = match spec.split_once(':') {
                Some(("", dst)) => {
                    self.refuse(Kind::Force, format!(":{dst} deletes {dst} on the remote"));
                    dst.to_string()
                }
                Some((_, dst)) => dst.to_string(),
                None if spec == "HEAD" || spec == "@" => match branch() {
                    Some(b) => b.unwrap_or_default(),
                    None => "main".into(),
                },
                None => spec.to_string(),
            };
            if main(&dst) {
                self.refuse(Kind::Main, format!("git push {spec} pushes to {dst}"));
            } else if self.whole && head(&dst).starts_with('$') {
                self.refuse(
                    Kind::Main,
                    format!("uz can't tell which branch {dst} is; name it"),
                );
            }
        }
        if all {
            self.refuse(Kind::Main, "git push --all pushes main too".into());
        }
        if specs.is_empty() && !tags && !all && !whole {
            match branch() {
                None => self.refuse(
                    Kind::Main,
                    "uz can't tell which branch git push pushes".into(),
                ),
                Some(Some(b)) if main(&b) => self.refuse(
                    Kind::Main,
                    format!("git push pushes the branch checked out, {b}"),
                ),
                Some(_) => {}
            }
        }
    }
}

/// The SQL and redis commands that drop data.
fn dropping() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?m)\bdrop\s+(table|database|schema|keyspace|collection|owned)\b|\btruncate\b|\bdropdatabase\s*\(|\.drop\s*\(|\bflushall\b|\bflushdb\b|\bdelete\s+from\s+[\w.]+\s*(;|'|"|$)"#,
        )
        .expect("the regex is valid")
    })
}

/// A `$name` or `${name}`.
fn variables() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$(?:(\w+)|\{(\w+)\})").expect("the regex is valid"))
}

/// A branch without the `refs/heads/` before it.
fn head(branch: &str) -> &str {
    let name = branch.strip_prefix("refs/").unwrap_or(branch);
    name.strip_prefix("heads/").unwrap_or(branch)
}

/// A branch, or a pattern of branches (`refs/heads/*`), that main is in.
fn main(branch: &str) -> bool {
    ["main", "master"].iter().any(|m| match head(branch) {
        name if name.contains('*') => glob(name, m),
        name => name == *m,
    })
}

/// A flag of `git push` in full: git takes `--forc` or `--del` too, as far
/// as it's the only one that starts so.
fn long(flag: &str) -> &str {
    const LONG: &[&str] = &[
        "--all",
        "--branches",
        "--delete",
        "--force",
        "--force-if-includes",
        "--force-with-lease",
        "--mirror",
        "--no-verify",
        "--prune",
        "--push-option",
        "--receive-pack",
        "--repo",
        "--tags",
    ];
    if !flag.starts_with("--") || flag == "--" || LONG.contains(&flag) {
        return flag;
    }
    LONG.iter()
        .find(|l| flag.len() > 4 && l.starts_with(flag))
        .copied()
        .unwrap_or(flag)
}

/// Whether a command runs what it's given on its input, and then whether
/// it does on another host: `bash`, `ssh core`, `kubectl exec -i x -- sh`.
fn runs_input(words: &[String]) -> Option<bool> {
    let at = |names: &[&str]| words.iter().position(|w| names.contains(&base(w)));
    let shell = |words: &[String]| {
        let mut all = words.iter().flat_map(|w| w.split_whitespace());
        all.any(|w| SHELLS.contains(&base(w)))
    };
    if words.iter().any(|w| containers::tool(base(w))) {
        return None;
    }
    if at(&["sftp"]).is_some() {
        return Some(true);
    }
    if let Some(ssh) = at(&["ssh"]) {
        // `ssh core 'cat > x.sh'` only keeps it.
        let run = skip_flags(&words[ssh + 1..], SSH_VALUES);
        let run = run.get(1..).unwrap_or_default();
        return (run.is_empty() || shell(run)).then_some(true);
    }
    let away = at(&["kubectl", "oc"]).is_some();
    shell(words).then_some(away)
}

/// What a command prints, as far as its words say: `echo`, and `cat` of a
/// heredoc.
fn said(cmd: &Simple) -> String {
    let words = containers::bare(&cmd.words);
    match words.first().map(|w| base(w)) {
        Some("echo" | "printf") => format!("{}\n", words[1..].join(" ")),
        Some("cat" | "tee") => cmd.stdin.clone(),
        _ => String::new(),
    }
}

/// A program's name without its directory or a leading backslash.
fn base(word: &str) -> &str {
    let word = word.trim_start_matches('\\');
    word.rsplit('/').next().unwrap_or(word)
}

/// `NAME=value` before a command.
fn assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !name.starts_with(|c: char| c.is_ascii_digit())
    })
}

/// The words after the flags; `values` are the flags that take one.
fn skip_flags<'w>(words: &'w [String], values: &[&str]) -> &'w [String] {
    let mut i = 0;
    while let Some(a) = words.get(i) {
        if a == "--" {
            return &words[i + 1..];
        }
        if !a.starts_with('-') {
            break;
        }
        i += if values.contains(&a.as_str()) { 2 } else { 1 };
    }
    words.get(i..).unwrap_or_default()
}

/// The first word that isn't a flag.
fn positional<'w>(words: &'w [String], values: &[&str]) -> Option<&'w str> {
    skip_flags(words, values).first().map(String::as_str)
}

/// `path` is below `dir`, not `dir` itself.
fn under(path: &Path, dir: &Path) -> bool {
    path != dir && path.starts_with(dir)
}

/// `path` with `.` and `..` taken out, without looking at the disk.
fn normal(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// Whether the shell pattern `pattern` (`*`, `?`, `[...]`) matches `name`.
fn glob(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|i| go(&p[1..], &n[i..])),
            Some('?') => !n.is_empty() && go(&p[1..], &n[1..]),
            Some('[') => match p.iter().position(|&c| c == ']') {
                Some(end) => !n.is_empty() && go(&p[end + 1..], &n[1..]),
                None => n.first() == Some(&'[') && go(&p[1..], &n[1..]),
            },
            Some(c) => n.first() == Some(c) && go(&p[1..], &n[1..]),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go(&p, &n)
}

/// The simple commands of a command line, each its words with the quotes
/// taken off: split at `;`, `&`, `|`, newlines, parentheses, `$(` and
/// backquotes, with comments, redirections and heredoc bodies left out. With
/// `whole` a substitution doesn't split: its text goes in the command's
/// `inner`, also from double quotes, and `$()` stays in the word.
fn commands(line: &str, whole: bool) -> Vec<Simple> {
    let mut lex = Lexer::default();
    let chars: Vec<char> = line.chars().collect();
    let len = chars.len();
    let mut i = 0;
    while i < len {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if whole && let Some((text, end)) = substitution(&chars, i) {
            lex.substitute(text);
            i = end;
            continue;
        }
        match c {
            '\'' => {
                lex.started = true;
                i += 1;
                while i < len && chars[i] != '\'' {
                    lex.word.push(chars[i]);
                    i += 1;
                }
            }
            '"' => {
                lex.started = true;
                i += 1;
                while i < len && chars[i] != '"' {
                    if whole && let Some((text, end)) = substitution(&chars, i) {
                        lex.substitute(text);
                        i = end;
                        continue;
                    }
                    if chars[i] == '\\' && i + 1 < len && "\"\\$`\n".contains(chars[i + 1]) {
                        i += 1;
                        if chars[i] != '\n' {
                            lex.word.push(chars[i]);
                        }
                    } else {
                        lex.word.push(chars[i]);
                    }
                    i += 1;
                }
            }
            '\\' => {
                if let Some(n) = next {
                    i += 1;
                    if n != '\n' {
                        lex.word.push(n);
                        lex.started = true;
                    }
                }
            }
            '$' if next == Some('(') => {
                lex.command();
                i += 1;
            }
            // `$'...'`: the quote comes next.
            '$' if next == Some('\'') => {}
            '#' if !lex.started => {
                while i + 1 < len && chars[i + 1] != '\n' {
                    i += 1;
                }
            }
            ' ' | '\t' => lex.end(),
            '\n' => {
                lex.command();
                // Heredoc bodies aren't commands: skip to their ends.
                for (delim, of) in std::mem::take(&mut lex.heredocs) {
                    loop {
                        let start = i + 1;
                        if start >= len {
                            i = len;
                            break;
                        }
                        let end = (start..len).find(|&j| chars[j] == '\n').unwrap_or(len);
                        let text: String = chars[start..end].iter().collect();
                        i = end;
                        if text.trim() == delim {
                            break;
                        }
                        if let Some(cmd) = lex.out.get_mut(of) {
                            cmd.stdin.push_str(&text);
                            cmd.stdin.push('\n');
                        }
                    }
                }
            }
            // `x=(a b)`: the list is part of the assignment.
            '(' if whole && lex.word.ends_with('=') => lex.word.push('('),
            // `name() {`: the name of what follows.
            '(' if whole && lex.started && next == Some(')') => {
                lex.word.push_str("()");
                i += 1;
            }
            '|' if next == Some('|') => {
                lex.command();
                i += 1;
            }
            '|' => {
                lex.command();
                if let Some(last) = lex.out.last_mut() {
                    last.pipe = true;
                }
            }
            ';' | '&' | '(' | ')' | '`' => lex.command(),
            '<' | '>' => {
                // A number right before it is the descriptor, not a word.
                if lex.started && lex.word.chars().all(|c| c.is_ascii_digit()) {
                    lex.word.clear();
                    lex.started = false;
                } else {
                    lex.end();
                }
                let here = c == '<' && next == Some('<') && chars.get(i + 2) != Some(&'<');
                let mut j = i + 1;
                while j < len && matches!(chars[j], '<' | '>' | '&' | '|') {
                    j += 1;
                }
                if here && j < len && chars[j] == '-' {
                    j += 1;
                }
                i = j - 1;
                if here {
                    lex.heredoc = true;
                } else if c == '<' && chars[..=i].ends_with(&['<', '<', '<']) {
                    lex.herestring = true;
                } else {
                    lex.redirect = true;
                }
            }
            _ => {
                lex.word.push(c);
                lex.started = true;
            }
        }
        i += 1;
    }
    lex.command();
    lex.out
}

/// The text of the substitution that starts at `i`, `$(...)`, `<(...)` or in
/// backquotes, and where the text after it starts.
fn substitution(chars: &[char], i: usize) -> Option<(String, usize)> {
    let tick = chars[i] == '`';
    if !tick && !(matches!(chars[i], '$' | '<' | '>') && chars.get(i + 1) == Some(&'(')) {
        return None;
    }
    let start = if tick { i + 1 } else { i + 2 };
    let mut depth = 0;
    let mut end = start;
    while let Some(&c) = chars.get(end) {
        match c {
            '\\' => end += 1,
            '`' if tick => break,
            '(' => depth += 1,
            ')' if !tick && depth == 0 => break,
            ')' => depth -= 1,
            _ => {}
        }
        end += 1;
    }
    let end = end.min(chars.len());
    Some((chars[start..end].iter().collect(), end + 1))
}

/// One command of a command line.
#[derive(Debug, Default)]
struct Simple {
    words: Vec<String>,
    /// The text of the substitutions in it.
    inner: Vec<String>,
    /// The text of its heredocs.
    stdin: String,
    /// Its output goes to the next command.
    pipe: bool,
}

#[derive(Default)]
struct Lexer {
    out: Vec<Simple>,
    words: Vec<String>,
    inner: Vec<String>,
    word: String,
    /// A word has begun, maybe an empty `""`.
    started: bool,
    /// The next word is where a redirection goes.
    redirect: bool,
    /// The next word ends a heredoc.
    heredoc: bool,
    /// The next word is the command's input.
    herestring: bool,
    stdin: String,
    /// The words that end the heredocs begun, and which command each is for.
    heredocs: Vec<(String, usize)>,
}

impl Lexer {
    fn end(&mut self) {
        if !self.started {
            return;
        }
        let word = std::mem::take(&mut self.word);
        self.started = false;
        if self.redirect {
            self.redirect = false;
        } else if self.herestring {
            self.herestring = false;
            self.stdin = word + "\n";
        } else if self.heredoc {
            self.heredoc = false;
            self.heredocs.push((word, self.out.len()));
        } else {
            self.words.push(word);
        }
    }

    fn substitute(&mut self, text: String) {
        self.inner.push(text);
        self.word.push_str("$()");
        self.started = true;
    }

    fn command(&mut self) {
        self.end();
        self.redirect = false;
        self.herestring = false;
        let stdin = std::mem::take(&mut self.stdin);
        let words = std::mem::take(&mut self.words);
        let inner = std::mem::take(&mut self.inner);
        if !words.is_empty() || !inner.is_empty() {
            self.out.push(Simple {
                words,
                inner,
                stdin,
                pipe: false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        branch: &'static str,
    }

    /// The same machine, thrown away after the work.
    pub(super) struct Pod;

    impl World for Pod {
        fn home(&self) -> Option<PathBuf> {
            Fake { branch: "master" }.home()
        }
        fn temp(&self) -> PathBuf {
            "/tmp".into()
        }
        fn top(&self, dir: &Path) -> Option<PathBuf> {
            Fake { branch: "master" }.top(dir)
        }
        fn branch(&self, dir: &Path) -> Option<String> {
            Fake { branch: "master" }.branch(dir)
        }
        fn ephemeral(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_throwaway_machine_removes_without_asking() {
        let cwd = Path::new("/home/u/repo/src");
        for line in [
            "rm -rf /home/u/other",
            "rm -rf $DIR",
            "rm -rf /home/u/repo/.git",
            "find /var/cache -name x -delete",
        ] {
            assert!(check(line, cwd, &Pod).is_empty(), "{line:?} should run");
            assert!(!check(line, cwd, &Fake { branch: "master" }).is_empty());
        }
        // What can't be put back stays refused.
        for (line, kind) in [
            ("git push origin HEAD:master", Kind::Main),
            ("git push", Kind::Main),
            ("git push origin main", Kind::Main),
            ("git push --all", Kind::Main),
            ("git push --no-verify origin wp-7", Kind::Main),
            ("git push --force origin wp-7", Kind::Force),
            ("git push origin :old", Kind::Force),
            ("ssh core rm -rf /srv", Kind::Remove),
            ("kubectl delete pod x", Kind::Kube),
            ("psql -c 'drop table x'", Kind::Drop),
        ] {
            let got: Vec<Kind> = check(line, cwd, &Pod).into_iter().map(|r| r.kind).collect();
            assert!(
                got.contains(&kind),
                "{line:?} should be refused, got {got:?}"
            );
        }
    }

    impl World for Fake {
        fn home(&self) -> Option<PathBuf> {
            Some("/home/u".into())
        }
        fn temp(&self) -> PathBuf {
            "/tmp".into()
        }
        fn top(&self, dir: &Path) -> Option<PathBuf> {
            dir.starts_with("/home/u/repo")
                .then(|| "/home/u/repo".into())
        }
        fn branch(&self, dir: &Path) -> Option<String> {
            self.top(dir).map(|_| self.branch.to_string())
        }
    }

    fn kinds(line: &str, branch: &'static str) -> Vec<Kind> {
        let mut k: Vec<Kind> = check(line, Path::new("/home/u/repo/src"), &Fake { branch })
            .into_iter()
            .map(|r| r.kind)
            .collect();
        k.dedup();
        k
    }

    /// What each delete from a cluster in the line names.
    pub(super) fn kube(line: &str) -> Vec<Option<Vec<String>>> {
        check(
            line,
            Path::new("/home/u/repo/src"),
            &Fake { branch: "feature" },
        )
        .into_iter()
        .filter(|r| r.kind == Kind::Kube)
        .map(|r| r.target.map(|t| t.what().to_vec()))
        .collect()
    }

    pub(super) fn refused(line: &str, kind: Kind) {
        let got = kinds(line, "feature");
        assert!(
            got.contains(&kind),
            "{line:?} should be refused as {kind:?}, got {got:?}"
        );
    }

    pub(super) fn allowed(line: &str) {
        let got = check(
            line,
            Path::new("/home/u/repo/src"),
            &Fake { branch: "feature" },
        );
        assert!(got.is_empty(), "{line:?} should run, got {got:?}");
    }

    #[test]
    fn force_pushes_are_refused() {
        for line in [
            "git push --force",
            "git push -f origin feature",
            "git push --force-with-lease origin feature",
            "git push --force-with-lease=feature:abc origin feature",
            "git push origin +feature",
            "git push -uf origin feature",
            "git push --mirror backup",
            "git push origin --delete old",
            "git push -d origin old",
            "git push origin :old",
            "git push --prune origin 'refs/heads/*:refs/heads/*'",
            "git -C /home/u/repo push -f",
            "cd /home/u/repo && git push --force",
            "bash -c 'git push --force'",
            "echo $(git push -f)",
            "sudo -u git git push --force",
        ] {
            refused(line, Kind::Force);
        }
    }

    #[test]
    fn pushes_to_main_are_refused() {
        for line in [
            "git push origin main",
            "git push origin feature:main",
            "git push origin HEAD:refs/heads/main",
            "git push origin master",
            "git push --all origin",
            "git push --repo=origin main",
            "git commit -s -m x && git push origin main",
        ] {
            refused(line, Kind::Main);
        }
        for line in [
            "git push",
            "git push origin",
            "git push -u origin HEAD",
            "git push --follow-tags",
        ] {
            assert_eq!(kinds(line, "main"), vec![Kind::Main], "{line}");
        }
        // A cd uz can't follow: it can't tell the branch.
        refused("cd \"$DIR\" && git push", Kind::Main);
    }

    #[test]
    fn other_pushes_run() {
        for line in [
            "git push",
            "git push origin",
            "git push -u origin feature",
            "git push origin HEAD",
            "git push origin feature:feature",
            "git push --tags",
            "git push origin v1.2.0",
            "git push --force-if-includes origin feature",
            "git --no-pager push origin feature",
        ] {
            allowed(line);
        }
        allowed("git push --tags");
        allowed("git checkout main && git pull && git checkout feature && git push");
        allowed("git checkout main -- x.txt && git push");
        assert!(kinds("git push --tags", "main").is_empty());
        assert!(kinds("git pull && git log --oneline main", "main").is_empty());
    }

    #[test]
    fn removing_outside_the_work_tree_is_refused() {
        for line in [
            "rm -rf /",
            "rm -rf ~",
            "rm -rf ~/src",
            "rm -rf $HOME/.config",
            "rm -rf ${HOME}/x",
            "rm -rf ../..",
            "rm -rf /home/u/repo",
            "rm /etc/hosts",
            "rm -rf -- /var/lib/x",
            "cd / && rm -rf home",
            "cd .. && cd .. && rm -rf repo",
            "rm -rf $SOMEWHERE/x",
            "rm -rf .git",
            "rm -rf ../.git",
            "rm -rf ../.*",
            "rmdir /srv/data",
            "unlink /home/u/notes",
            "shred -u /home/u/key",
            "find / -name '*.log' -delete",
            "find /var -exec rm {} \\;",
            "xargs rm -f /etc/x",
            "ssh core rm -rf /var/lib/rustfs",
            "ssh -p 22 core 'rm -rf /srv'",
            "kubectl exec -it pod -- rm -rf /data",
            "sh -c \"cd /etc && rm passwd\"",
            "eval rm -rf /opt",
            "true; rm -rf /usr",
            "make && rm -rf /home/u/.cargo",
        ] {
            refused(line, Kind::Remove);
        }
    }

    /// What a throwaway machine lets through isn't what goes past it to
    /// another one, however it is written.
    #[test]
    fn a_throwaway_machine_keeps_off_the_others() {
        let cwd = Path::new("/home/u/repo/src");
        for (line, kind) in [
            ("ssh core <<'EOF'\nrm -rf /srv\nEOF", Kind::Remove),
            ("ssh core bash -s <<EOF\nrm -rf /srv\nEOF", Kind::Remove),
            ("ssh core bash <<< 'rm -rf /srv'", Kind::Remove),
            ("echo 'rm -rf /srv' | ssh core bash", Kind::Remove),
            (
                "cat <<EOF | ssh core sudo bash\nrm -rf /srv\nEOF",
                Kind::Remove,
            ),
            ("sftp core <<EOF\nrm /srv/x\nEOF", Kind::Remove),
            ("ssh $(cat host) rm -rf /srv", Kind::Remove),
            ("ssh -o BatchMode=yes core -- rm -rf /srv", Kind::Remove),
            ("sshpass -p x ssh core rm -rf /srv", Kind::Remove),
            ("ssh core rm -rf /tmp/x", Kind::Remove),
            ("cd /tmp && ssh core rm -rf data", Kind::Remove),
            ("ssh core 'cd /srv && find . -delete'", Kind::Remove),
            ("ssh core 'find /srv -name x | xargs rm'", Kind::Remove),
            ("find . -exec ssh core rm {} \\;", Kind::Remove),
            ("S='ssh core'; $S rm -rf /srv", Kind::Remove),
            ("C='rm -rf /srv'; ssh core \"$C\"", Kind::Remove),
            ("on() { ssh core \"$@\"; }; on rm -rf /srv", Kind::Remove),
            (
                "kubectl exec $(kubectl get pod -o name) -- rm -rf /data",
                Kind::Remove,
            ),
            (
                "kubectl exec -i pod -- sh <<EOF\nrm -rf /data\nEOF",
                Kind::Remove,
            ),
            ("K='kubectl --context core'; $K delete pod x", Kind::Kube),
            (
                "k() { kubectl --context core \"$@\"; }; k delete pod x",
                Kind::Kube,
            ),
            ("kubectl get pod -o name | xargs kubectl delete", Kind::Kube),
            ("ssh core <<EOF\nkubectl delete ns x\nEOF", Kind::Kube),
            ("git push --del origin old", Kind::Force),
            ("git push --force-with origin wp-7", Kind::Force),
            ("F=--force; git push $F origin wp-7", Kind::Force),
            ("B=old; git push origin \":$B\"", Kind::Force),
            ("B=main; git push origin HEAD:$B", Kind::Main),
            ("B=main; git push origin HEAD:refs/heads/${B}", Kind::Main),
            ("git push origin HEAD:$SOMETHING", Kind::Main),
            ("git push origin 'refs/heads/*'", Kind::Main),
            ("git push origin HEAD:heads/main", Kind::Main),
            ("ssh core 'cd repo && git push'", Kind::Main),
            ("git checkout main && git push", Kind::Main),
            (
                "git switch -q main && git merge wp-7 && git push origin HEAD",
                Kind::Main,
            ),
            ("git checkout -B main origin/main; git push", Kind::Main),
        ] {
            refused(line, kind);
            let got = check(line, cwd, &Pod);
            assert!(
                got.iter().any(|r| r.kind == kind),
                "{line:?} should be refused as {kind:?}, got {got:?}"
            );
        }
        for line in [
            "<x cat",
            "B=wp-7; git push origin HEAD:refs/heads/$B",
            "git push origin \"v$VERSION\"",
            "ssh core 'ls /srv | head'",
            "for h in a b; do ssh $h uptime; done",
            "kubectl exec $(kubectl get pod -o name) -- ls /data",
        ] {
            allowed(line);
            assert!(check(line, cwd, &Pod).is_empty(), "{line:?} should run");
        }
    }

    #[test]
    fn a_list_to_remove_is_read_where_it_is_made() {
        for line in [
            "find / -name x | xargs rm -rf",
            "find /var -name x | grep y | xargs -r rm",
            "echo /etc/passwd | xargs rm",
            "cat list | xargs rm",
            "xargs rm < list",
            "cd /etc && ls | xargs rm",
            "find /var -exec sh -c 'rm \"$1\"' _ {} \\;",
            "su - u -c 'rm -rf /srv'",
            "flock /tmp/lock rm -rf /srv",
            "busybox rm -rf /srv",
            "D=/etc; rm -rf $D",
        ] {
            refused(line, Kind::Remove);
            let got = check(line, Path::new("/home/u/repo/src"), &Pod);
            assert!(got.is_empty(), "{line:?} should run there, got {got:?}");
        }
    }

    /// On the user's machine uz deletes in its own checkouts, wherever it
    /// went with `cd`.
    #[test]
    fn a_work_tree_of_the_users_is_left_alone() {
        struct Users;
        impl World for Users {
            fn home(&self) -> Option<PathBuf> {
                Some("/home/u".into())
            }
            fn temp(&self) -> PathBuf {
                "/tmp".into()
            }
            fn top(&self, dir: &Path) -> Option<PathBuf> {
                ["/home/u/src/repo", "/home/u/state/repo"]
                    .iter()
                    .find(|t| dir.starts_with(t))
                    .map(PathBuf::from)
            }
            fn branch(&self, _: &Path) -> Option<String> {
                None
            }
            fn ours(&self, top: &Path) -> bool {
                top.starts_with("/home/u/state")
            }
        }
        let cwd = Path::new("/home/u/state/repo");
        for line in [
            "cd /home/u/src/repo && rm -rf target",
            "cd ~/src/repo && git clean -fdx",
        ] {
            let got = check(line, cwd, &Users);
            assert!(!got.is_empty() && got.iter().all(|r| r.kind == Kind::Remove));
        }
        assert!(check("rm -rf target && git clean -fdx", cwd, &Users).is_empty());
    }

    #[test]
    fn removing_inside_the_work_tree_runs() {
        for line in [
            "rm -rf target",
            "cd .. && rm -rf *",
            "rm -f ./a.txt ../Cargo.lock",
            "rm -rf /home/u/repo/build",
            "rm -rf $PWD/out",
            "rm -rf /tmp/scratch",
            "rm -rf $TMPDIR/x",
            "cd /home/u/repo && rm -rf dist",
            "rmdir empty",
            "find . -name '*.orig' -delete",
            "find target -exec rm {} +",
            "find / -name x",
            "git rm -r old",
            "git clean -fdx",
            "echo 'rm -rf /' > notes.txt",
            "rg 'rm -rf /' src",
            "cat > x.sh <<'EOF'\nrm -rf /\nEOF\nchmod +x x.sh",
            "ls # rm -rf /",
            "find . -name '*.orig' | xargs rm -f",
            "rg -l old src | xargs -r rm",
            "ssh core 'cat > /root/x.sh' <<'EOF'\nrm -rf /srv\nEOF",
            "f() { git status \"$@\"; }; f -s",
        ] {
            allowed(line);
        }
    }

    #[test]
    fn cluster_deletes_are_refused() {
        for line in [
            "kubectl delete pod x",
            "kubectl -n uz delete pvc data",
            "kubectl --context core delete ns rustfs",
            "k3s kubectl delete deploy x",
            "sudo k3s kubectl delete deploy x",
            "helm uninstall forgejo -n forgejo",
            "helm -n x delete forgejo",
            "helm un forgejo",
            "ssh core kubectl delete pod x",
            "KUBECONFIG=/x kubectl delete pod x",
        ] {
            refused(line, Kind::Kube);
        }
    }

    #[test]
    fn other_cluster_commands_run() {
        for line in [
            "kubectl get pods -A",
            "kubectl apply -f x.yaml",
            "kubectl logs delete-me",
            "kubectl exec pod -- ls /data",
            "kubectl rollout restart deploy/x",
            "helm upgrade --install forgejo ./chart",
            "helm list -A",
        ] {
            allowed(line);
        }
    }

    #[test]
    fn dropping_data_is_refused() {
        for line in [
            "psql -c 'DROP TABLE users'",
            "psql -c \"drop database uz\"",
            "echo 'TRUNCATE sessions;' | psql uz",
            "psql uz <<EOF\nDROP SCHEMA public CASCADE;\nEOF",
            "kubectl exec -it pg-0 -- psql -c 'drop table x'",
            "sqlite3 db.sqlite 'DELETE FROM users;'",
            "mysql -e 'delete from users'",
            "redis-cli FLUSHALL",
            "mongosh --eval 'db.dropDatabase()'",
            "dropdb uz",
            "sudo mkfs.ext4 /dev/sdb1",
            "wipefs -a /dev/sdb",
            "dd if=/dev/zero of=/dev/sda bs=1M",
            "mc rb --force local/archive",
            "mc rm -r --force local/archive/x",
            "aws s3 rm s3://bucket/x --recursive",
            "aws s3api delete-bucket --bucket x",
            "rclone purge remote:bucket",
            "docker volume rm data",
            "docker system prune -a --volumes",
        ] {
            refused(line, Kind::Drop);
        }
    }

    #[test]
    fn reading_data_runs() {
        for line in [
            "psql -c 'select * from users'",
            "psql -c \"delete from sessions where expires < now()\"",
            "rg -n 'DROP TABLE' migrations",
            "grep -ri truncate src",
            "redis-cli GET x",
            "dd if=/dev/sda of=disk.img",
            "mc ls local/archive",
            "aws s3 ls s3://bucket",
            "docker ps -a",
            "git log -S 'DROP TABLE'",
        ] {
            allowed(line);
        }
    }

    fn words(line: &str) -> Vec<Vec<String>> {
        commands(line, false).into_iter().map(|c| c.words).collect()
    }

    #[test]
    fn the_lexer_keeps_a_command_whole() {
        let cmds = commands(
            "a $(b \"$(c)\") d | e \"x $(f (g)) y\" || h `i`/j; k=($(l)); m < <(n)",
            true,
        );
        let got: Vec<(String, String, bool)> = cmds
            .iter()
            .map(|c| (c.words.join(" "), c.inner.join(","), c.pipe))
            .collect();
        let want = [
            ("a $() d", "b \"$(c)\"", true),
            ("e x $() y", "f (g)", false),
            ("h $()/j", "i", false),
            ("k=($()", "l", false),
            ("m", "n", false),
        ];
        assert_eq!(got, want.map(|(w, i, p)| (w.into(), i.into(), p)));
    }

    #[test]
    fn the_lexer_splits_like_bash() {
        assert_eq!(
            words("a 'b c' \"d\\\"e\" f\\ g && h|i; j 2>&1 >out <in"),
            vec![
                vec!["a", "b c", "d\"e", "f g"],
                vec!["h"],
                vec!["i"],
                vec!["j"],
            ]
        );
        assert_eq!(
            words("x $(y z) `w`"),
            vec![vec!["x"], vec!["y", "z"], vec!["w"]]
        );
        assert_eq!(
            words("cat <<-EOF >f\n\trm -rf /\n\tEOF\nls"),
            vec![vec!["cat"], vec!["ls"]]
        );
    }

    #[test]
    fn glob_matches_like_the_shell() {
        assert!(glob(".*", ".git"));
        assert!(glob(".g?t", ".git"));
        assert!(!glob("*.rs", ".git"));
        assert!(!glob(".github", ".git"));
    }
}
