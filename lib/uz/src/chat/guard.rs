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
//! - `rm`, `rmdir`, `unlink`, `shred` and `find -delete` on a path outside
//!   the work tree the command runs in (the temp dir is fine), or on its
//!   `.git`;
//! - `kubectl delete` and `helm uninstall`;
//! - dropping data: `DROP`/`TRUNCATE`/`DELETE FROM` without `WHERE` to a
//!   database client, `dropdb`, redis' `FLUSHALL`, `mkfs`, `wipefs`, `dd` to a
//!   device, deleting buckets and volumes;
//! - resetting the container system or removing all containers at once (see
//!   [`containers`]).
//!
//! The command line is read the way bash would split it: at `;`, `&&`, `|`
//! and newlines, into `$(...)`, `bash -c`, `eval`, `ssh` and `kubectl exec`,
//! past `sudo`, `env` and such, following `cd`. [`drive`](super::drive)
//! turns a refusal into a parked question on the issue.

use regex::Regex;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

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
}

impl Kind {
    pub(super) const ALL: [Kind; 6] = [
        Kind::Force,
        Kind::Main,
        Kind::Remove,
        Kind::Kube,
        Kind::Drop,
        Kind::Containers,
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
        }
    }
}

/// A refused command: its kind and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Refusal {
    pub kind: Kind,
    pub why: String,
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
            step: None,
            found: Vec::new(),
            depth: 0,
        };
        c.line(line);
        c.found
    };
    let mut found = read(false);
    // What is done to the containers takes whole commands to see: which list
    // goes into which removal, and what follows `--root $(mktemp -d)`.
    found.extend(
        read(true)
            .into_iter()
            .filter(|r| r.kind == Kind::Containers),
    );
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
    /// It reads for the containers: `$(...)` stays in the words around it.
    whole: bool,
    /// What the line's variables hold, and its functions that hand their
    /// arguments on (`p() { podman --root x "$@"; }`), for the containers.
    values: HashMap<String, String>,
    /// The function whose body it reads.
    function: Option<String>,
    /// What the last command does with the list of all containers.
    step: Option<containers::Step>,
    found: Vec<Refusal>,
    depth: usize,
}

impl Checker<'_> {
    fn refuse(&mut self, kind: Kind, why: String) {
        let r = Refusal { kind, why };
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
        for cmd in &cmds {
            self.step = None;
            self.command(&cmd.words);
            steps.push(self.step.take());
            let cwd = self.cwd.clone();
            let mut list = false;
            for inner in &cmd.inner {
                list |= self.line(inner);
            }
            given.push(list);
            if containers::shell(&cmd.words) {
                self.line(&cmd.stdin);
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
        // What a `bash -c` or `ssh` around this line does.
        self.step = if flow.prints {
            Some(containers::Step::Lists)
        } else {
            let removes = Some(containers::Step::Removes);
            removes.filter(|_| steps.contains(&removes))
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
        loop {
            let Some(first) = w.first() else { return };
            let name = base(first);
            if self.whole {
                if self.keep(w) {
                    return;
                }
                if first.ends_with("()") && !first.contains('$') {
                    w = &w[1..];
                    continue;
                }
                if self.depth <= 8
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
                "xargs" => {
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
                    let rest = skip_flags(&w[1..], SSH_VALUES);
                    if rest.len() > 1 {
                        self.remote(|c| {
                            c.line(&rest[1..].join(" "));
                        });
                    }
                    return;
                }
                "k3s" | "microk8s" if w.get(1).is_some_and(|a| a == "kubectl" || a == "crictl") => {
                    w = &w[1..]
                }
                "podman" | "buildah" if self.whole && w.get(1).is_some_and(|a| a == "unshare") => {
                    w = skip_flags(&w[2..], &[]);
                    if w.first().is_some_and(|a| base(a) == "rm")
                        && w[1..]
                            .iter()
                            .any(|a| a.contains("/containers") && self.outside(a).is_some())
                    {
                        self.refuse(
                            Kind::Containers,
                            "it removes the storage of every container".into(),
                        );
                    }
                }
                _ => break,
            }
        }
        let Some(first) = w.first() else { return };
        let name = base(first);
        let args = &w[1..];
        if CLIENTS.contains(&name) {
            self.sql = true;
        }
        // A command in a variable uz can't follow may be podman.
        if self.whole && (containers::tool(name) || first.starts_with('$')) {
            self.container(name, w);
        }
        match name {
            "cd" | "pushd" => self.cd(args.first().map(String::as_str)),
            "git" => self.git(args),
            "rm" | "rmdir" | "unlink" | "shred" => self.remove(name, args),
            "find" => self.find(args),
            "kubectl" | "oc" => self.kubectl(args),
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
        let handed = |a: &String| matches!(a.as_str(), "$@" | "${@}" | "$*");
        if let Some(function) = &self.function
            && let Some(at) = w.iter().position(handed)
        {
            self.values
                .insert(format!("{function}()"), w[..at].join(" "));
        }
        let mut args = Vec::new();
        for a in &w[1..] {
            match self.spelled(a).filter(|_| a.starts_with('$')) {
                Some(words) => args.extend(words),
                None => args.push(a.clone()),
            }
        }
        match containers::read(name, &args) {
            containers::Found::Nothing => {}
            containers::Found::Step(step) => self.step = Some(step),
            containers::Found::Refused(why) => self.refuse(Kind::Containers, why),
        }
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
        let value = self.values.get(&name).map(String::as_str);
        let words: Vec<String> = value
            .or(default)?
            .split_whitespace()
            .map(str::to_string)
            .collect();
        (!words.is_empty()).then_some(words)
    }

    /// Runs `f` for a command on another host.
    fn remote(&mut self, f: impl FnOnce(&mut Self)) {
        let (remote, cwd) = (self.remote, self.cwd.clone());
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
        // In a throwaway machine nothing here is worth asking about.
        if self.world.ephemeral() && !self.remote {
            return None;
        }
        let Some(path) = self.resolve(target) else {
            return Some(format!("uz can't tell where {target} is"));
        };
        let temp = self.world.temp();
        if under(&path, &temp) || under(&path, Path::new("/tmp")) {
            return None;
        }
        if self.remote {
            return Some(format!("{target} is on another host"));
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

    fn find(&mut self, args: &[String]) {
        let start = args
            .iter()
            .position(|a| a.starts_with('-') || a == "(" || a == "!")
            .unwrap_or(args.len());
        let exec = args.windows(2).any(|w| {
            matches!(w[0].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                && matches!(base(&w[1]), "rm" | "rmdir" | "unlink" | "shred")
        });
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

    fn kubectl(&mut self, args: &[String]) {
        let (own, inner) = match args.iter().position(|a| a == "--") {
            Some(i) => (&args[..i], &args[i + 1..]),
            None => (args, &[][..]),
        };
        if own.iter().any(|a| a == "delete") {
            self.refuse(
                Kind::Kube,
                "kubectl delete removes it from the cluster".into(),
            );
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
                "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
                | "--super-prefix" => i += 2,
                _ => i += 1,
            }
        }
        if args.get(i).is_some_and(|a| a == "push") {
            self.push(&args[i + 1..], dir.as_deref());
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
            match flag {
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
        let branch = || dir.map(|d| world.branch(d));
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

fn main(branch: &str) -> bool {
    matches!(
        branch.strip_prefix("refs/heads/").unwrap_or(branch),
        "main" | "master"
    )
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
        let words = std::mem::take(&mut self.words);
        let inner = std::mem::take(&mut self.inner);
        if !words.is_empty() || !inner.is_empty() {
            self.out.push(Simple {
                words,
                inner,
                stdin: String::new(),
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
            "ssh core rm -rf /tmp/x",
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
