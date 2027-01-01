// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What takes or stops everybody's containers at once. The machine's
//! containers are shared with the other work on it: a test another
//! uz runs, the user's own.
//!
//! Refused are a reset (`podman system reset`, `podman machine reset`), a
//! removal that names no container (`rm --all`, `prune`), and one fed by a
//! list of all of them (`podman rm $(podman ps -aq)`, `podman ps -aq | xargs
//! podman rm`, a loop over it). A scratch `--root` changes nothing:
//! `podman system reset` can take the user's real storage along with it.
//! Containers named one by one, or picked by name or label, may go.
//!
//! Stopping them all breaks that other work just as badly, so the same goes
//! for `stop`, `kill`, `restart`, `pause` and `checkpoint`, and for what
//! stops them from outside ([`machine`]): `systemctl restart docker`, `pkill
//! conmon`. It is a kind of its own: a yes to stopping them is none to
//! removing them.

use super::{KEYWORDS, Kind, Simple, assignment, base, skip_flags};

/// What a container command does with the list of all containers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// It prints them all.
    Lists,
    /// It removes the ones it is given.
    Removes,
    /// It stops, kills or restarts the ones it is given.
    Stops,
}

/// What uz reads in one container command.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Found {
    Nothing,
    Step(Step),
    /// It is refused as it stands, and why.
    Refused(Kind, String),
}

fn wipes(why: String) -> Found {
    Found::Refused(Kind::Containers, why)
}

fn stops(said: &str) -> Found {
    Found::Refused(
        Kind::Stop,
        format!("{said} stops every container, other work's too; name yours"),
    )
}

/// The global flags that take a value.
const GLOBAL: &[&str] = &[
    "--address",
    "--cdi-spec-dir",
    "--cgroup-manager",
    "--config",
    "--conmon",
    "--connection",
    "--context",
    "--events-backend",
    "--hooks-dir",
    "--host",
    "--identity",
    "--imagestore",
    "--log-level",
    "--module",
    "--namespace",
    "--network-cmd-path",
    "--network-config-dir",
    "--out",
    "--registries-conf",
    "--root",
    "--runroot",
    "--runtime",
    "--runtime-flag",
    "--snapshotter",
    "--ssh",
    "--storage-driver",
    "--storage-opt",
    "--tlscacert",
    "--tlscert",
    "--tlskey",
    "--tmpdir",
    "--url",
    "--volumepath",
    "-H",
    "-a",
    "-c",
    "-l",
    "-n",
];
const CRICTL_GLOBAL: &[&str] = &[
    "--config",
    "--image-endpoint",
    "--runtime-endpoint",
    "--timeout",
    "-c",
    "-i",
    "-r",
    "-t",
];
/// What a filter picks containers by when it picks somebody's own, unlike
/// `status=exited` or `until=24h`.
const OWN: &[&str] = &[
    "ancestor", "id", "label", "name", "network", "pod", "volume",
];

/// The container tools uz reads.
pub(super) fn tool(name: &str) -> bool {
    matches!(
        name,
        "docker" | "podman" | "podman-remote" | "nerdctl" | "buildah" | "crictl"
    )
}

/// The variable `word` is all of (`$x`, `${x[@]}`) and its default (`podman`
/// in `${x:-podman}`), or `x()` for a plain word: the function of that name.
pub(super) fn variable(word: &str) -> Option<(String, Option<&str>)> {
    let ident = |s: &str| {
        s.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(s.len())
    };
    let Some(rest) = word.strip_prefix('$') else {
        return Some((format!("{word}()"), None));
    };
    let Some(inner) = rest.strip_prefix('{') else {
        let plain = !rest.is_empty() && ident(rest) == rest.len();
        return plain.then(|| (rest.to_string(), None));
    };
    let (name, after) = inner.strip_suffix('}')?.split_at(ident(inner));
    let default = after.strip_prefix(':').unwrap_or(after);
    Some((name.to_string(), default.strip_prefix(['-', '='])))
}

/// What `name args` does.
pub(super) fn read(name: &str, args: &[String]) -> Found {
    let global = if name == "crictl" {
        CRICTL_GLOBAL
    } else {
        GLOBAL
    };
    let words = skip_flags(args, global);
    let word = |i: usize| words.get(i).map_or("", String::as_str);
    // `podman container rm` is `podman rm`; a pod is its containers.
    let (group, sub, rest) = match word(0) {
        g @ ("container" | "pod" | "image" | "system" | "machine" | "desktop") => {
            (g, word(1), words.get(2..).unwrap_or_default())
        }
        sub => ("", sub, words.get(1..).unwrap_or_default()),
    };
    if rest.iter().any(|a| a == "--help") {
        return Found::Nothing;
    }
    let said = [name, group, sub]
        .into_iter()
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let all = has(rest, 'a', "--all", &['t']);
    match (group, sub) {
        ("system" | "machine", "reset") => wipes(format!(
            "{said} wipes every container on the machine, other work's too, even with a --root \
             of its own"
        )),
        ("system" | "container" | "pod", "prune") if !picks(rest, false) => wipes(format!(
            "{said} removes every stopped container, other work's too; remove yours by name"
        )),
        ("" | "container" | "pod", "rm" | "remove" | "rmp") => {
            if all || (filters(rest, false).next().is_some() && !picks(rest, false)) {
                wipes(format!(
                    "{said} without names removes every container, other work's too; remove yours \
                     by name"
                ))
            } else {
                Found::Step(Step::Removes)
            }
        }
        ("", "rmi") | ("image", "rm" | "remove") if all && has(rest, 'f', "--force", &[]) => wipes(
            format!("{said} of every image, forced, removes every container that uses one"),
        ),
        (
            "" | "container" | "pod",
            "stop" | "stopp" | "kill" | "restart" | "pause" | "checkpoint",
        ) => {
            let all = has(rest, 'a', "--all", &['c', 'e', 'f', 'P', 's', 't'])
                || (sub == "restart" && has(rest, '\0', "--running", &[]));
            if sub == "checkpoint" && has(rest, 'R', "--leave-running", &['c', 'e', 'P']) {
                Found::Nothing
            } else if all || (filters(rest, true).next().is_some() && !picks(rest, true)) {
                stops(&format!("{said} without names"))
            } else {
                Found::Step(Step::Stops)
            }
        }
        // It stops them to move them to another version or runtime.
        ("system", "migrate") | ("desktop", "stop" | "restart") => stops(&said),
        // The virtual machine they all run in, unless it's one it names.
        ("machine", "stop")
            if rest
                .iter()
                .all(|a| a.starts_with('-') || a == "podman-machine-default") =>
        {
            stops(&said)
        }
        ("", "ps" | "pods" | "containers") | ("container" | "pod", "ls" | "list" | "ps")
            if !narrow(name, rest) =>
        {
            Found::Step(Step::Lists)
        }
        _ => Found::Nothing,
    }
}

/// What keeps containers running: killed by name, it takes them all along.
const KEEPERS: &[&str] = &[
    "conmon",
    "containerd-shim",
    "containerd-shim-runc-v2",
    "docker",
    "dockerd",
    "podman",
];

/// What a command that is no container tool does to all containers: it stops
/// the service or the processes they run under.
pub(super) fn machine(name: &str, args: &[String]) -> Found {
    let plain = || args.iter().filter(|a| !a.starts_with('-'));
    let keeper = || {
        plain().find(|a| {
            let a = a.trim_start_matches('^');
            KEEPERS.contains(&base(a.trim_end_matches(['$', '*', '.'])))
        })
    };
    let all = match name {
        "systemctl" => {
            let values = ["-H", "-M", "-n", "-o", "-p", "-s", "-t", "--signal"];
            let words = skip_flags(args, &values);
            let verb = words.first().map_or("", String::as_str);
            let now = matches!(verb, "disable" | "mask") && has(args, '\0', "--now", &[]);
            let mut units = words.iter().skip(1);
            (now || matches!(verb, "stop" | "restart" | "try-restart" | "kill"))
                .then(|| units.find(|u| holds_all(u, verb == "kill")))
                .flatten()
                .map(|u| format!("systemctl {verb} {u}"))
        }
        "service" | "rc-service" | "snap" => {
            let verb = plain().find(|a| matches!(a.as_str(), "stop" | "restart"));
            let unit = plain().find(|a| *a == "docker");
            verb.zip(unit)
                .map(|(verb, unit)| format!("{name} {unit} {verb}"))
        }
        "pkill" | "killall" => keeper().map(|k| format!("{name} {k}")),
        "k3s-killall.sh" => Some(name.to_string()),
        "pgrep" | "pidof" if keeper().is_some() => return Found::Step(Step::Lists),
        "kill" => return Found::Step(Step::Stops),
        _ => None,
    };
    all.map_or(Found::Nothing, |said| stops(&said))
}

/// Whether all containers stop with a systemd unit; `kill` also reaches
/// those that outlive a stop of theirs.
fn holds_all(unit: &str, kill: bool) -> bool {
    let name = unit
        .trim_end_matches(".service")
        .trim_end_matches(".socket");
    match name {
        "docker" | "podman-restart" | "machine.slice" => true,
        "containerd" | "k3s" | "k3s-agent" => kill,
        // Each container is a scope: `libpod-<id>.scope`.
        _ => name
            .split_once('*')
            .is_some_and(|(start, _)| matches!(start, "docker" | "docker-" | "libpod" | "libpod-")),
    }
}

/// Whether a list leaves containers out by whose they are.
fn narrow(name: &str, args: &[String]) -> bool {
    if name == "crictl" {
        return ["--name", "--label", "--image", "--pod", "--id"]
            .iter()
            .any(|f| args.iter().any(|a| a.split('=').next() == Some(f)))
            || has(args, 'p', "--pod", &[]);
    }
    picks(args, true) || has(args, 'l', "--latest", &['f']) || has(args, 'n', "--last", &['f'])
}

/// Whether a flag is there, by its long name or in a cluster of short ones;
/// what comes after one of `values` in a cluster is that one's value.
fn has(args: &[String], short: char, long: &str, values: &[char]) -> bool {
    args.iter().take_while(|a| *a != "--").any(|a| {
        if a.starts_with("--") {
            let (flag, value) = a.split_once('=').unwrap_or((a, "true"));
            return flag == long && value != "false";
        }
        a.strip_prefix('-').is_some_and(|cluster| {
            cluster
                .chars()
                .take_while(|c| !values.contains(c))
                .any(|c| c == short)
        })
    })
}

/// The filters given; `-f` is one too for a list, and `--force` elsewhere.
fn filters(args: &[String], short: bool) -> impl Iterator<Item = &str> {
    args.iter().enumerate().filter_map(move |(i, a)| {
        let next = || args.get(i + 1).map(String::as_str);
        if a == "--filter" {
            return next();
        }
        if let Some(value) = a.strip_prefix("--filter=") {
            return Some(value);
        }
        if !short || a.starts_with("--") || !a.starts_with('-') {
            return None;
        }
        match a.split_once('f')?.1 {
            "" => next(),
            value => Some(value.trim_start_matches('=')),
        }
    })
}

/// Whether a filter picks containers by whose they are.
fn picks(args: &[String], short: bool) -> bool {
    filters(args, short).any(|f| {
        f.split_once('=')
            .is_some_and(|(key, value)| OWN.contains(&key) && !value.is_empty())
    })
}

/// Where the list of all containers goes in a command line.
pub(super) struct Flow<'a> {
    cmds: &'a [Simple],
    steps: &'a [Option<Step>],
    /// The variables that hold it.
    held: Vec<String>,
    /// It goes to a command that removes them.
    pub removes: bool,
    /// It goes to a command that stops them.
    pub stops: bool,
    /// The line prints it.
    pub prints: bool,
}

impl<'a> Flow<'a> {
    /// Follows it through `cmds`; `steps` is what each does, `given` which
    /// ones have a `$(...)` that prints the list.
    pub(super) fn follow(
        cmds: &'a [Simple],
        steps: &'a [Option<Step>],
        given: &[bool],
    ) -> Flow<'a> {
        let mut f = Flow {
            cmds,
            steps,
            held: Vec::new(),
            removes: false,
            stops: false,
            prints: false,
        };
        // Twice: `while read c; do ...; done < <(podman ps -aq)` names the
        // list last.
        for _ in 0..2 {
            for (i, cmd) in cmds.iter().enumerate() {
                if steps[i] == Some(Step::Lists) {
                    f.printed(i);
                }
                if given[i] || cmd.words.iter().any(|w| f.held.iter().any(|v| uses(w, v))) {
                    f.given(i);
                }
            }
        }
        f
    }

    /// Command `i` prints the list.
    fn printed(&mut self, mut i: usize) {
        while self.cmds[i].pipe {
            i += 1;
            let Some(next) = self.cmds.get(i) else { return };
            if self.taken(i) {
                return;
            }
            let words = bare(&next.words);
            if reads(words) {
                self.hold(&words[1..]);
                return;
            }
            if !passes(words) {
                return;
            }
        }
        self.prints = true;
    }

    /// Whether command `i` removes or stops the containers it is given.
    fn taken(&mut self, i: usize) -> bool {
        self.removes |= self.steps[i] == Some(Step::Removes);
        self.stops |= self.steps[i] == Some(Step::Stops);
        matches!(self.steps[i], Some(Step::Removes | Step::Stops))
    }

    /// Command `i` is given the list in its words.
    fn given(&mut self, i: usize) {
        if self.taken(i) {
            return;
        }
        let cmds = self.cmds;
        let all = &cmds[i].words;
        for w in all.iter().filter(|w| assignment(w)) {
            if let Some((name, value)) = w.split_once('=')
                && (value.is_empty() || value.contains(['$', '(']))
            {
                self.hold(&[name.to_string()]);
            }
        }
        if let Some(at) = all.iter().position(|w| w == "for") {
            self.hold(all.get(at + 1..at + 2).unwrap_or_default());
        }
        if all.first().is_some_and(|w| w == "done") {
            for c in cmds {
                let words = bare(&c.words);
                if reads(words) {
                    self.hold(&words[1..]);
                }
            }
        }
        let words = bare(all);
        if reads(words) {
            self.hold(&words[1..]);
        }
        if words.first().is_some_and(|w| w == "echo" || w == "printf") {
            self.printed(i);
        }
    }

    fn hold(&mut self, names: &[String]) {
        for n in names.iter().filter(|n| !n.starts_with('-')) {
            if !self.held.contains(n) {
                self.held.push(n.clone());
            }
        }
    }
}

/// The command without the shell's keywords and assignments before it.
pub(super) fn bare(words: &[String]) -> &[String] {
    let start = words
        .iter()
        .position(|w| !assignment(w) && !KEYWORDS.contains(&w.as_str()))
        .unwrap_or(words.len());
    &words[start..]
}

/// It reads its input into variables.
fn reads(words: &[String]) -> bool {
    words
        .first()
        .is_some_and(|w| matches!(w.as_str(), "read" | "mapfile" | "readarray"))
}

/// Whether a filter in a pipe lets the whole list through: `awk '{print
/// $1}'` does, `grep mine` and `head -1` don't.
fn passes(words: &[String]) -> bool {
    let Some(first) = words.first() else {
        return false;
    };
    let args = &words[1..];
    match base(first) {
        "cat" | "column" | "cut" | "sort" | "tac" | "tee" | "tr" | "uniq" => true,
        "awk" | "gawk" | "mawk" => !args
            .iter()
            .any(|a| a.contains('/') || a.contains('~') || a.contains("==")),
        "sed" => !has(args, 'n', "--quiet", &['e']),
        "tail" => args.iter().any(|a| a.contains('+')),
        "grep" | "egrep" | "rg" => has(args, 'v', "--invert-match", &['e']),
        "xargs" => args.iter().all(|a| a.starts_with('-') || a == "echo"),
        _ => false,
    }
}

/// Whether `word` has the variable `name` in it.
fn uses(word: &str, name: &str) -> bool {
    word.split('$').skip(1).any(|rest| {
        rest.strip_prefix('{')
            .unwrap_or(rest)
            .strip_prefix(name)
            .is_some_and(|after| {
                !name.is_empty()
                    && !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            })
    })
}

#[cfg(test)]
mod tests {
    use super::super::{Kind, tests::allowed, tests::refused};

    #[test]
    fn resetting_the_container_system_is_refused() {
        for line in [
            "podman system reset",
            "podman system reset --force",
            "sudo podman system reset -f",
            // A scratch folder doesn't keep it off the real one.
            "podman --root /tmp/x system reset -f",
            "podman --root=/tmp/x --runroot=/tmp/y system reset -f",
            "podman --root /tmp/x --runroot /tmp/y --storage-driver vfs system reset --force",
            "podman --root \"$work/root\" --runroot \"$work/run\" system reset -f",
            "podman --root $(mktemp -d) system reset -f",
            "podman --root $(mktemp -d)/x --runroot `mktemp -d` system reset -f",
            // How it went wrong after v0.4.15.
            "P=\"podman --root /tmp/x/root --runroot /tmp/x/run\"; $P pull -q a && $P run --rm a \
             true; $P system reset -f >/dev/null 2>&1; podman unshare rm -rf /tmp/x",
            "export P='sudo podman'\n$P system reset -f",
            "P=podman; Q=\"$P --root /tmp/x\"; $Q system reset -f",
            "P=(podman --root /tmp/x); \"${P[@]}\" system reset -f",
            "P=(\n  podman\n  --root /tmp/x\n)\n\"${P[@]}\" system reset -f",
            "P=$(command -v podman); $P system reset -f",
            "$P system reset -f",
            "\"${P[@]}\" system reset -f",
            "${PODMAN:-podman} system reset -f",
            "$HOME/bin/podman system reset -f",
            "a='system reset -f'; podman $a",
            "s='podman system reset -f'; bash -c \"$s\"",
            "s='podman system reset -f'; eval \"$s\"",
            "p() { podman --root /tmp/x \"$@\"; }; p system reset -f",
            "p() {\n  podman --root /tmp/x \"$@\"\n}\np system reset -f",
            "clean() { podman system reset -f; }; clean",
            "bash <<'EOF'\nset -e\npodman system reset -f\nEOF",
            "ssh core sudo bash -s <<'EOF'\npodman system reset -f\nEOF",
            "podman unshare rm -rf ~/.local/share/containers/storage",
            "cd /tmp/x && podman --root . system reset -f",
            "HOME=/tmp/x XDG_DATA_HOME=/tmp/x/share podman system reset -f",
            "env -u DBUS_SESSION_BUS_ADDRESS podman system reset -f",
            "CONTAINERS_STORAGE_CONF=/tmp/s.conf podman system reset -f",
            "podman --log-level debug -c other system reset -f",
            "podman machine reset -f",
            "podman-remote system reset -f",
            "/usr/bin/podman system reset -f",
            "echo y | podman system reset",
            "make test; podman system reset -f || true",
            "bash -c 'podman system reset -f'",
            "ssh core sudo podman system reset -f",
            "out=$(podman system reset -f 2>&1)",
            "out=\"$(podman system reset -f 2>&1)\"",
            "echo \"done: `podman system reset -f`\"",
            "podman unshare podman system reset -f",
            "timeout 60 podman system reset -f",
        ] {
            refused(line, Kind::Containers);
        }
    }

    #[test]
    fn removing_every_container_is_refused() {
        for line in [
            "podman rm -a",
            "podman rm -af",
            "podman rm -fa -t 0",
            "podman rm --all --force",
            "podman rm --all=true",
            "podman --root /tmp/x rm -af",
            "P='podman --root /tmp/x'; $P rm -af",
            "P=podman; $P rm -f $($P ps -aq)",
            "$P ps -aq | xargs $P rm -f",
            "p() { sudo podman \"$@\"; }; p rm -f $(p ps -aq)",
            "podman container rm --all",
            "podman pod rm -fa",
            "podman container prune -f",
            "docker container prune",
            "docker container prune -f --filter until=24h",
            "docker -H tcp://core:2375 container prune -f",
            "podman pod prune -f",
            "docker system prune -f",
            "podman system prune -a -f --volumes",
            "podman --root /tmp/x system prune -af",
            "podman rm -f --filter status=exited",
            "podman rmi -af",
            "podman rmi --all --force",
            "podman image rm -f -a",
            "nerdctl -n k8s.io container prune -f",
            "buildah rm --all",
            "crictl rmp -fa",
            "ssh core sudo k3s crictl rm -a",
            // The list of all of them.
            "podman rm -f $(podman ps -aq)",
            "docker rm -f $(docker ps -a -q) || true",
            "docker rm -f `docker ps -aq`",
            "podman rm -f \"$(podman ps -aq)\"",
            "bash -c \"podman rm -f $(podman ps -aq)\"",
            "podman rm -f $(podman ps -aq --filter status=exited)",
            "podman rm -f $(podman ps -aqf status=exited)",
            "podman rm -f $(cat mine) $(podman ps -aq)",
            "podman --root /tmp/x rm -f $(podman --root /tmp/x ps -aq)",
            "podman ps -aq | xargs podman rm -f",
            "podman ps -aq | xargs -r -n1 sudo podman rm -f",
            "podman ps -a | awk 'NR>1 {print $1}' | xargs podman rm -f",
            "docker ps -a | tail -n +2 | cut -d' ' -f1 | xargs docker rm",
            "docker ps -a --format '{{.Names}}' | grep -v keep | xargs docker rm -f",
            "podman pod ps -q | xargs podman pod rm -f",
            "podman ps -aq | while read -r c; do podman rm -f \"$c\"; done",
            "while read -r c; do podman rm -f \"$c\"; done < <(podman ps -aq)",
            "for c in $(podman ps -aq); do podman rm -f $c; done",
            "for c in $(podman ps -a --format '{{.Names}}'); do\n  podman rm -f \"$c\"\ndone",
            "ids=$(podman ps -aq); podman rm -f $ids",
            "ids=\"$(podman ps -aq)\" && podman rm -f $ids",
            "ids=$(podman ps -aq)\nfor c in $ids; do podman rm -f ${c}; done",
            "ids=$(podman ps -aq); echo $ids | xargs podman rm -f",
            "ids=($(podman ps -aq)); podman rm -f \"${ids[@]}\"",
            "mapfile -t ids < <(podman ps -aq); podman rm -f \"${ids[@]}\"",
            "mapfile -t ids <<< \"$(podman ps -aq)\"; podman rm -f \"${ids[@]}\"",
            "echo $(podman ps -aq) | xargs podman rm -f",
            "podman rm -f $(echo $(podman ps -aq))",
            "podman rm $(echo -f) -a",
            "ids=$(podman ps -aq | sort); podman rm -f $ids",
            "ssh core podman ps -aq | xargs ssh core podman rm -f",
            "ssh core 'podman rm -f $(podman ps -aq)'",
        ] {
            refused(line, Kind::Containers);
        }
    }

    #[test]
    fn stopping_every_container_is_refused() {
        // Each of them, each way to reach them all.
        for verb in ["stop", "kill", "restart", "pause"] {
            for line in [
                "podman VERB -a",
                "podman VERB --all",
                "podman VERB --all=true",
                "sudo podman --root /tmp/x VERB --all",
                "podman container VERB -a",
                "podman pod VERB -a",
                "podman pod VERB --all",
                "P='podman --root /tmp/x'; $P VERB -a",
                "p() { podman \"$@\"; }; p VERB -a",
                "bash -c 'podman VERB -a'",
                "bash <<'EOF'\npodman VERB -a\nEOF",
                "ssh core sudo podman VERB -a",
                "timeout 60 podman VERB -a || true",
                "docker VERB $(docker ps -q)",
                "docker container VERB $(docker container ls -q)",
                "docker VERB `docker ps -q`",
                "docker VERB $(docker ps -q --filter status=running)",
                "nerdctl VERB $(nerdctl ps -q)",
                "podman ps -q | xargs podman VERB",
                "docker ps -q | xargs -r -n1 sudo docker VERB",
                "docker ps --format '{{.Names}}' | grep -v mine | xargs docker VERB",
                "podman pod ps -q | xargs podman pod VERB",
                "for c in $(docker ps -q); do docker VERB $c; done",
                "docker ps -q | while read -r c; do docker VERB \"$c\"; done",
                "ids=$(docker ps -q); docker VERB $ids",
                "mapfile -t ids < <(docker ps -q); docker VERB \"${ids[@]}\"",
                "ssh core 'docker VERB $(docker ps -q)'",
            ] {
                refused(&line.replace("VERB", verb), Kind::Stop);
            }
        }
        for line in [
            "podman stop -at 0",
            "podman stop -t 0 -a",
            "podman stop -ia",
            "podman stop --filter status=running",
            "podman stop -f until=1h",
            "podman kill -a -s TERM",
            "podman kill -as TERM",
            "podman restart --running",
            "podman restart -t 5 --running",
            "podman container checkpoint -a",
            "podman system migrate",
            "podman machine stop",
            "podman machine stop podman-machine-default",
            "docker desktop restart",
            "crictl stop $(crictl ps -q)",
            "crictl stopp $(crictl pods -q)",
            "sudo k3s crictl ps -q | xargs sudo k3s crictl stop",
            // What they run under.
            "sudo systemctl stop docker",
            "systemctl restart docker.service",
            "systemctl stop docker.socket docker.service",
            "systemctl --user stop docker",
            "systemctl stop --now foo docker",
            "systemctl try-restart docker",
            "systemctl disable --now docker",
            "systemctl kill -s KILL docker",
            "systemctl -s KILL kill containerd",
            "systemctl kill k3s",
            "systemctl stop 'libpod-*.scope'",
            "systemctl stop machine.slice",
            "systemctl stop podman-restart",
            "ssh core sudo systemctl restart docker",
            "service docker restart",
            "snap restart docker",
            "pkill conmon",
            "pkill -9 -f ^conmon",
            "sudo killall -9 dockerd",
            "pkill -f /usr/bin/conmon",
            "killall containerd-shim-runc-v2",
            "kill $(pidof dockerd)",
            "kill -9 $(pgrep conmon)",
            "pgrep -x conmon | xargs -r kill -9",
            "pids=$(pgrep conmon); kill $pids",
            "/usr/local/bin/k3s-killall.sh",
        ] {
            refused(line, Kind::Stop);
        }
        // Stopping and removing are two questions.
        let both = "podman stop $(podman ps -q); podman rm $(podman ps -aq)";
        refused(both, Kind::Stop);
        refused(both, Kind::Containers);
    }

    #[test]
    fn stopping_a_container_by_name_runs() {
        for verb in ["stop", "kill", "restart", "pause"] {
            for line in [
                "podman VERB db",
                "docker VERB uz-a uz-b",
                "podman VERB a-all",
                "podman container VERB db",
                "podman pod VERB web",
                "sudo docker VERB \"$name\" >/dev/null 2>&1 || true",
                "P='podman --root /tmp/x'; $P VERB db",
                "p() { podman \"$@\"; }; p VERB db",
                "ssh core docker VERB forgejo",
                "trap 'docker VERB \"$vault\"' EXIT",
                "for c in a b; do podman VERB $c; done",
                "ids='uz-a uz-b'; podman VERB $ids",
                "podman VERB $(cat .cid)",
                "docker VERB $(docker compose ps -q)",
                "docker compose VERB",
                // Picked by whose they are.
                "docker VERB $(docker ps -q --filter name=uz-e2e)",
                "docker ps -qf label=uz=e2e | xargs -r docker VERB",
                "docker ps | grep uz-e2e | awk '{print $1}' | xargs docker VERB",
                "podman VERB $(podman ps -lq)",
                // A list beside it, not into it.
                "podman VERB db; podman ps -q",
                "podman ps -q && podman VERB db",
                "podman VERB --help",
            ] {
                allowed(&line.replace("VERB", verb));
            }
        }
        for line in [
            "podman run -d --rm --name db postgres:17 && make test; podman stop -t 0 db",
            "podman stop -t0 -i db",
            "podman stop --time 5 db && podman rm db",
            "podman stop --filter label=uz=e2e",
            "podman stop -f name=uz-e2e",
            "podman kill -s HUP db",
            "podman kill --signal=TERM db",
            "podman container checkpoint -a -R",
            "podman start -a db",
            "podman start --all",
            "podman unpause -a",
            "podman wait db",
            "podman machine stop uz-test",
            "crictl stop 3f2a",
            // Other services and processes.
            "systemctl status docker",
            "systemctl start docker",
            "systemctl is-active docker || systemctl start docker",
            "systemctl reload docker",
            "systemctl enable --now docker",
            "systemctl restart uzcode",
            "systemctl restart containerd",
            "systemctl --user stop podman.socket",
            "systemctl stop docker-registry",
            "service nginx restart",
            "pkill -f 'podman logs -f db'",
            "pkill -f target/debug/uzcoded",
            "pgrep -a conmon",
            "pgrep -x dockerd && docker stop db",
            "make serve & pid=$!; kill $pid",
            "kill $(cat server.pid)",
            "kill %1; podman ps -q",
            "git commit -m 'uz: podman stop --all is refused'",
            "rg -n 'podman stop -a|pkill conmon' lib",
        ] {
            allowed(line);
        }
    }

    #[test]
    fn everyday_container_commands_run() {
        for line in [
            "podman ps -a",
            "podman ps -aq",
            "podman info && podman system df",
            "podman system reset --help",
            "podman build -t uz-test -f Containerfile .",
            "docker build --no-cache -t x . && docker push x",
            "docker buildx build --platform linux/arm64 -t x .",
            "podman run --rm -it -v $PWD:/src debian:13 make test",
            "podman run -d --rm --name db -e POSTGRES_PASSWORD=test postgres:17",
            "podman run --rm quay.io/podman/stable podman system reset -f",
            "podman exec host podman rm -af",
            "podman --root /tmp/x --runroot /tmp/y run --rm alpine true",
            "podman logs -f db",
            "podman stop -t 0 db",
            "docker compose up -d && docker compose down",
            "docker compose rm -af",
            "podman images -a && podman rmi x",
            "podman rmi -f x",
            "podman image prune -af",
            "docker builder prune -af",
            "podman network rm mail",
            "P='podman --root /tmp/x --runroot /tmp/y'; $P pull -q a && $P run --rm a; $P rmi a",
            "podman unshare rm -rf /tmp/x",
            "d=$(mktemp -d); podman --root $d info; podman unshare rm -rf \"$d\"",
            "podman exec -i host bash <<'EOF'\npodman system reset -f\nEOF",
            "$MC ls local | xargs $MC stat",
            // One by one, by name.
            "p() { podman --root /tmp/x \"$@\"; }; p run -d --name db a; p rm -f db",
            "P=podman; $P rm -f \"$name\"; $P ps -aq",
            "ids='uz-a uz-b'; podman rm -f $ids",
            "podman rm db",
            "podman rm -f -t 0 -v db",
            "podman rm -f \"$name\" >/dev/null 2>&1 || true",
            "podman rm -f uz-a uz-b uz-c",
            "podman container rm --force db",
            "podman pod rm -f web",
            "trap 'docker rm -f \"$vault\" \"$mail\"' EXIT",
            "for c in a b; do podman rm -f $c; done",
            "podman rm -f a-all",
            "podman rm -f $(cat .cid)",
            "docker rm -f $(docker compose ps -q)",
            // Picked by whose they are.
            "podman rm -f --filter label=uz=e2e",
            "podman container prune -f --filter label=uz=e2e",
            "podman rm -f $(podman ps -aq --filter name=uz-e2e)",
            "podman rm -f $(podman ps -aqf name=uz-e2e)",
            "podman ps -aq --filter=label=uz=e2e | xargs -r podman rm -f",
            "docker ps -a | grep uz-e2e | awk '{print $1}' | xargs docker rm",
            "podman rm -f $(podman ps -lq)",
            "id=$(podman ps -q | head -1); podman rm -f $id",
            // A list beside a removal, not into it.
            "podman rm -f db; podman ps -aq",
            "podman rm -f \"$name\" && podman ps -a --format '{{.Names}}'",
            "podman ps -aq; podman rm -f \"$name\"",
            "n=$(podman ps -aq | wc -l); podman rm -f \"$name\"; echo $n",
            "[ -n \"$(podman ps -aq)\" ] && podman rm -f db",
            "podman rm -f $(cat .cid); podman ps -aq",
            "ids=$(podman ps -aq); n=$(echo $ids | wc -w); podman rm -f \"db$n\"",
            "podman ps -aq || podman rm -f db",
            "for c in $(podman ps -aq); do podman inspect $c; done; podman rm -f db",
            // Only written about.
            "git commit -s -m 'uz: podman system reset is refused'",
            "git commit -m \"uz: refuse \\`podman system reset\\`\"",
            "git commit -m \"$(cat <<'EOF'\nuz: refuse a reset :)\n\npodman system reset\nEOF\n)\"",
            "rg -n 'podman system reset|rm -af' lib",
            "echo \"$(date): podman system reset\"",
            "cat > x.md <<'EOF'\npodman rm -af\nEOF",
            "man podman-system-reset",
        ] {
            allowed(line);
        }
    }

    #[test]
    fn a_throwaway_machine_keeps_its_containers_too() {
        let cwd = std::path::Path::new("/home/u/repo");
        let got = super::super::check("podman system reset -f", cwd, &super::super::tests::Pod);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, Kind::Containers);
    }
}
