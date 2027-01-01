// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What of the other tools deletes away from this machine: on a forge, on
//! another host, in a cluster. `git`, `ssh`, `kubectl` and the files here
//! are the guard's own; these only need their words looked at.
//!
//! A throwaway machine changes nothing here: what's deleted elsewhere isn't
//! back when the machine is made again.

use super::{Kind, positional, skip_flags};

/// The command lines of the forges.
const FORGES: &[&str] = &["fj", "gh", "glab", "tea"];
/// Tools that look after a cluster or what runs on it, and their words for
/// taking something out of it.
const CLUSTER: &[&str] = &[
    "argocd", "cilium", "eksctl", "flux", "helmfile", "istioctl", "linkerd", "velero",
];

/// What `name args` deletes elsewhere, and why it is refused.
pub(super) fn read(name: &str, args: &[String]) -> Option<(Kind, String)> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let says = |any: &[&str]| words.iter().find(|w| any.contains(w)).copied();
    if words.iter().any(|w| matches!(*w, "-h" | "--help")) {
        return None;
    }
    match name {
        _ if FORGES.contains(&name) => forge(name, &words),
        "curl" | "wget" | "http" | "https" | "xh" => request(name, &words),
        _ if CLUSTER.contains(&name) => {
            let verb = says(&["delete", "uninstall", "destroy"])?;
            Some((
                Kind::Kube,
                format!("{name} {verb} removes it from the cluster"),
            ))
        }
        "kubeadm" if says(&["reset"]).is_some() => {
            Some((Kind::Kube, "kubeadm reset takes the node out".into()))
        }
        "k3s-uninstall.sh" | "k3s-agent-uninstall.sh" => {
            Some((Kind::Kube, format!("{name} takes the node out")))
        }
        "terraform" | "tofu" | "pulumi" => {
            let verb = says(&["destroy", "-destroy"])?;
            Some((Kind::Remove, format!("{name} {verb} deletes what it made")))
        }
        "hcloud" | "upctl" => {
            let verb = says(&["delete"])?;
            Some((Kind::Remove, format!("{name} {verb} deletes it there")))
        }
        "ansible" => words
            .iter()
            .find(|w| w.contains("state=absent"))
            .map(|w| (Kind::Remove, format!("ansible {w} deletes on other hosts"))),
        _ if name == "uz" || name.starts_with("uz-") => own(name, args),
        _ => None,
    }
}

/// uz's own commands, `uz kube remove` or `uz-kube-group remove`.
fn own(name: &str, args: &[String]) -> Option<(Kind, String)> {
    let args = skip_flags(args, &[]);
    let words: Vec<&str> = name
        .split('-')
        .skip(1)
        .chain(args.iter().map(String::as_str))
        .collect();
    let has = |any: &[&str]| words.iter().any(|w| any.contains(w));
    let said = || format!("uz {}", words.join(" "));
    match words.first().copied()? {
        "kube" if has(&["remove", "disable", "--purge"]) => Some((
            Kind::Kube,
            format!("{} takes it out of the cluster", said()),
        )),
        "ci" if has(&["down", "disable"]) => Some((
            Kind::Kube,
            format!("{} takes it out of the cluster", said()),
        )),
        "ws" | "workspace" if has(&["down"]) => {
            Some((Kind::Kube, format!("{} removes the workspace", said())))
        }
        // One on this machine is a test's.
        "vm" if has(&["remove", "clean"]) && words.iter().any(|w| w.starts_with("--provider")) => {
            Some((Kind::Remove, format!("{} deletes a server", said())))
        }
        "dns" if has(&["rm"]) => Some((Kind::Remove, format!("{} deletes records", said()))),
        "fs" if has(&["rm", "rb"]) => {
            Some((Kind::Drop, format!("{} deletes from a bucket", said())))
        }
        _ => None,
    }
}

/// `gh pr merge`, `fj repo delete`, `gh api -X DELETE`.
fn forge(name: &str, words: &[&str]) -> Option<(Kind, String)> {
    let at = |any: &[&str]| words.iter().position(|w| any.contains(w));
    if let Some(pr) = at(&["pr", "mr", "pulls", "pull"])
        && words[pr..].contains(&"merge")
    {
        return Some((Kind::Main, format!("{name} merges into the main branch")));
    }
    if let Some(noun) = at(&["repo", "release", "tag", "branch", "org", "secret"])
        && words[noun..].contains(&"delete")
    {
        return Some((
            Kind::Force,
            format!("{name} {} delete deletes it on the forge", words[noun]),
        ));
    }
    (at(&["api"]).is_some() && method(words).is_some_and(|m| m == "DELETE"))
        .then(|| (Kind::Force, format!("{name} api deletes it on the forge")))
}

/// A `DELETE` to another host, or a merge through a forge's API.
fn request(name: &str, words: &[&str]) -> Option<(Kind, String)> {
    let url = words
        .iter()
        .find(|w| w.contains("://"))
        .or_else(|| words.iter().rfind(|w| !w.starts_with('-')))?;
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let how = method(words);
    if path.contains("/pulls/") && path.ends_with("/merge") && how.as_deref() != Some("GET") {
        let gives = ["-d", "--data", "--json", "--data-raw"];
        if how.is_some() || words.iter().any(|w| gives.contains(w)) {
            return Some((Kind::Main, format!("{name} merges into the main branch")));
        }
    }
    if how.as_deref() != Some("DELETE") || here(url) {
        return None;
    }
    Some(
        match path.contains("/branches/") || path.contains("/git/refs/") {
            true => (
                Kind::Force,
                format!("DELETE {path} deletes a branch on the forge"),
            ),
            false => (
                Kind::Remove,
                format!("DELETE {path} deletes on another host"),
            ),
        },
    )
}

/// The HTTP method: `-X DELETE`, `-sXDELETE`, `--request=DELETE`, `xh DELETE`.
fn method(words: &[&str]) -> Option<String> {
    let mut words = words.iter().peekable();
    while let Some(w) = words.next() {
        let (flag, value) = match w.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (*w, None),
        };
        if matches!(flag, "--request" | "--method") {
            return value
                .or_else(|| words.peek().map(|w| **w))
                .map(str::to_uppercase);
        }
        if let Some(cluster) = w.strip_prefix('-').filter(|c| !c.starts_with('-'))
            && let Some((before, after)) = cluster.split_once('X')
            && before.chars().all(|c| "sSfkLvigN".contains(c))
        {
            return match after {
                "" => words.peek().map(|w| w.to_uppercase()),
                after => Some(after.trim_start_matches('=').to_uppercase()),
            };
        }
        if matches!(*w, "DELETE" | "delete") {
            return Some("DELETE".into());
        }
    }
    None
}

/// A URL of this machine.
fn here(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    let host = host.rsplit('@').next().unwrap_or_default();
    host.starts_with("[::1]")
        || host.starts_with(':')
        || matches!(
            host.split(':').next(),
            Some("localhost" | "127.0.0.1" | "0.0.0.0")
        )
}

/// What an `rsync` deletes: the places, and why it does.
pub(super) fn rsync(args: &[String]) -> Vec<(String, &'static str)> {
    const VALUES: &[&str] = &[
        "-e",
        "--rsh",
        "-f",
        "--filter",
        "--exclude",
        "--exclude-from",
        "--include",
        "--include-from",
        "--files-from",
        "--rsync-path",
        "-M",
        "--remote-option",
        "--port",
        "--log-file",
        "--password-file",
        "--bwlimit",
        "-T",
        "--temp-dir",
        "-B",
        "--block-size",
        "--max-size",
        "--min-size",
        "--timeout",
        "--chmod",
        "--chown",
    ];
    let mut places = Vec::new();
    let mut rest = args;
    while !rest.is_empty() {
        rest = skip_flags(rest, VALUES);
        if let Some((place, after)) = rest.split_first() {
            places.push(place.clone());
            rest = after;
        }
    }
    let mut out = Vec::new();
    let Some(to) = places.pop() else { return out };
    let deletes =
        |a: &String| a == "--del" || (a.starts_with("--delete") && a != "--delete-missing-args");
    if args.iter().any(deletes) {
        out.push((to, "rsync --delete"));
    }
    if args.iter().any(|a| a == "--remove-source-files") {
        out.extend(
            places
                .into_iter()
                .map(|p| (p, "rsync --remove-source-files")),
        );
    }
    out
}

/// Whether rsync's `place` is on another host: `core:/srv`, `rsync://core/x`.
pub(super) fn elsewhere(place: &str) -> bool {
    place
        .split_once(':')
        .is_some_and(|(host, _)| !host.contains('/'))
}

/// The module and arguments `ansible` runs on its hosts, when they are a
/// command line.
pub(super) fn ansible(args: &[String]) -> Option<&str> {
    let after = |names: [&str; 2]| {
        let at = args.iter().position(|a| names.contains(&a.as_str()))?;
        args.get(at + 1).map(String::as_str)
    };
    let module = after(["-m", "--module-name"]).unwrap_or("command");
    let module = module.rsplit('.').next().unwrap_or(module);
    matches!(module, "command" | "shell" | "raw")
        .then(|| after(["-a", "--args"]))
        .flatten()
}

/// The words of `kubectl` (before its `--`) that remove from the cluster.
pub(super) fn kubectl(args: &[String]) -> Option<&'static str> {
    let has = |word: &str| args.iter().any(|a| a == word);
    let on = |flag: &str| {
        args.iter()
            .any(|a| a == flag || a.strip_prefix(flag).is_some_and(|v| v == "=true"))
    };
    if has("delete") {
        Some("kubectl delete removes it from the cluster")
    } else if on("--prune") && has("apply") {
        Some("kubectl apply --prune removes what isn't in the files from the cluster")
    } else if on("--force") && (has("replace") || has("apply")) {
        Some("kubectl with --force deletes it from the cluster to make it again")
    } else {
        None
    }
}

/// The branch `git checkout` or `git switch` goes to, if it's not files it
/// takes.
pub(super) fn switches(args: &[String]) -> Option<String> {
    let (verb, args) = args.split_first()?;
    if !matches!(verb.as_str(), "checkout" | "switch") || args.iter().any(|a| a == "--") {
        return None;
    }
    args.iter()
        .find(|a| !a.starts_with('-') || *a == "-")
        .cloned()
}

/// Where `git clean` or `git worktree remove` deletes: the paths it names,
/// or `None` for the whole directory it runs in.
pub(super) fn git(args: &[String]) -> Option<Option<Vec<String>>> {
    let named = |args: &[String], values: &[&str]| {
        let mut out = Vec::new();
        let mut rest = skip_flags(args, values);
        while let Some((path, after)) = rest.split_first() {
            out.push(path.clone());
            rest = skip_flags(after, values);
        }
        out
    };
    match args.first()?.as_str() {
        "clean" => {
            let forced = args.iter().any(|a| {
                a == "--force" || (a.starts_with('-') && !a.starts_with("--") && a.contains('f'))
            });
            let paths = named(&args[1..], &["-e", "--exclude"]);
            forced.then(|| (!paths.is_empty()).then_some(paths))
        }
        "worktree" if positional(&args[1..], &[]) == Some("remove") => {
            Some(Some(named(&args[2..], &[])))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        Kind, check,
        tests::{Pod, allowed, refused},
    };

    /// Refused on the user's machine and in a throwaway one.
    fn refused_anywhere(line: &str, kind: Kind) {
        refused(line, kind);
        let got = check(line, std::path::Path::new("/home/u/repo/src"), &Pod);
        assert!(
            got.iter().any(|r| r.kind == kind),
            "{line:?} should be refused as {kind:?} in a throwaway machine, got {got:?}"
        );
    }

    #[test]
    fn deleting_on_a_forge_is_refused() {
        for line in [
            "curl -X DELETE https://git.example.com/api/v1/repos/a/b/branches/old",
            "curl -sXDELETE -H 'authorization: token x' https://git.example.com/api/v1/repos/a/b/branches/old",
            "gh api -X DELETE repos/a/b/git/refs/heads/old",
            "gh api --method=DELETE repos/a/b/git/refs/heads/old",
            "fj -H git.example.com repo delete a/b",
            "gh release delete v1 --yes",
        ] {
            refused_anywhere(line, Kind::Force);
        }
    }

    #[test]
    fn merging_past_the_board_is_refused() {
        for line in [
            "gh pr merge 5 --squash",
            "fj -H git.example.com pr merge 5",
            "curl -X POST https://git.example.com/api/v1/repos/a/b/pulls/5/merge -d '{}'",
        ] {
            refused_anywhere(line, Kind::Main);
        }
    }

    #[test]
    fn deleting_on_another_host_is_refused() {
        for line in [
            "curl -X DELETE https://api.example.com/things/1",
            "curl --request DELETE \"$API/things/1\"",
            "rsync -a --delete dist/ core:/srv/www/",
            "rsync -a --delete -e 'ssh -p 22' dist/ root@core:/srv/www",
            "rsync -a core:/srv/in/ in/ --remove-source-files",
            "ansible all -m shell -a 'rm -rf /srv/x'",
            "ansible core -m file -a 'path=/srv/x state=absent'",
            "hcloud server delete cp-1",
            "terraform destroy -auto-approve",
            "uz vm remove uc3 --provider hetzner --force",
            "uz dns rm example.com www CNAME",
        ] {
            refused_anywhere(line, Kind::Remove);
        }
    }

    #[test]
    fn taking_out_of_a_cluster_is_refused() {
        for line in [
            "kubectl replace --force -f x.yaml",
            "kubectl apply --prune -l app=x -f dir",
            "flux uninstall -s",
            "argocd app delete x",
            "helmfile destroy",
            "sudo k3s-uninstall.sh",
            "uz kube remove core-3",
            "uz kube group remove ci-3f9a1c",
            "uz-kube-group remove ci-3f9a1c",
            "uz kube volume move forgejo/forgejo-data --purge",
            "uz ci down ci-test",
            "uz ws down dev --purge",
        ] {
            refused_anywhere(line, Kind::Kube);
        }
    }

    #[test]
    fn everyday_calls_to_other_machines_run() {
        for line in [
            "curl -s https://api.example.com/things",
            "curl -X POST https://api.example.com/things -d '{}'",
            "curl -X DELETE http://127.0.0.1:18001/things/1",
            "curl -X DELETE localhost:8080/things/1",
            "curl -s https://git.example.com/api/v1/repos/a/b/pulls/5/merge",
            "rsync -a dist/ core:/srv/www/",
            "rsync -a --delete src/ target/copy/",
            "rsync -a --delete src/ /tmp/copy",
            "ansible all -m ping",
            "ansible-playbook site.yml",
            "gh pr list",
            "fj -H git.example.com issue create -r a/b --no-template 'delete the old pr'",
            "terraform plan",
            "uz kube status core",
            "uz kube group ls",
            "uz ws up dev --drive",
            "uz ws down -h",
            "uz vm remove test-1 --force",
            "kubectl apply --server-side -f x.yaml",
            "git clean -n",
        ] {
            allowed(line);
        }
    }

    #[test]
    fn other_ways_to_remove_outside_the_work_tree_are_refused() {
        for line in [
            "rsync -a --delete empty/ /home/u/other/",
            "git -C /home/u/other clean -fdx",
            "cd /home/u/other && git clean -fdx",
            "git clean -fdx /home/u/other",
            "git worktree remove --force /home/u/other",
        ] {
            refused(line, Kind::Remove);
            let got = check(line, std::path::Path::new("/home/u/repo/src"), &Pod);
            assert!(
                got.is_empty(),
                "{line:?} is fine in a throwaway machine, got {got:?}"
            );
        }
    }
}
