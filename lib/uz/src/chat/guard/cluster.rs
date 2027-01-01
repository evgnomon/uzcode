// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What a `kubectl delete` would take away, looked at in the cluster before
//! anybody is asked about it. It may go without a question when
//!
//! - uz made it for the package it works on: its name (or its namespace's)
//!   has the package's key in it, `wp12-peek`, and it's younger than the
//!   package's first turn. Neither can be changed on something that's there
//!   already, so nobody has to take the model's word for it. Volumes, and a
//!   namespace with one in it, are asked about all the same;
//! - or the cluster makes it again and nothing stands still meanwhile: a pod
//!   of a Deployment or DaemonSet that isn't ready, or has a ready one
//!   beside it.
//!
//! Everything else, and whatever uz can't read for certain (a variable for
//! a name, another host's kubectl, a cluster that doesn't answer), is still
//! a person's to decide, and the question says what the look found.

use chrono::{DateTime, Utc};
use regex::Regex;
use serde_json::Value;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

/// What a `kubectl delete` names, written out in the command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::chat) struct Target {
    context: Option<String>,
    namespace: Option<String>,
    /// The kinds and names, as they were given.
    what: Vec<String>,
    selector: Option<String>,
    /// It doesn't wait for what it deletes to stop.
    force: bool,
}

/// The package a turn is on: its key, and when uz first took it.
pub(in crate::chat) struct Work<'a> {
    pub key: &'a str,
    pub since: Option<DateTime<Utc>>,
}

/// Plain things uz may make and take away again: deleting one deletes no
/// data that was there before it. By group too, as others have a `Service`.
const PLAIN: &[(&str, &[&str])] = &[
    (
        "v1",
        &[
            "Pod",
            "Service",
            "ConfigMap",
            "Secret",
            "ServiceAccount",
            "Namespace",
        ],
    ),
    (
        "apps/v1",
        &["Deployment", "ReplicaSet", "StatefulSet", "DaemonSet"],
    ),
    ("batch/v1", &["Job", "CronJob"]),
    ("networking.k8s.io/v1", &["NetworkPolicy", "Ingress"]),
    (
        "rbac.authorization.k8s.io/v1",
        &["Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"],
    ),
];

impl Target {
    /// Reads the words after `kubectl`; None when they hold anything uz
    /// doesn't know for certain.
    pub(super) fn read(args: &[String]) -> Option<Target> {
        static WORD: OnceLock<Regex> = OnceLock::new();
        static TERMS: OnceLock<Regex> = OnceLock::new();
        let word = WORD.get_or_init(|| {
            Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._:@/,-]*$").expect("the regex is valid")
        });
        // `a=b,c==d` only: a `!=` picks everything else.
        let terms = TERMS.get_or_init(|| {
            Regex::new(
                r"^[A-Za-z0-9._/-]+==?[A-Za-z0-9._-]+(,[A-Za-z0-9._/-]+==?[A-Za-z0-9._-]+)*$",
            )
            .expect("the regex is valid")
        });
        let mut t = Target::default();
        let mut verb = false;
        let mut args = args.iter();
        while let Some(a) = args.next() {
            if !a.starts_with('-') {
                if !word.is_match(a) {
                    return None;
                }
                if verb {
                    t.what.push(a.clone());
                } else if a == "delete" {
                    verb = true;
                } else {
                    return None;
                }
                continue;
            }
            let (flag, value) = match a.split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_string())),
                None => (a.as_str(), None),
            };
            match flag {
                "--context" | "-n" | "--namespace" | "-l" | "--selector" => {
                    let value = value.or_else(|| args.next().cloned())?;
                    let (to, fits) = match flag {
                        "--context" => (&mut t.context, word.is_match(&value)),
                        "-n" | "--namespace" => (&mut t.namespace, word.is_match(&value)),
                        _ => (&mut t.selector, terms.is_match(&value)),
                    };
                    // Given twice, which one counts is kubectl's to know.
                    if !fits || to.replace(value).is_some() {
                        return None;
                    }
                }
                "--force" | "--now" => t.force = true,
                "--grace-period" => {
                    value.or_else(|| args.next().cloned())?;
                    t.force = true;
                }
                "--timeout" => {
                    value.or_else(|| args.next().cloned())?;
                }
                "--wait" | "--ignore-not-found" => {}
                _ => return None,
            }
        }
        // `pod/a pod/b`, or a kind with names or a selector.
        let slashes = t.what.iter().filter(|w| w.contains('/')).count();
        let whole = match (&t.selector, slashes) {
            (Some(_), 0) => t.what.len() == 1,
            (Some(_), _) => false,
            (None, 0) => t.what.len() > 1,
            (None, n) => n == t.what.len(),
        };
        whole.then_some(t)
    }

    #[cfg(test)]
    pub(super) fn what(&self) -> &[String] {
        &self.what
    }

    /// The names it gives, without their kinds.
    fn names(&self) -> Vec<&str> {
        if self.selector.is_some() {
            return Vec::new();
        }
        if self.what.iter().any(|w| w.contains('/')) {
            return self
                .what
                .iter()
                .filter_map(|w| w.rsplit('/').next())
                .collect();
        }
        self.what[1..].iter().map(String::as_str).collect()
    }
}

/// What in the line around it would have kubectl reach another cluster, or
/// pick other things, than a look from here does.
fn elsewhere(line: &str, t: &Target) -> bool {
    static PLACE: OnceLock<Regex> = OnceLock::new();
    static PICK: OnceLock<Regex> = OnceLock::new();
    let place = PLACE.get_or_init(|| {
        Regex::new(
            r"\b(sudo|doas|su|runuser|ssh|k3s|microk8s|podman|docker|chroot|nsenter|alias|eval|source)\b|\b(KUBECONFIG|HOME|PATH)=|\bkubectl\s*\(\)|\bfunction\s+kubectl\b|\bkubectl\s+config\b|\b(use|set)-context\b",
        )
        .expect("the regex is valid")
    });
    let pick = PICK.get_or_init(|| Regex::new(r"\b(label|patch)\b").expect("the regex is valid"));
    place.is_match(line) || (t.selector.is_some() && pick.is_match(line))
}

/// Whether `text` has the package's key in it: `wp12-peek` for WP-12, and
/// not `wp120`.
fn mentions(text: &str, key: &str) -> bool {
    let Some(number) = key.rsplit('-').next().filter(|n| !n.is_empty()) else {
        return false;
    };
    Regex::new(&format!(
        r"(?i)(^|[^a-z0-9])wp[-_.]?{}([^0-9]|$)",
        regex::escape(number)
    ))
    .is_ok_and(|re| re.is_match(text))
}

/// Looks at what `t` in `line` deletes: what goes, when it may go without a
/// person, else why not.
pub(in crate::chat) async fn look(
    t: Option<&Target>,
    line: &str,
    work: &Work<'_>,
) -> Result<String, String> {
    let unread = "it can't tell from the command what that deletes";
    let t = t.ok_or(unread)?;
    if elsewhere(line, t) {
        return Err(unread.into());
    }
    let mut ask = vec!["get".to_string()];
    ask.extend(t.what.iter().cloned());
    if let Some(s) = &t.selector {
        ask.extend(["-l".to_string(), s.clone()]);
    }
    let found = get(t, t.namespace.as_deref(), &ask).await?;
    let mut beside = Vec::new();
    for item in &found {
        let words = |w: &[&str]| w.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        let namespace = item["metadata"]["namespace"].as_str();
        if item["kind"] == "Namespace" {
            let name = item["metadata"]["name"].as_str();
            beside.extend(get(t, name, &words(&["get", "pvc"])).await?);
        } else if item["kind"] == "Pod" && made_by(item).is_some() {
            beside.extend(get(t, namespace, &words(&["get", "pods"])).await?);
        }
    }
    judge(t, &found, &beside, work)
}

/// Runs a `kubectl get` where `t` deletes, and gives the things it found.
async fn get(t: &Target, namespace: Option<&str>, ask: &[String]) -> Result<Vec<Value>, String> {
    let mut run = tokio::process::Command::new("kubectl");
    if let Some(context) = &t.context {
        run.args(["--context", context]);
    }
    if let Some(namespace) = namespace {
        run.args(["--namespace", namespace]);
    }
    run.args(ask)
        .args([
            "--ignore-not-found",
            "--request-timeout=15s",
            "--output=json",
        ])
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let unseen = || "the cluster didn't say what that is".to_string();
    let out = tokio::time::timeout(Duration::from_secs(20), run.output())
        .await
        .map_err(|_| unseen())?
        .map_err(|_| unseen())?;
    if !out.status.success() {
        return Err(unseen());
    }
    // Nothing by that name prints nothing.
    if out.stdout.trim_ascii().is_empty() {
        return Ok(Vec::new());
    }
    let got: Value = serde_json::from_slice(&out.stdout).map_err(|_| unseen())?;
    match &got["items"] {
        Value::Array(items) => Ok(items.clone()),
        _ if got["metadata"]["name"].is_string() => Ok(vec![got]),
        _ => Err(unseen()),
    }
}

/// The uid of the Deployment's ReplicaSet or the DaemonSet that makes a pod
/// again.
fn made_by(pod: &Value) -> Option<&str> {
    let owners = pod["metadata"]["ownerReferences"].as_array()?;
    let owner = owners.iter().find(|o| o["controller"] == true)?;
    (owner["apiVersion"] == "apps/v1"
        && matches!(owner["kind"].as_str(), Some("ReplicaSet" | "DaemonSet")))
    .then(|| owner["uid"].as_str())?
}

fn ready(pod: &Value) -> bool {
    pod["metadata"]["deletionTimestamp"].is_null()
        && pod["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["type"] == "Ready" && c["status"] == "True")
}

/// Whether all of `found` may go: `beside` holds the volume claims of the
/// namespaces in it, and the pods around the pods in it.
fn judge(t: &Target, found: &[Value], beside: &[Value], work: &Work<'_>) -> Result<String, String> {
    let ours = |text: &str| mentions(text, work.key);
    let in_ours = t.namespace.as_deref().is_some_and(ours);
    let text = |item: &Value, name: &str| {
        let value = item["metadata"][name].as_str();
        value.unwrap_or_default().to_string()
    };
    // What isn't there yet the line may still make: then it's uz's own.
    for name in t.names() {
        let there = found.iter().any(|i| i["metadata"]["name"] == name);
        if !there && !ours(name) && !in_ours {
            return Err(format!(
                "there is no {name} now, and its name isn't the package's"
            ));
        }
    }
    // A selector may pick more by the time it runs than it does now.
    if let Some(s) = &t.selector {
        let values = s.split(',').filter_map(|term| term.rsplit('=').next());
        if !in_ours && !values.into_iter().any(ours) {
            return Err(format!("{s} picks things that may not be the package's"));
        }
    }
    let going: Vec<String> = found.iter().map(|i| text(i, "uid")).collect();
    let mut said = Vec::new();
    for item in found {
        let kind = item["kind"].as_str().unwrap_or("thing");
        let (name, namespace) = (text(item, "name"), text(item, "namespace"));
        let called = match namespace.as_str() {
            "" => format!("{kind} {name}"),
            _ => format!("{kind} {namespace}/{name}"),
        };
        let young = text(item, "creationTimestamp")
            .parse::<DateTime<Utc>>()
            .ok()
            .zip(work.since)
            .is_some_and(|(made, since)| made >= since);
        if young && (ours(&name) || ours(&namespace)) {
            let plain = PLAIN
                .iter()
                .any(|(group, kinds)| item["apiVersion"] == *group && kinds.contains(&kind));
            if !plain {
                return Err(format!("{called} may hold data"));
            }
            let volume = beside.iter().find(|b| {
                b["kind"] == "PersistentVolumeClaim" && b["metadata"]["namespace"] == *name
            });
            if let Some(volume) = volume.filter(|_| kind == "Namespace") {
                let claim = text(volume, "name");
                return Err(format!("{called} has a volume in it, {claim}"));
            }
            said.push(format!("{called} (made for {})", work.key));
            continue;
        }
        let Some(owner) = made_by(item).filter(|_| kind == "Pod") else {
            return Err(format!("{called} wasn't made for {}", work.key));
        };
        if t.force {
            return Err(format!("{called} is stopped without time to finish"));
        }
        let another = beside.iter().any(|b| {
            b["kind"] == "Pod"
                && made_by(b) == Some(owner)
                && !going.contains(&text(b, "uid"))
                && ready(b)
        });
        if ready(item) && !another {
            return Err(format!(
                "{called} is in use, and no other does its work meanwhile"
            ));
        }
        said.push(format!("{called} (the cluster makes it again)"));
    }
    if said.is_empty() {
        said.push(format!("only what {} makes itself", work.key));
    }
    Ok(said.join(", "))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{kube, refused};
    use super::super::{Kind, check};
    use super::*;
    use serde_json::json;

    fn target(line: &str) -> Option<Target> {
        let words: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        Target::read(&words)
    }

    fn work() -> Work<'static> {
        Work {
            key: "WP-12",
            since: "2027-01-01T20:14:00Z".parse().ok(),
        }
    }

    fn thing(api: &str, kind: &str, namespace: &str, name: &str, at: &str) -> Value {
        json!({"apiVersion": api, "kind": kind, "metadata": {
            "name": name, "namespace": namespace, "uid": format!("{namespace}/{name}"),
            "creationTimestamp": at}})
    }

    const AFTER: &str = "2027-01-01T20:17:15Z";
    const BEFORE: &str = "2026-11-01T08:00:00Z";

    fn replica(name: &str, ready: bool) -> Value {
        let mut pod = thing("v1", "Pod", "web", name, BEFORE);
        pod["metadata"]["ownerReferences"] = json!([{"apiVersion": "apps/v1", "kind": "ReplicaSet", "uid": "rs", "controller": true}]);
        pod["status"] = json!({"conditions": [
            {"type": "Ready", "status": if ready { "True" } else { "False" }}]});
        pod
    }

    #[test]
    fn a_key_is_the_whole_number() {
        for name in ["wp12-peek", "wp-12-x", "uz-wp12", "api_wp12", "WP-12"] {
            assert!(mentions(name, "WP-12"), "{name}");
        }
        for name in ["wp120-peek", "wp1-2", "swp12", "wp-112", "forgejo", ""] {
            assert!(!mentions(name, "WP-12"), "{name}");
        }
    }

    #[test]
    fn only_what_is_written_out_is_read() {
        for line in [
            "--context core -n kube-system delete pods -l app=wp12-peek --wait=false",
            "delete pod wp12-a wp12-b -n ci",
            "delete pod/wp12-a svc/wp12-a",
            "delete ns wp12-flood --ignore-not-found --timeout=60s",
            "delete pod wp12-a --grace-period=0 --force",
        ] {
            assert!(target(line).is_some(), "{line}");
        }
        for line in [
            "delete pod $P",
            "delete pod {}",
            "delete pod wp12-*",
            "delete pod",
            "delete pods --all",
            "delete pods -A -l app=wp12",
            "delete pods -l app!=wp12-peek",
            "delete pods -l app=wp12 -l app=forgejo",
            "delete -f wp12.yaml",
            "delete -k .",
            "--kubeconfig /tmp/x delete pod wp12-a",
            "--raw /api delete pod wp12-a",
            "delete pod/wp12-a forgejo",
        ] {
            assert_eq!(target(line), None, "{line}");
        }
    }

    #[test]
    fn what_the_package_made_goes() {
        let t = target("-n kube-system delete pods -l app=wp12-peek").unwrap();
        let pods = [
            thing("v1", "Pod", "kube-system", "wp12-peek-a", AFTER),
            thing("v1", "Pod", "kube-system", "wp12-peek-b", AFTER),
        ];
        let said = judge(&t, &pods, &[], &work()).unwrap();
        assert!(said.contains("Pod kube-system/wp12-peek-b"), "{said}");
        // Nothing there yet: the line makes it first.
        let t = target("-n rustfs delete pod wp12-probe").unwrap();
        assert!(judge(&t, &[], &[], &work()).is_ok());
    }

    #[test]
    fn what_was_there_before_or_holds_data_is_asked_about() {
        let named = target("-n web delete pod wp12-x").unwrap();
        let old = [thing("v1", "Pod", "web", "wp12-x", BEFORE)];
        assert!(judge(&named, &old, &[], &work()).is_err());
        // No first turn on the board: nothing is known to be younger.
        let young = [thing("v1", "Pod", "web", "wp12-x", AFTER)];
        let unknown = Work {
            key: "WP-12",
            since: None,
        };
        assert!(judge(&named, &young, &[], &unknown).is_err());

        let other = target("-n web delete deployment site").unwrap();
        let site = [thing("apps/v1", "Deployment", "web", "site", AFTER)];
        assert!(judge(&other, &site, &[], &work()).is_err());
        assert!(judge(&other, &[], &[], &work()).is_err());

        // Labelled like the package's, and somebody else's.
        let picked = target("-n web delete pod -l app=wp12-x").unwrap();
        let theirs = [thing("v1", "Pod", "web", "site", AFTER)];
        assert!(judge(&picked, &theirs, &[], &work()).is_err());
        let wide = target("-n web delete pod -l app=site").unwrap();
        assert!(judge(&wide, &[], &[], &work()).is_err());

        for (api, kind) in [
            ("v1", "PersistentVolumeClaim"),
            ("postgresql.cnpg.io/v1", "Cluster"),
        ] {
            let data = [thing(api, kind, "web", "wp12-x", AFTER)];
            let why = judge(&named, &data, &[], &work()).unwrap_err();
            assert!(why.contains("may hold data"), "{why}");
        }
    }

    #[test]
    fn a_namespace_goes_unless_it_has_a_volume() {
        let t = target("delete ns wp12-flood").unwrap();
        let ns = [thing("v1", "Namespace", "", "wp12-flood", AFTER)];
        assert!(judge(&t, &ns, &[], &work()).is_ok());
        let claim = thing("v1", "PersistentVolumeClaim", "wp12-flood", "db", AFTER);
        let why = judge(&t, &ns, &[claim], &work()).unwrap_err();
        assert!(why.contains("has a volume in it, db"), "{why}");
    }

    #[test]
    fn a_pod_that_comes_back_goes_while_another_works() {
        let t = target("-n web delete pod a").unwrap();
        let (a, b) = (replica("a", true), replica("b", true));
        let one = std::slice::from_ref(&a);
        assert!(judge(&t, one, &[a.clone(), b.clone()], &work()).is_ok());
        let why = judge(&t, one, one, &work()).unwrap_err();
        assert!(why.contains("is in use"), "{why}");
        let down = replica("b", false);
        assert!(judge(&t, one, &[a.clone(), down], &work()).is_err());
        // It does nothing as it is.
        let stuck = [replica("a", false)];
        assert!(judge(&t, &stuck, &stuck, &work()).is_ok());
        // All at once leaves none.
        let both = target("-n web delete pod a b").unwrap();
        let all = [a.clone(), b.clone()];
        assert!(judge(&both, &all, &all, &work()).is_err());
        let forced = target("-n web delete pod a --force").unwrap();
        assert!(judge(&forced, one, &all, &work()).is_err());
    }

    #[test]
    fn a_line_that_goes_elsewhere_is_not_looked_at() {
        let t = target("delete pod wp12-a").unwrap();
        for line in [
            "KUBECONFIG=/tmp/x kubectl delete pod wp12-a",
            "sudo bash -c 'kubectl delete pod wp12-a'",
            "kubectl config use-context t4 && kubectl delete pod wp12-a",
            "kubectl() { command kubectl --context t4 \"$@\"; }; kubectl delete pod wp12-a",
        ] {
            assert!(elsewhere(line, &t), "{line}");
        }
        assert!(!elsewhere("kubectl delete pod wp12-a; echo done", &t));
        let picked = target("delete pod -l app=wp12-a").unwrap();
        let line = "kubectl label pod site app=wp12-a; kubectl delete pod -l app=wp12-a";
        assert!(elsewhere(line, &picked));
    }

    /// The guard hands over what a command names, and nothing when part of
    /// it comes from somewhere else.
    #[test]
    fn the_guard_says_what_is_deleted() {
        for line in [
            "kubectl -n ci delete pod wp12-a",
            "echo x; for i in 1 2; do kubectl -n ci delete pod wp12-a --wait=false; done",
            "kubectl -n ci delete pod wp12-a 2>&1 | tail -2",
            "kubectl -n ci delete pod wp12-a >/dev/null 2>&1 || true",
        ] {
            assert_eq!(
                kube(line),
                [target("-n ci delete pod wp12-a").map(|t| t.what)],
                "{line}"
            );
        }
        for line in [
            "K='kubectl --context core'; $K delete ns wp12-x",
            "k() { kubectl --context core \"$@\"; }; k delete ns wp12-x",
            "N=wp12-x; kubectl delete ns $N",
            "echo forgejo | xargs kubectl delete ns wp12-x",
            "X=1 kubectl delete ns wp12-x",
            "ssh core kubectl delete ns wp12-x",
            "kubectl delete ns wp12-x $(cat names)",
            "helm uninstall wp12-x",
            "uz ws down wp12-x --purge",
        ] {
            refused(line, Kind::Kube);
            assert!(kube(line).contains(&None), "{line}");
        }
        // One that can be looked at doesn't hide one that can't.
        let line = "K=kubectl; $K delete ns forgejo; kubectl delete ns wp12-x";
        assert!(kube(line).contains(&None), "{line}");
        assert_eq!(
            check(
                "kubectl get ns",
                std::path::Path::new("/"),
                &super::super::Disk
            ),
            []
        );
    }
}
