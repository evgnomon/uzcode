// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The node groups (ADR-0002), for the console's Groups page (#97).
//!
//! The autoscaler says how each group is doing in its status ConfigMap
//! ([`STATUS`]: the nodes, their state and age, whether they're up to
//! date, the cost, its recent decisions). A registered controller hands it
//! to the API on its relay socket, as `{"type": "groups", "cluster_id":
//! "...", "status": {...}}` (`null` when the cluster has no autoscaler),
//! whenever it changes.
//!
//! The console rotates a group, or one node of it, through the same
//! socket: `{"type": "group", "request": 9, "group": "ci", "node": "ci-x",
//! "do": "rotate"}` (no `node` for all of them) marks the nodes out of date
//! as `uz kube group rotate` does, and the autoscaler replaces them one at
//! a time, new before old.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::error::{Context, Result};
use crate::kube_groups::{CONFIG, CONFIG_KEY, NAMESPACE};
use crate::relay::kubectl;

/// The autoscaler's status ConfigMap and its key
/// (`uz::kube::groups::{STATUS, STATUS_KEY}`).
pub const STATUS: &str = "node-groups-status";
pub const STATUS_KEY: &str = "status.json";
/// The label naming a node's group, and the annotation that marks it to
/// be rotated (`uz::kube::groups::{GROUP_LABEL, REPLACE_ANNOTATION}`).
const GROUP_LABEL: &str = "uzcode.ai/group";
const REPLACE_ANNOTATION: &str = "uzcode.ai/replace";

/// A ConfigMap's JSON under `key`, `None` when it or the key isn't there.
fn config_json(name: &str, key: &str) -> Result<Option<Value>> {
    let found = kubectl(&[
        "get",
        "configmap",
        name,
        "-n",
        NAMESPACE,
        "--ignore-not-found",
        "-o",
        "json",
    ])?;
    if found.trim().is_empty() {
        return Ok(None);
    }
    let config: Value = serde_json::from_str(&found).with_ctx(|| format!("read {name}"))?;
    Ok(config["data"][key]
        .as_str()
        .and_then(|text| serde_json::from_str(text).ok()))
}

/// What the API is told about the groups of cluster `cluster`.
pub fn listing(cluster: &str) -> Result<Value> {
    let status = config_json(STATUS, STATUS_KEY)?;
    Ok(json!({"type": "groups", "cluster_id": cluster, "status": status}))
}

/// A name `uz kube group` and Kubernetes take: a DNS label.
fn valid(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

/// The nodes of `group` to mark, from a `kubectl get nodes -o json` list:
/// `only` that one, else all of them, leaving out those marked already.
/// `Err` says why there's nothing to mark.
pub fn to_mark(nodes: &Value, group: &str, only: Option<&str>) -> Result<Vec<String>> {
    let members: Vec<&Value> = nodes["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|n| n["metadata"]["labels"][GROUP_LABEL] == group)
        .collect();
    let chosen: Vec<&Value> = match only {
        Some(name) => {
            let n = members
                .iter()
                .find(|n| n["metadata"]["name"] == name)
                .ok_or_else(|| err!("{name} is no node of {group}"))?;
            vec![*n]
        }
        None => members,
    };
    if chosen.is_empty() {
        bail!("{group} has no nodes");
    }
    let unmarked: Vec<String> = chosen
        .iter()
        .filter(|n| !n["metadata"]["annotations"][REPLACE_ANNOTATION].is_string())
        .filter_map(|n| n["metadata"]["name"].as_str().map(str::to_string))
        .collect();
    if unmarked.is_empty() {
        bail!(
            "{} being rotated already",
            match only {
                Some(name) => format!("{name} is"),
                None => format!("{group}'s nodes are"),
            }
        );
    }
    Ok(unmarked)
}

/// Mark `group`'s nodes (or only `node`) out of date, as `uz kube group
/// rotate` does; the autoscaler rotates them one at a time.
pub fn rotate(group: &str, node: Option<&str>) -> Result<()> {
    if !valid(group) || node.is_some_and(|n| !valid(n)) {
        bail!("that's no group or node name");
    }
    let groups = config_json(CONFIG, CONFIG_KEY)?
        .ok_or_else(|| err!("this cluster has no node groups yet"))?;
    let role = groups[group]["role"]
        .as_str()
        .ok_or_else(|| err!("this cluster has no group {group}"))?;
    if role == "bastion" {
        bail!("the bastion is replaced on its own, without the cluster");
    }
    let selector = format!("{GROUP_LABEL}={group}");
    let nodes: Value =
        serde_json::from_str(&kubectl(&["get", "nodes", "-l", &selector, "-o", "json"])?)
            .ctx("read the nodes")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let note = format!("{REPLACE_ANNOTATION}={now}");
    for name in to_mark(&nodes, group, node)? {
        kubectl(&["annotate", "node", &name, &note])?;
        eprintln!("relay: {name} of {group} is marked out of date, as the console asked");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nodes() -> Value {
        json!({"items": [
            {"metadata": {"name": "ci-a", "labels": {GROUP_LABEL: "ci"}}},
            {"metadata": {"name": "ci-b", "labels": {GROUP_LABEL: "ci"},
                          "annotations": {REPLACE_ANNOTATION: "1"}}},
            {"metadata": {"name": "w-a", "labels": {GROUP_LABEL: "workers"}}},
        ]})
    }

    #[test]
    fn rotating_a_group_marks_its_nodes_not_yet_marked() {
        assert_eq!(to_mark(&nodes(), "ci", None).unwrap(), ["ci-a"]);
        assert_eq!(to_mark(&nodes(), "ci", Some("ci-a")).unwrap(), ["ci-a"]);
        let again = to_mark(&nodes(), "ci", Some("ci-b")).unwrap_err();
        assert!(again.to_string().contains("being rotated already"));
        let other = to_mark(&nodes(), "ci", Some("w-a")).unwrap_err();
        assert!(other.to_string().contains("no node of ci"));
        assert!(to_mark(&nodes(), "ingress", None).is_err());
    }

    #[test]
    fn names_are_dns_labels() {
        assert!(valid("ci-3c83qa"));
        assert!(!valid("ci,x=y"));
        assert!(!valid("-ci"));
        assert!(!valid(""));
    }
}
