// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Rotation (#102): new OS images, new server types, moves between
//! providers and locations, and no machine kept around too long.
//!
//! A node made by a group carries the hash of the group's template
//! ([`TEMPLATE_LABEL`]: image, server types, providers, locations). It's
//! out of date when the group's template hashes differently, or when it's
//! older than the group's `max_age` ([`out_of_date`]); `uz kube group
//! rotate` marks any node by hand
//! ([`REPLACE_ANNOTATION`](uz::kube::groups::REPLACE_ANNOTATION)). A node
//! made by hand carries no template and is rotated only when marked:
//! moving it may change what the world outside knows (#96).
//!
//! One node per group at a time, new before old ([`plan`]):
//!
//! 1. The first out-of-date node of a calm group (at its size, nothing
//!    dead, joining or being removed) is marked. Its Floating IPs may
//!    move to another node of the group from then on.
//! 2. Its successor is made where its volumes are ([`places_for`]),
//!    even in a location the template doesn't name any more, as long as
//!    the group still has that provider.
//! 3. Once the successor has been Ready for [`scaleup::SETTLE`] and the old
//!    node holds none of the group's Floating IPs, the old one is
//!    cordoned and marked [`ROTATING_ANNOTATION`]. Its single-pod services
//!    move first, one at a time, each Ready again before the next
//!    ([`moves`], #108); then the rest of its pods are evicted through the
//!    Eviction API, so PodDisruptionBudgets hold ([`step`]). Pods nothing
//!    makes again (a Job's, a bare one, one asking to keep its node) get
//!    [`ROTATE_WAIT`] to finish first.
//! 4. Once it's empty and its volumes are detached, its server and Node
//!    are deleted.
//!
//! Never rotated, only reported: a node holding a local volume (until its
//! data moves, #96); a node whose volumes no place of the group reaches
//! (moving that data is `uz kube volume move`, #106, never rotation); and a
//! node running pods on volumes outside the group's `rotate_window`, which
//! waits for it (single-pod services, #108). Controllers are marked the
//! same way and replaced by [`crate::decide::controller_changes`], keeping
//! etcd's quorum (#101).

use crate::decide::{
    self, Action, Lookup, Member, World, deleting, epoch, fenced, held_by, label, lookup, name,
    replacing, text,
};
use crate::moves;
use crate::placement::{self, Need, Place};
use crate::scaledown;
use crate::scaleup;
use serde_json::Value;
use std::collections::BTreeMap;
use uz::kube::groups::{
    self, GROUP_LABEL, Group, REGION_LABEL, SERVER_CLUSTER_LABEL, SERVER_GROUP_LABEL,
    TEMPLATE_LABEL,
};

/// On a node being rotated out: since when it's cordoned and drained
/// (seconds since the epoch).
pub const ROTATING_ANNOTATION: &str = "uzcode.ai/rotating";
/// How long pods that don't move by themselves get to finish on a node
/// being rotated out before they're evicted too.
pub const ROTATE_WAIT: i64 = 60 * 60;
/// A node being rotated out with nothing left on it whose volumes are
/// still attached this long after it was cordoned is deleted anyway.
pub const DETACH_FOR: i64 = 10 * 60;
/// Clocks differ: a server made this long before its node was marked
/// still counts as its successor.
const SKEW: i64 = 60;

/// Since when a node is being rotated out, if it is.
pub fn rotating(node: &Value) -> Option<i64> {
    let text = node["metadata"]["annotations"][ROTATING_ANNOTATION].as_str()?;
    Some(text.trim().parse().unwrap_or(0))
}

fn made(node: &Value) -> Option<i64> {
    text(node, &["metadata", "creationTimestamp"]).and_then(epoch)
}

/// Why a node of `group` is out of date, if it is: made from another
/// template, or older than `max_age`. Never for a node made by hand.
pub fn out_of_date(group: &Group, node: &Value, now: i64) -> Option<String> {
    let template = label(node, TEMPLATE_LABEL)?;
    groups::stale(group, template, (now - made(node)?).max(0) as u64)
}

fn pod_name(pod: &Value) -> String {
    format!(
        "{}/{}",
        text(pod, &["metadata", "namespace"]).unwrap_or_default(),
        name(pod)
    )
}

fn terminating(pod: &Value) -> bool {
    pod["metadata"]["deletionTimestamp"].is_string()
}

/// Where the successor of `node` may go, best first: where its volumes
/// are, among the group's places ([`placement::choose`]). A volume in a
/// location the template doesn't name any more keeps the successor there,
/// at the node's own provider, if the group still has it: data leaves a
/// place only by being moved (#106). `Err` says why no place will do.
pub fn places_for(
    group_name: &str,
    group: &Group,
    node: &Value,
    needs: &[Need],
    mine: &[Member],
) -> Result<Vec<Place>, String> {
    let others: Vec<&Member> = mine.iter().filter(|m| m.name != name(node)).collect();
    let uncovered: Vec<Need> = needs
        .iter()
        .filter(|n| !n.local())
        .filter(|n| {
            !others
                .iter()
                .any(|m| m.takes_pods.as_ref().is_some_and(|l| n.met_by(l)))
        })
        .cloned()
        .collect();
    let count = |location: &str| others.iter().filter(|m| m.location == location).count();
    let why = match placement::choose(group_name, group, count, needs, &uncovered) {
        Ok(places) => return Ok(places),
        Err(why) => why,
    };
    let here = decide::provider_of(node).zip(label(node, REGION_LABEL));
    if let Some((provider, location)) = here
        && group.providers.iter().any(|o| o.name == provider)
        && group.ips_reach(provider, location)
    {
        let labels = placement::labels_at(group_name, group, provider, location);
        if uncovered.iter().all(|n| n.met_by(&labels)) {
            return Ok(vec![(provider.to_string(), location.to_string())]);
        }
    }
    Err(why)
}

/// Whether `node` may be rotated now, and where its successor goes; else
/// why not, as a report's reason and message.
fn turn_of(
    world: &World,
    pods_on: &BTreeMap<&str, Vec<&Value>>,
    group_name: &str,
    group: &Group,
    node: &Value,
    mine: &[Member],
    why: &str,
) -> Result<Vec<Place>, (&'static str, String)> {
    let node_name = name(node);
    let report = |reason: &'static str, message: String| (reason, message);
    let local = scaledown::local_volumes(node, &world.pvs);
    if !local.is_empty() {
        return Err(report(
            "RotationBlocked",
            format!(
                "{node_name} is out of date ({why}), and holds local volume {}: it isn't \
                 rotated until that data moves to a volume that can follow it (#96)",
                local.join(", ")
            ),
        ));
    }
    let pods: Vec<&Value> = pods_on
        .get(node_name)
        .into_iter()
        .flatten()
        .copied()
        .filter(|p| !decide::finished(p))
        .collect();
    let needs: Vec<Need> = placement::needs_of(&pods, &world.pvcs, &world.pvs, &world.classes)
        .into_iter()
        .filter(|n| !n.local())
        .collect();
    let window = group.rotate_window.as_deref();
    if !needs.is_empty() && !groups::in_window(window, world.now) {
        let mut on: Vec<String> = needs.iter().map(|n| n.pod.clone()).collect();
        on.dedup();
        return Err(report(
            "RotationWaits",
            format!(
                "{node_name} is out of date ({why}) and runs {} on volumes, which can't run \
                 twice: it's rotated in {group_name}'s rotate_window, {} UTC",
                on.join(", "),
                window.unwrap_or_default()
            ),
        ));
    }
    places_for(group_name, group, node, &needs, mine).map_err(|e| {
        report(
            "RotationBlocked",
            format!(
                "{node_name} is out of date ({why}), and its successor has nowhere to go: {e}; \
                 its data moves by {}, never by rotation",
                move_hint(world, group, &needs)
            ),
        )
    })
}

/// The `uz kube volume move` that takes the data behind `needs` to the
/// group's first place, for the report of a node rotation can't move.
fn move_hint(world: &World, group: &Group, needs: &[Need]) -> String {
    let mut claims: Vec<String> = needs
        .iter()
        .filter_map(|n| {
            world
                .pvcs
                .iter()
                .find(|c| c["spec"]["volumeName"] == n.volume.as_str())
        })
        .filter_map(|c| {
            let m = &c["metadata"];
            Some(format!(
                "{}/{}",
                m["namespace"].as_str()?,
                m["name"].as_str()?
            ))
        })
        .collect();
    claims.sort();
    claims.dedup();
    let to = placement::places(group)
        .into_iter()
        .next()
        .map(|(_, location)| location)
        .unwrap_or_else(|| "LOCATION".into());
    if claims.is_empty() {
        return format!("`uz kube volume move NAMESPACE/CLAIM --to {to}`");
    }
    claims
        .iter()
        .map(|c| format!("`uz kube volume move {c} --to {to}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Why a marked or out-of-date node is rotated, for people.
fn reason(group: &Group, node: &Value, now: i64) -> String {
    out_of_date(group, node, now).unwrap_or_else(|| "marked to be replaced".into())
}

/// What a worker or ingress group does next to rotate its nodes, and
/// whether a rotation is under way in it (no idle node goes meanwhile).
/// Nothing while a node of it is being rotated out ([`step`] does that),
/// or while `busy` (a node of it dead, dying or being removed).
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan(
    world: &World,
    servers: &BTreeMap<String, Option<Vec<cloud::Server>>>,
    pods_on: &BTreeMap<&str, Vec<&Value>>,
    group_name: &str,
    group: &Group,
    mine: &[Member],
    busy: bool,
) -> (Vec<Action>, bool) {
    let nodes: Vec<&Value> = world
        .nodes
        .iter()
        .filter(|n| label(n, GROUP_LABEL) == Some(group_name))
        .filter(|n| !fenced(n) && !deleting(n))
        .collect();
    if nodes.iter().any(|n| rotating(n).is_some()) {
        return (Vec::new(), true);
    }
    let mut marked: Vec<&Value> = nodes
        .iter()
        .copied()
        .filter(|n| replacing(n).is_some() && scaledown::removing(n).is_none())
        .collect();
    marked.sort_by_key(|n| (replacing(n), name(n)));
    let wanted = group.floor() as usize;
    // Every provider has to answer, or a successor made last round
    // wouldn't be seen and another would be made.
    let blind = servers.values().any(Option::is_none);
    if busy || blind || mine.len() < wanted {
        return (Vec::new(), !marked.is_empty());
    }
    let mut reports = Vec::new();
    let mut current = None;
    for n in &marked {
        match turn_of(
            world,
            pods_on,
            group_name,
            group,
            n,
            mine,
            &reason(group, n, world.now),
        ) {
            Ok(places) => {
                current = Some((*n, places));
                break;
            }
            Err((reason, message)) => reports.push(Action::Report {
                group: group_name.into(),
                reason,
                message,
            }),
        }
    }
    let Some((old, places)) = current else {
        // None marked that may go: the first out-of-date node that may.
        if mine.iter().any(|m| m.coming_up) {
            return (reports, false);
        }
        let mut stale: Vec<(&Value, String)> = nodes
            .iter()
            .copied()
            .filter(|n| replacing(n).is_none() && scaledown::removing(n).is_none())
            .filter(|n| decide::readiness(n).0 && n["spec"]["unschedulable"] != true)
            .filter_map(|n| Some((n, out_of_date(group, n, world.now)?)))
            .collect();
        // Another template first, then the oldest.
        let template = group.template();
        stale.sort_by_key(|(n, _)| {
            (
                label(n, TEMPLATE_LABEL) == Some(&template),
                made(n),
                name(n),
            )
        });
        for (n, why) in stale {
            match turn_of(world, pods_on, group_name, group, n, mine, &why) {
                Ok(_) => {
                    reports.insert(
                        0,
                        Action::MarkReplace {
                            group: group_name.into(),
                            node: name(n).into(),
                            why,
                        },
                    );
                    return (reports, true);
                }
                Err((reason, message)) => reports.push(Action::Report {
                    group: group_name.into(),
                    reason,
                    message,
                }),
            }
        }
        return (reports, false);
    };

    let old_name = name(old);
    let why = reason(group, old, world.now);
    let since = replacing(old).unwrap_or(world.now) - SKEW;
    // Its successor: a node of the group made since it was marked, or a
    // server of the group made since and still joining.
    let successor = nodes.iter().copied().find(|n| {
        name(n) != old_name && replacing(n).is_none() && made(n).is_some_and(|t| t >= since)
    });
    let joining = servers.values().flatten().flatten().any(|s| {
        s.labels.get(SERVER_GROUP_LABEL).map(String::as_str) == Some(group_name)
            && s.labels.get(SERVER_CLUSTER_LABEL) == Some(&world.cluster_id)
            && !world.nodes.iter().any(|n| name(n) == s.name)
            && s.created
                .as_deref()
                .and_then(epoch)
                .or_else(|| {
                    world
                        .first_seen
                        .get(&format!("{}/{}", s.provider, s.id))
                        .copied()
                })
                .is_some_and(|t| t >= since)
    });
    let Some(new) = successor else {
        if joining {
            return (reports, true);
        }
        reports.insert(
            0,
            Action::Create {
                group: group_name.into(),
                places,
                why: format!(
                    "{old_name} is out of date ({why}): its successor comes up first, then it's \
                     drained and deleted"
                ),
                cause: "rotate",
            },
        );
        return (reports, true);
    };
    let (ready, ready_since) = decide::readiness(new);
    let settled = ready
        && new["spec"]["unschedulable"] != true
        && ready_since.is_none_or(|t| world.now - t >= scaleup::SETTLE);
    if !settled {
        return (reports, true);
    }
    if let Lookup::Found(s) = lookup(old, servers) {
        let ips = held_by(world, group, &s);
        if !ips.is_empty() {
            reports.insert(
                0,
                Action::Report {
                    group: group_name.into(),
                    reason: "Handover",
                    message: format!(
                        "{old_name} is being rotated and holds {}: they move to {} first",
                        ips.join(", "),
                        name(new)
                    ),
                },
            );
            return (reports, true);
        }
    }
    let on_old: Vec<&Value> = pods_on.get(old_name).cloned().unwrap_or_default();
    // Single-pod services go first, one at a time ([`step`]): nothing is
    // evicted with the cordon then.
    let pods: Vec<String> = if moves::singles(&on_old, world).is_empty() {
        on_old
            .iter()
            .copied()
            .filter(|p| !decide::node_bound(p) && !decide::finished(p) && !terminating(p))
            .filter(|p| scaledown::movable(p))
            .map(pod_name)
            .collect()
    } else {
        Vec::new()
    };
    reports.insert(
        0,
        Action::Rotate {
            group: group_name.into(),
            node: old_name.into(),
            successor: name(new).into(),
            pods,
        },
    );
    (reports, true)
}

/// What to do next with a node being rotated out (cordoned, its successor
/// Ready): move its single-pod services one at a time ([`moves::next`]),
/// then evict what moves, give the rest [`ROTATE_WAIT`] to finish, and
/// once it's empty and its volumes are detached (or [`DETACH_FOR`] has
/// passed), delete its server and Node.
pub(crate) fn step(
    world: &World,
    group_name: &str,
    group: &Group,
    node: &Value,
    pods: &[&Value],
    server: &Lookup,
) -> Vec<Action> {
    let node_name = name(node);
    let since = rotating(node).unwrap_or(world.now);
    let left: Vec<&Value> = scaledown::to_move(pods);
    let attached = world
        .attachments
        .iter()
        .any(|a| a["spec"]["nodeName"] == node_name);
    // A single-pod service on its way is seen back before the node goes,
    // so its gap is measured.
    if let Some(next) = moves::next(world, group_name, group, node, pods) {
        return next;
    }
    if left.is_empty() && (!attached || world.now - since > DETACH_FOR) {
        let took = replacing(node).map(|t| world.now - t);
        return match server {
            Lookup::Found(s) => vec![Action::Rotated {
                group: group_name.into(),
                node: node_name.into(),
                server: Some(s.clone()),
                took,
            }],
            Lookup::Gone => vec![Action::Rotated {
                group: group_name.into(),
                node: node_name.into(),
                server: None,
                took,
            }],
            Lookup::Unknown => vec![Action::Report {
                group: group_name.into(),
                reason: "ProviderUnreachable",
                message: format!(
                    "{node_name} is rotated out and empty, but its server can't be looked up to \
                     delete it; trying again"
                ),
            }],
        };
    }
    let waited = world.now - since > ROTATE_WAIT;
    let evict: Vec<String> = left
        .iter()
        .filter(|p| !terminating(p) && (scaledown::movable(p) || waited))
        .map(|p| pod_name(p))
        .collect();
    let waiting: Vec<String> = left
        .iter()
        .filter(|p| !scaledown::movable(p) && !waited)
        .map(|p| pod_name(p))
        .collect();
    let mut out = Vec::new();
    if !evict.is_empty() {
        out.push(Action::Drain {
            group: group_name.into(),
            node: node_name.into(),
            pods: evict,
        });
    }
    if !waiting.is_empty() {
        out.push(Action::Report {
            group: group_name.into(),
            reason: "RotationWaits",
            message: format!(
                "{node_name} is being rotated out; {} won't be made again elsewhere (a Job's, a \
                 bare pod, or asking to keep its node), so {} {}m to finish before {} evicted",
                waiting.join(", "),
                if waiting.len() == 1 {
                    "it gets"
                } else {
                    "they get"
                },
                ROTATE_WAIT / 60,
                if waiting.len() == 1 {
                    "it's"
                } else {
                    "they're"
                },
            ),
        });
    }
    out
}

/// The controllers' next rotation, when they're calm (#101 replaces the
/// one marked): the first group-made controller out of date, another
/// template first, then the oldest. One holding a local volume is
/// reported instead.
pub(crate) fn controllers(
    world: &World,
    group_name: &str,
    group: &Group,
    nodes: &[&Value],
) -> Vec<Action> {
    let template = group.template();
    let mut stale: Vec<(&Value, String)> = nodes
        .iter()
        .copied()
        .filter(|n| !deleting(n))
        .filter_map(|n| Some((n, out_of_date(group, n, world.now)?)))
        .collect();
    stale.sort_by_key(|(n, _)| {
        (
            label(n, TEMPLATE_LABEL) == Some(&template),
            made(n),
            name(n),
        )
    });
    let mut reports = Vec::new();
    for (n, why) in stale {
        let local = scaledown::local_volumes(n, &world.pvs);
        if !local.is_empty() {
            reports.push(Action::Report {
                group: group_name.into(),
                reason: "RotationBlocked",
                message: format!(
                    "{} is out of date ({why}), and holds local volume {}: it isn't rotated \
                     until that data moves (#96)",
                    name(n),
                    local.join(", ")
                ),
            });
            continue;
        }
        return vec![Action::MarkReplace {
            group: group_name.into(),
            node: name(n).into(),
            why,
        }];
    }
    reports
}
