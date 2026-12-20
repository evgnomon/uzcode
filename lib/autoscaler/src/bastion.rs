// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The bastion's group (#111): a group of one, but no node. Its server
//! carries keys your machines know (its WireGuard key, SSH host keys and
//! gateway), so a new one comes up with the same ones, from what `uz
//! bastion apply` delivered ([`World::bastion_bundles`]), and takes over
//! the group's Floating IP, its endpoint, which every peer and allow-list
//! names.
//!
//! The bastion is the server holding that IP. It's replaced add first:
//!
//! 1. a new server of the group is made when the holder is gone (the IP
//!    is free), powered off, or out of date (its template, or older than
//!    the group's `max_age`), and none is coming up already;
//! 2. it checks in once its tunnel and sshd are up
//!    ([`World::checkins`]); only once what it says matches the keys in
//!    the vault does the IP move to it ([`Action::Assign`]);
//! 3. then the old one goes ([`Action::DeleteBastion`]), as does a new one
//!    that never checked in within [`ORPHAN_AFTER`]. After such a miss, a
//!    bastion that still serves (one only out of date) gets its next try
//!    [`RETRY_AFTER`] later, so a release that can't check in doesn't make
//!    a server every few minutes; one that's gone or off is tried again at
//!    once.
//!
//! A holder that isn't a server of the group (one made by hand, before
//! #122) is left alone.

use crate::decide::{Action, ORPHAN_AFTER, ServerRef, World, epoch};
use crate::placement;
use std::collections::BTreeMap;
use uz::kube::groups::{
    CheckIn, Group, Purpose, Role, SERVER_CLUSTER_LABEL, SERVER_GROUP_LABEL, SERVER_TEMPLATE_LABEL,
    parse_duration,
};

/// How long after a new bastion never checked in another is made, while
/// the old one still serves.
pub const RETRY_AFTER: i64 = 60 * 60;

/// How old a server is, as its provider says, else since first seen.
fn age(world: &World, s: &cloud::Server) -> i64 {
    let made = s
        .created
        .as_deref()
        .and_then(epoch)
        .or_else(|| {
            world
                .first_seen
                .get(&format!("{}/{}", s.provider, s.id))
                .copied()
        })
        .unwrap_or(world.now);
    world.now - made
}

fn off(s: &cloud::Server) -> bool {
    matches!(s.status.as_str(), "off" | "stopped")
}

/// Why the bastion `s` of `group` is to be replaced, if it is.
fn stale(world: &World, group: &Group, s: &cloud::Server) -> Option<String> {
    if off(s) {
        return Some("its server is off".into());
    }
    let template = group.template();
    match s.labels.get(SERVER_TEMPLATE_LABEL) {
        Some(t) if *t != template => {
            return Some(format!("its template is {t}, the group's {template}"));
        }
        _ => {}
    }
    let max_age = parse_duration(&group.max_age).unwrap_or(u64::MAX) as i64;
    let age = age(world, s);
    (age > max_age).then(|| {
        format!(
            "it's {} old, past the group's max_age ({})",
            uz::kube::groups::age_text(age as u64),
            group.max_age
        )
    })
}

/// Whether any bastion group has a new server on its way up, so the next
/// round comes sooner and the IP moves seconds after it checks in.
pub fn coming(world: &World) -> bool {
    world
        .groups
        .iter()
        .filter(|(_, g)| g.role == Role::Bastion)
        .any(|(name, _)| {
            servers_of(world, name)
                .iter()
                .any(|s| !world.checkins.contains_key(&s.name) && age(world, s) <= ORPHAN_AFTER)
        })
}

/// The group's servers at their providers: made by the autoscaler, for
/// this cluster.
fn servers_of<'a>(world: &'a World, group_name: &str) -> Vec<&'a cloud::Server> {
    world
        .servers
        .values()
        .flatten()
        .flatten()
        .filter(|s| {
            !world.cluster_id.is_empty()
                && s.labels.get(SERVER_CLUSTER_LABEL) == Some(&world.cluster_id)
                && s.labels.get(SERVER_GROUP_LABEL).map(String::as_str) == Some(group_name)
        })
        .collect()
}

/// What each bastion group does next.
pub fn changes(world: &World) -> Vec<Action> {
    world
        .groups
        .iter()
        .filter(|(_, g)| g.role == Role::Bastion)
        .flat_map(|(name, group)| group_changes(world, name, group))
        .collect()
}

fn group_changes(world: &World, group_name: &str, group: &Group) -> Vec<Action> {
    let report = |reason: &'static str, message: String| Action::Report {
        group: group_name.into(),
        reason,
        message,
    };
    let Some(ip) = group
        .floating_ips
        .iter()
        .find(|ip| ip.purpose == Purpose::Bastion && !ip.ip.is_empty())
    else {
        return vec![report(
            "NoFloatingIp",
            format!(
                "{group_name} has no bastion Floating IP with an address, so a new bastion \
                 couldn't take its place; `uz kube group apply` makes the one groups.yaml lists"
            ),
        )];
    };
    let Some((provider, _)) = group.ip_home(ip) else {
        return Vec::new();
    };
    // Nothing changes while the provider can't say where the IP is, or
    // which servers there are.
    let (Some(Some(ips)), Some(Some(servers))) = (
        world.floating_ips.get(&provider),
        world.servers.get(&provider),
    ) else {
        return vec![report(
            "ProviderUnreachable",
            format!(
                "{provider} can't be asked where the bastion's IP {} is; trying again",
                ip.ip
            ),
        )];
    };
    let Some(found) = ips.iter().find(|f| f.ip == ip.ip) else {
        return vec![report(
            "FloatingIpMissing",
            format!(
                "Floating IP {} for bastion isn't one of {provider}'s; `uz kube group apply` \
                 makes the ones groups.yaml lists without an address",
                ip.ip
            ),
        )];
    };
    let mine = servers_of(world, group_name);
    let holder = found
        .server
        .as_deref()
        .and_then(|id| servers.iter().find(|s| s.id == id));
    if let Some(h) = holder
        && !mine.iter().any(|s| s.id == h.id)
    {
        return vec![report(
            "HandMade",
            format!(
                "{} holds {}, and isn't a server of {group_name}: it isn't replaced (#122 moves \
                 the IP to a group-made bastion)",
                h.name, ip.ip
            ),
        )];
    }
    let expected = world
        .bastion_bundles
        .get(group_name)
        .map(|stored| CheckIn::expected(stored));
    let checked_in = |s: &cloud::Server| -> bool {
        match (world.checkins.get(&s.name), &expected) {
            (Some(said), Some(Ok(want))) => said.matches(want),
            _ => false,
        }
    };
    let others: Vec<&cloud::Server> = mine
        .iter()
        .copied()
        .filter(|s| Some(s.id.as_str()) != holder.map(|h| h.id.as_str()))
        .collect();
    let mut out = Vec::new();

    // Why the bastion needs another server, if it does.
    let why = match holder {
        None => Some(format!("{} is on no server", ip.ip)),
        Some(h) => stale(world, group, h).map(|why| format!("{} is to be replaced: {why}", h.name)),
    };
    let Some(why) = why else {
        // The holder serves and is up to date: the others go, the one it
        // replaced and any that came up for nothing.
        for s in others {
            out.push(Action::DeleteBastion {
                group: group_name.into(),
                server: ServerRef::of(s),
                missed: false,
                why: format!(
                    "{} holds {} now",
                    holder.map(|h| h.name.as_str()).unwrap_or_default(),
                    ip.ip
                ),
            });
        }
        return out;
    };

    // A new one that checked in with the right keys takes the IP: the
    // newest, if more did.
    let ready = others
        .iter()
        .filter(|s| !off(s) && checked_in(s) && stale(world, group, s).is_none())
        .min_by_key(|s| age(world, s));
    if let Some(new) = ready {
        out.push(Action::Assign {
            group: group_name.into(),
            ip: ip.ip.clone(),
            ip_id: found.id.clone(),
            purpose: Purpose::Bastion.name(),
            node: new.name.clone(),
            server: ServerRef::of(new),
            from: holder.map(|h| h.name.clone()),
        });
        return out;
    }

    // One that never checked in goes; one still coming up is waited for.
    let mut waiting = Vec::new();
    for s in &others {
        let a = age(world, s);
        if a > ORPHAN_AFTER || off(s) {
            let what = match world.checkins.get(&s.name) {
                Some(_) => "checked in with other keys than the vault's".to_string(),
                None => format!("never checked in in {}m", a / 60),
            };
            out.push(Action::DeleteBastion {
                group: group_name.into(),
                server: ServerRef::of(s),
                why: what,
                missed: true,
            });
        } else {
            waiting.push(s.name.as_str());
        }
    }
    if !waiting.is_empty() {
        out.push(report(
            "BastionComing",
            format!(
                "{why}; waiting for {} to check in with its keys",
                waiting.join(", ")
            ),
        ));
        return out;
    }

    // None on its way: make one, with the keys from the vault; after a
    // miss, not yet while the old one still serves.
    let serving = holder.is_some_and(|h| !off(h));
    let missed = world
        .bastion_misses
        .get(group_name)
        .copied()
        .filter(|t| world.now - t < RETRY_AFTER);
    if serving && let Some(t) = missed {
        out.push(report(
            "BastionRetry",
            format!(
                "{why}; the last new bastion never checked in, so the next comes {}m after it, \
                 while this one still serves",
                (RETRY_AFTER - (world.now - t)).max(0) / 60
            ),
        ));
        return out;
    }
    match expected {
        None => out.push(report(
            "NoKeys",
            format!(
                "{why}, and the cluster has no keys for a new bastion; `uz kube group apply` \
                 delivers them (`uz bastion apply`)"
            ),
        )),
        Some(Err(e)) => out.push(report(
            "NoKeys",
            format!("{why}, and the keys for a new bastion don't read: {e:#}"),
        )),
        Some(Ok(_)) => {
            let count = |location: &str| mine.iter().filter(|s| s.location == location).count();
            match placement::choose(group_name, group, count, &[], &[]) {
                Ok(places) => out.push(Action::Create {
                    group: group_name.into(),
                    places,
                    why: format!("{why}: a new bastion comes up with its keys first"),
                    cause: if holder.is_some() { "replace" } else { "size" },
                }),
                Err(e) => out.push(report(
                    "NoPlace",
                    format!("{why}, and there's no place for a new bastion: {e}"),
                )),
            }
        }
    }
    out
}

/// The check-ins in the [`uz::kube::groups::BASTION_READY`] ConfigMap's
/// data, by server name; one that doesn't read is left out.
pub fn checkins(data: &BTreeMap<String, String>) -> BTreeMap<String, CheckIn> {
    data.iter()
        .filter_map(|(name, text)| Some((name.clone(), serde_json::from_str(text).ok()?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const STORED: &str = "host = \"bastion\"\n[mesh]\nprivate_key = \"priv\"\npublic_key = \
                          \"wgpub=\"\nconfig = \"\"\n[ssh.host_keys]\nssh_host_ed25519_key = \
                          \"x\"\n\"ssh_host_ed25519_key.pub\" = \"ssh-ed25519 AAAA\"\n";
    const NOW: i64 = 1_800_000_000;
    const IP: &str = "198.51.100.7";

    fn group() -> Group {
        serde_json::from_value(json!({
            "role": "bastion",
            "providers": [{"name": "upcloud", "server_type": "1xCPU-1GB", "locations": ["dk-cph1"]}],
            "size": 1,
            "floating_ips": [{"ip": IP, "for": "bastion", "provider": "upcloud", "location": "dk-cph1"}],
        }))
        .unwrap()
    }

    fn server(id: &str, name: &str, age: i64, status: &str) -> cloud::Server {
        cloud::Server {
            provider: "upcloud".into(),
            id: id.into(),
            name: name.into(),
            status: status.into(),
            location: "dk-cph1".into(),
            labels: [
                (SERVER_CLUSTER_LABEL.to_string(), "c1".to_string()),
                (SERVER_GROUP_LABEL.to_string(), "bastion".to_string()),
                (SERVER_TEMPLATE_LABEL.to_string(), group().template()),
            ]
            .into(),
            created: Some(
                chrono::DateTime::from_timestamp(NOW - age, 0)
                    .unwrap()
                    .to_rfc3339(),
            ),
            ..cloud::Server::default()
        }
    }

    fn world(servers: Vec<cloud::Server>, holder: Option<&str>) -> World {
        let ip = cloud::FloatingIp {
            provider: "upcloud".into(),
            id: IP.into(),
            ip: IP.into(),
            server: holder.map(str::to_string),
            location: "dk-cph1".into(),
            network_zone: "dk-cph1".into(),
            ..cloud::FloatingIp::default()
        };
        World {
            now: NOW,
            cluster_id: "c1".into(),
            groups: [("bastion".to_string(), group())].into(),
            servers: [("upcloud".to_string(), Some(servers))].into(),
            floating_ips: [("upcloud".to_string(), Some(vec![ip]))].into(),
            bastion_bundles: [("bastion".to_string(), STORED.to_string())].into(),
            ..World::default()
        }
    }

    fn checked_in(w: &mut World, name: &str, wireguard: &str) {
        w.checkins.insert(
            name.into(),
            CheckIn {
                wireguard: wireguard.into(),
                ssh: vec!["ssh-ed25519 AAAA".into()],
                at: 1,
            },
        );
    }

    fn kinds(actions: &[Action]) -> Vec<String> {
        actions
            .iter()
            .map(|a| match a {
                Action::Create { cause, .. } => format!("create:{cause}"),
                Action::Assign { node, from, .. } => {
                    format!("assign:{node}:{}", from.clone().unwrap_or_default())
                }
                Action::DeleteBastion { server, .. } => format!("delete:{}", server.name),
                Action::Report { reason, .. } => format!("report:{reason}"),
                other => format!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_serving_bastion_is_left_alone() {
        let w = world(vec![server("1", "bastion-a", 3600, "started")], Some("1"));
        assert!(changes(&w).is_empty());
        assert!(!coming(&w));
    }

    #[test]
    fn a_deleted_bastion_comes_back_add_first_on_its_ip() {
        // Its server deleted: the IP is free, and a new one is made.
        let w = world(vec![], None);
        let a = changes(&w);
        assert_eq!(kinds(&a), ["create:size"]);
        let Action::Create { places, .. } = &a[0] else {
            unreachable!()
        };
        assert_eq!(places[0], ("upcloud".to_string(), "dk-cph1".to_string()));

        // Coming up: waited for, not made twice.
        let mut w = world(vec![server("2", "bastion-b", 120, "started")], None);
        assert_eq!(kinds(&changes(&w)), ["report:BastionComing"]);
        assert!(coming(&w));

        // Checked in with other keys: not given the IP.
        checked_in(&mut w, "bastion-b", "stranger=");
        assert_eq!(kinds(&changes(&w)), ["report:BastionComing"]);

        // With the vault's keys: it takes the IP.
        checked_in(&mut w, "bastion-b", "wgpub=");
        assert_eq!(kinds(&changes(&w)), ["assign:bastion-b:"]);
        assert!(!coming(&w));
    }

    #[test]
    fn an_out_of_date_bastion_hands_its_ip_over_then_goes() {
        let mut old = server("1", "bastion-a", 3600, "started");
        old.labels
            .insert(SERVER_TEMPLATE_LABEL.into(), "0000000000".into());
        let w = world(vec![old.clone()], Some("1"));
        assert_eq!(kinds(&changes(&w)), ["create:replace"]);

        let mut w = world(
            vec![old.clone(), server("2", "bastion-b", 200, "started")],
            Some("1"),
        );
        checked_in(&mut w, "bastion-b", "wgpub=");
        assert_eq!(kinds(&changes(&w)), ["assign:bastion-b:bastion-a"]);

        // The IP on the new one, the old one goes.
        let mut w = world(
            vec![old, server("2", "bastion-b", 260, "started")],
            Some("2"),
        );
        checked_in(&mut w, "bastion-b", "wgpub=");
        assert_eq!(kinds(&changes(&w)), ["delete:bastion-a"]);
    }

    #[test]
    fn a_powered_off_or_old_bastion_is_replaced() {
        let w = world(vec![server("1", "bastion-a", 3600, "stopped")], Some("1"));
        assert_eq!(kinds(&changes(&w)), ["create:replace"]);
        let w = world(
            vec![server("1", "bastion-a", 40 * 86400, "started")],
            Some("1"),
        );
        let a = changes(&w);
        assert_eq!(kinds(&a), ["create:replace"]);
        let Action::Create { why, .. } = &a[0] else {
            unreachable!()
        };
        assert!(why.contains("max_age"), "{why}");
    }

    #[test]
    fn a_new_bastion_that_never_checks_in_goes() {
        let w = world(
            vec![
                server("1", "bastion-a", 3600, "stopped"),
                server("2", "bastion-b", ORPHAN_AFTER + 60, "started"),
            ],
            Some("1"),
        );
        assert_eq!(kinds(&changes(&w)), ["delete:bastion-b", "create:replace"]);

        // One that still serves, only out of date, waits after a miss.
        let mut old = server("1", "bastion-a", 3600, "started");
        old.labels
            .insert(SERVER_TEMPLATE_LABEL.into(), "0000000000".into());
        let mut w = world(vec![old], Some("1"));
        w.bastion_misses.insert("bastion".into(), NOW - 600);
        assert_eq!(kinds(&changes(&w)), ["report:BastionRetry"]);
        w.bastion_misses
            .insert("bastion".into(), NOW - RETRY_AFTER - 1);
        assert_eq!(kinds(&changes(&w)), ["create:replace"]);
        // One that's gone is tried again at once.
        let mut w = world(vec![], None);
        w.bastion_misses.insert("bastion".into(), NOW - 600);
        assert_eq!(kinds(&changes(&w)), ["create:size"]);
    }

    #[test]
    fn a_hand_made_holder_and_missing_keys_are_said() {
        let mut hand = server("9", "bastion", 99_999, "started");
        hand.labels.clear();
        let w = world(vec![hand], Some("9"));
        assert_eq!(kinds(&changes(&w)), ["report:HandMade"]);

        let mut w = world(vec![], None);
        w.bastion_bundles.clear();
        assert_eq!(kinds(&changes(&w)), ["report:NoKeys"]);

        let mut w = world(vec![], None);
        w.floating_ips.insert("upcloud".into(), None);
        assert_eq!(kinds(&changes(&w)), ["report:ProviderUnreachable"]);
    }

    #[test]
    fn check_ins_read_from_the_config_map() {
        let data = BTreeMap::from([
            (
                "bastion-b".to_string(),
                json!({"wireguard": "wgpub=", "ssh": ["ssh-ed25519 AAAA"], "at": 1}).to_string(),
            ),
            ("junk".to_string(), "{".to_string()),
        ]);
        let c = checkins(&data);
        assert_eq!(c.len(), 1);
        assert_eq!(c["bastion-b"].wireguard, "wgpub=");
    }
}
