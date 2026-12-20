// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The API's Floating IP (#112): which controllers' APIs answer, and a
//! watch on the one holding it.
//!
//! A controller can be Ready and serve no API, and a killed one stays
//! Ready for the Node monitor's grace period. So each round asks every
//! controller of a group with an `api` IP for `/readyz` itself
//! ([`Probe::ready`]), verifying its certificate as the IP's: one whose
//! certificate doesn't name the IP fails too, so the IP only ever goes
//! to a controller kubeconfigs pointing at it trust. [`decide::ip_moves`]
//! moves the IP off one that fails.
//! Between rounds, [`watch`] asks the holder every [`WATCH_EVERY`] and
//! wakes the loop the moment it stops answering, so `kubectl` through the
//! IP is back within seconds, not a round and a grace period later.

use crate::decide::{self, World};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use uz::kube::groups::{GROUP_LABEL, Purpose, Role};

/// How long one `/readyz` may take: a live API answers in milliseconds.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// How often [`watch`] asks the holder.
pub const WATCH_EVERY: Duration = Duration::from_secs(2);
const API_PORT: u16 = 6443;

/// Asks controllers' APIs whether they're ready, as the autoscaler (its
/// ServiceAccount, which `system:public-info-viewer` lets read
/// `/readyz`), trusting the cluster's CA.
#[derive(Clone)]
pub struct Probe {
    base: kube::Config,
}

impl Probe {
    pub fn new(base: &kube::Config) -> Probe {
        let mut base = base.clone();
        base.connect_timeout = Some(PROBE_TIMEOUT);
        base.read_timeout = Some(PROBE_TIMEOUT);
        base.write_timeout = Some(PROBE_TIMEOUT);
        base.default_retry = false;
        Probe { base }
    }

    /// Whether the API at `address` is ready and its certificate names
    /// `name` (the API's Floating IP): `None` when that can't be told (it
    /// won't let the autoscaler ask), so it isn't held against it.
    pub async fn ready(&self, address: &str, name: &str) -> Option<bool> {
        let mut config = self.base.clone();
        config.tls_server_name = Some(name.to_string());
        config.cluster_url = format!("https://{}:{API_PORT}", bracket(address))
            .parse()
            .ok()?;
        let client = kube::Client::try_from(config).ok()?;
        let request = http::Request::get("/readyz").body(Vec::new()).ok()?;
        let asked = tokio::time::timeout(PROBE_TIMEOUT * 2, client.request_text(request)).await;
        match asked {
            Ok(Ok(_)) => Some(true),
            Ok(Err(e)) if matches!(crate::lease::status(&e), Some(401 | 403)) => None,
            _ => Some(false),
        }
    }

    /// Asks every controller of `world` whose group has an `api` Floating
    /// IP, all at once.
    pub async fn ready_all(&self, world: &World) -> BTreeMap<String, bool> {
        let mut asking = tokio::task::JoinSet::new();
        for (node, address, ip) in controllers(world) {
            let probe = self.clone();
            asking.spawn(async move { (node, probe.ready(&address, &ip).await) });
        }
        let mut out = BTreeMap::new();
        while let Some(done) = asking.join_next().await {
            if let Ok((node, Some(ready))) = done {
                out.insert(node, ready);
            }
        }
        out
    }
}

fn bracket(address: &str) -> String {
    if address.contains(':') {
        format!("[{address}]")
    } else {
        address.to_string()
    }
}

/// The groups of controllers with an `api` Floating IP, with its address.
fn api_groups(world: &World) -> impl Iterator<Item = (&String, &String)> {
    world.groups.iter().filter_map(|(n, g)| {
        let ip = g
            .floating_ips
            .iter()
            .find(|ip| ip.purpose == Purpose::Api && !ip.ip.is_empty())?;
        (g.role == Role::Controller).then_some((n, &ip.ip))
    })
}

/// Where a node's API is reached from inside the cluster: its
/// InternalIP, else its ExternalIP.
fn address(node: &Value) -> Option<String> {
    let addresses = node["status"]["addresses"].as_array()?;
    ["InternalIP", "ExternalIP"].iter().find_map(|kind| {
        addresses
            .iter()
            .find(|a| a["type"] == *kind)
            .and_then(|a| a["address"].as_str())
            .map(str::to_string)
    })
}

/// Each controller to ask, by node name, with its address and the API's
/// Floating IP its certificate has to name.
pub fn controllers(world: &World) -> Vec<(String, String, String)> {
    let groups: Vec<(&String, &String)> = api_groups(world).collect();
    world
        .nodes
        .iter()
        .filter_map(|n| {
            let group = n["metadata"]["labels"][GROUP_LABEL].as_str()?;
            let (_, ip) = groups.iter().find(|(g, _)| *g == group)?;
            Some((
                n["metadata"]["name"].as_str()?.to_string(),
                address(n)?,
                ip.to_string(),
            ))
        })
        .collect()
}

/// The controller holding an API's Floating IP, to watch between
/// rounds: its address and the IP; `None` when none holds one.
pub fn holder(world: &World) -> Option<(String, String)> {
    let groups: Vec<(&String, &String)> = api_groups(world).collect();
    for (name, _) in groups {
        let group = &world.groups[name];
        for (node, address, ip) in controllers(world) {
            let Some(server) = world
                .servers
                .values()
                .flatten()
                .flatten()
                .find(|s| s.name == node)
                .map(decide::ServerRef::of)
            else {
                continue;
            };
            let held = decide::held_by(world, group, &server);
            if held.contains(&ip) {
                return Some((address, ip));
            }
        }
    }
    None
}

/// What [`watch`] watches and how it wakes the loop.
#[derive(Clone, Default)]
pub struct Watched {
    /// The holder's address and the IP, as the last round saw it.
    pub holder: Arc<Mutex<Option<(String, String)>>>,
    pub wake: Arc<Notify>,
}

/// Asks the holder every [`WATCH_EVERY`]; the first time it fails after
/// answering, wakes the loop for a round now.
pub async fn watch(probe: Probe, watched: Watched) {
    let mut last: Option<(String, bool)> = None;
    loop {
        tokio::time::sleep(WATCH_EVERY).await;
        let Some((address, ip)) = watched.holder.lock().ok().and_then(|h| h.clone()) else {
            last = None;
            continue;
        };
        let Some(ready) = probe.ready(&address, &ip).await else {
            continue;
        };
        let was = last
            .as_ref()
            .filter(|(a, _)| *a == address)
            .map(|(_, r)| *r);
        if !ready && was != Some(false) {
            println!("the API on {address}, holding the API's Floating IP, stopped answering");
            watched.wake.notify_one();
        }
        last = Some((address, ready));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_controller_is_asked_at_its_internal_address() {
        let node = json!({"status": {"addresses": [
            {"type": "ExternalIP", "address": "203.0.113.1"},
            {"type": "InternalIP", "address": "10.0.0.2"},
        ]}});
        assert_eq!(address(&node).as_deref(), Some("10.0.0.2"));
        let node =
            json!({"status": {"addresses": [{"type": "ExternalIP", "address": "2001:db8::1"}]}});
        assert_eq!(address(&node).as_deref(), Some("2001:db8::1"));
        assert_eq!(bracket("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(address(&json!({})), None);
    }
}
