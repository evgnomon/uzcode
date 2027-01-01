// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The autoscaler's hands: it looks at the cluster and the providers
//! ([`Scaler::observe`]), asks [`decide`] what to do, and does it, saying
//! each decision as an Event on the groups' ConfigMap and in the metrics.

use crate::addresses;
use crate::decide::{
    self, Action, DEAD_ANNOTATION, Death, NEEDS_ANNOTATION, OUT_OF_SERVICE, OUT_OF_SERVICE_VALUE,
    ServerRef, World,
};
use crate::lease::status;
use crate::metrics::Metrics;
use crate::moves::{self, MOVING_ANNOTATION, Moving};
use crate::placement::{Need, Place};
use crate::scaledown::{self, DRAIN_FAILED_ANNOTATION, REMOVING_ANNOTATION};
use crate::scaleup::{self, Size};
use crate::status;
use anyhow::{Context, Result, bail};
use k8s_openapi::api::core::v1::{
    ConfigMap, Event, Namespace, Node, PersistentVolume, PersistentVolumeClaim, Pod, Secret,
};
use k8s_openapi::api::storage::v1::{StorageClass, VolumeAttachment};
use kube::api::{Api, DeleteParams, EvictParams, ListParams, Patch, PatchParams, PostParams};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use uz::kube::groups::{
    self, BASTION_KEYS, BASTION_READY, CONFIG, FINALIZER, GROUP_LABEL, NAMESPACE, STATUS, TOKENS,
    groups_from_config,
};
use uz::kube::heal;
use uz::kube::join::{self, Release, Token};

/// What a join record says made it.
const MADE_BY: &str = "uz-autoscaler";
/// A report said again only when it changes, or after this long.
const REPEAT_AFTER: Duration = Duration::from_secs(15 * 60);
/// How long a release of uzcoded is used before asking for a newer one.
const RELEASE_TTL: Duration = Duration::from_secs(3600);
/// How long a provider's server types are used before reading them again.
const CATALOG_TTL: Duration = Duration::from_secs(3600);
/// How long retiring a controller waits for k3s to remove its etcd member
/// before leaving it to the next round.
const MEMBER_REMOVAL_WAIT: Duration = Duration::from_secs(90);

pub struct Scaler {
    client: kube::Client,
    pub metrics: Arc<Metrics>,
    /// Whether this copy holds the Lease; checked before every change.
    leader: Arc<AtomicBool>,
    identity: String,
    cluster_id: Option<String>,
    config_uid: Option<String>,
    ssh_key: Option<String>,
    tokens: BTreeMap<String, Value>,
    first_seen: BTreeMap<String, i64>,
    release: Option<(Instant, Release)>,
    said: BTreeMap<String, (String, Instant)>,
    /// Each provider's server types, and when they were read.
    catalog: BTreeMap<String, (Instant, Vec<Value>)>,
    /// Since when each group has been under pressure.
    pressure_since: BTreeMap<String, i64>,
    /// Since when each node has been idle.
    idle_since: BTreeMap<String, i64>,
    /// Whether metrics-server answered last time, to say so once.
    metrics_server: Option<bool>,
    /// The places the groups' ConfigMap says are down
    /// ([`uz::kube::heal::DOWN_ANNOTATION`]): no new server goes there, as
    /// if it were out of capacity. The heal test's location drill (#98)
    /// sets it while it has a location powered off.
    down: BTreeSet<(String, String)>,
    /// The single-pod workloads a fencing moved that aren't back yet,
    /// to measure their gap ([`moves::unplanned`]).
    pending: Vec<Moving>,
    /// A group's Floating IP waits for a node coming up, or a single-pod
    /// workload is on its way: the next round comes sooner, so the IP is
    /// on the node seconds after it's Ready, and the next workload goes as
    /// soon as one is back.
    pub hurry: bool,
    /// When each bastion group last had a new bastion that never checked
    /// in ([`crate::bastion::RETRY_AFTER`]).
    bastion_misses: BTreeMap<String, i64>,
    /// Asks the controllers' APIs for `/readyz` (#112).
    probe: Option<crate::api::Probe>,
    /// The API's holder, for [`crate::api::watch`] between rounds.
    pub watched: crate::api::Watched,
    /// Each provider's prices, and when they were read, for the groups'
    /// cost (#97).
    prices: BTreeMap<String, (Instant, Vec<cloud::Price>)>,
    /// The decisions said lately, newest first ([`crate::status`]).
    recent: std::sync::Mutex<std::collections::VecDeque<status::Decision>>,
    /// When a copy of each workload was last moved to spread it
    /// ([`crate::spread`]).
    spread_at: BTreeMap<String, i64>,
    /// The last status made, and the last one written with when.
    status: Option<status::Status>,
    written: Option<(Instant, status::Status)>,
}

fn log(line: &str) {
    println!("{} {line}", chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"));
}

fn items<T: serde::Serialize + Clone>(list: kube::core::ObjectList<T>) -> Result<Vec<Value>> {
    list.items
        .iter()
        .map(|i| serde_json::to_value(i).map_err(Into::into))
        .collect()
}

fn provider(name: &str) -> Result<cloud::Provider> {
    cloud::Provider::parse(name).map_err(|e| anyhow::anyhow!("{e}"))
}

impl Scaler {
    pub fn new(
        client: kube::Client,
        metrics: Arc<Metrics>,
        leader: Arc<AtomicBool>,
        identity: &str,
    ) -> Scaler {
        Scaler {
            client,
            metrics,
            leader,
            identity: identity.into(),
            cluster_id: None,
            config_uid: None,
            ssh_key: None,
            tokens: BTreeMap::new(),
            first_seen: BTreeMap::new(),
            release: None,
            said: BTreeMap::new(),
            catalog: BTreeMap::new(),
            pressure_since: BTreeMap::new(),
            idle_since: BTreeMap::new(),
            metrics_server: None,
            down: BTreeSet::new(),
            pending: Vec::new(),
            hurry: false,
            bastion_misses: BTreeMap::new(),
            probe: None,
            watched: crate::api::Watched::default(),
            prices: BTreeMap::new(),
            recent: Default::default(),
            spread_at: BTreeMap::new(),
            status: None,
            written: None,
        }
    }

    /// Ask the controllers' APIs with `probe` each round.
    pub fn with_probe(mut self, probe: crate::api::Probe) -> Scaler {
        self.probe = Some(probe);
        self
    }

    fn leading(&self) -> Result<()> {
        if !self.leader.load(Ordering::SeqCst) {
            bail!("this copy lost the Lease; another acts now");
        }
        Ok(())
    }

    /// One round: look, decide, act.
    pub async fn tick(&mut self) -> Result<()> {
        self.metrics.add("uz_autoscaler_ticks_total", &[]);
        let world = match self.observe().await {
            Ok(w) => w,
            Err(e) => {
                self.metrics.add("uz_autoscaler_tick_errors_total", &[]);
                return Err(e);
            }
        };
        self.gauges(&world);
        let moves = decide::ip_moves(&world);
        self.hurry = moves.waiting
            || crate::bastion::coming(&world)
            || !world.moves.is_empty()
            || world.nodes.iter().any(|n| Moving::of(n).is_some());
        for (name, group) in &world.groups {
            if group.floating_ips.iter().any(|ip| !ip.ip.is_empty()) {
                let held = moves.held.get(name).copied().unwrap_or_default();
                self.metrics.set(
                    "uz_autoscaler_floating_ips_held",
                    &[("group", name)],
                    held as f64,
                );
            }
        }
        let actions = decide::decide(&world);
        // The IPs given this round, for where the egress IPs are now.
        let mut moved = BTreeMap::new();
        // Why a group's node found no place this round, for the status.
        let mut unplaced: BTreeMap<String, Vec<String>> = BTreeMap::new();
        // One change per group per round for a new node, so two rounds
        // never race to fill the same gap.
        for action in actions {
            self.leading()?;
            let what = format!("{action:?}");
            let given = match &action {
                decide::Action::Assign { ip, node, .. } => Some((ip.clone(), node.clone())),
                _ => None,
            };
            let creating = match &action {
                decide::Action::Create { group, .. } => Some(group.clone()),
                decide::Action::Report {
                    group,
                    reason,
                    message,
                } if matches!(*reason, "NoPlace" | "VolumeWaits") => {
                    unplaced
                        .entry(group.clone())
                        .or_default()
                        .push(message.clone());
                    None
                }
                _ => None,
            };
            match self.act(&world, action).await {
                Ok(()) => moved.extend(given),
                Err(e) => {
                    if let Some(group) = creating {
                        unplaced.entry(group).or_default().push(format!("{e:#}"));
                    }
                    log(&format!(
                        "failed: {e:#} ({})",
                        what.chars().take(200).collect::<String>()
                    ))
                }
            }
        }
        self.leading()?;
        self.egress(&world, &moved).await;
        self.publish(&world, &unplaced).await;
        self.book(&world).await;
        Ok(())
    }

    /// Keeps the book of the cluster's addresses ([`addresses`]), read anew
    /// each round and written when it changed. One that doesn't read is left
    /// as it is: started over, every address that left would be lost.
    async fn book(&mut self, world: &World) {
        let api: Api<ConfigMap> = Api::namespaced(self.client.clone(), NAMESPACE);
        let kept = match api.get_opt(STATUS).await {
            Ok(Some(config)) => config.data.unwrap_or_default(),
            // `publish` said what's missing.
            Ok(None) | Err(_) => return,
        };
        let text = kept.get(groups::ADDRESSES_KEY).map_or("{}", String::as_str);
        let failed = match serde_json::from_str::<addresses::Book>(text) {
            Ok(book) => {
                let next = addresses::next(&book, world);
                if next == book {
                    return;
                }
                let text = serde_json::to_string(&next).unwrap_or_default();
                let patch = json!({"data": {groups::ADDRESSES_KEY: text}});
                api.patch(STATUS, &PatchParams::default(), &Patch::Merge(&patch))
                    .await
                    .err()
                    .map(|e| format!("writing the cluster's addresses: {e}"))
            }
            Err(e) => Some(format!(
                "{NAMESPACE}/{STATUS}'s {} doesn't read, so it's left as it is: {e}",
                groups::ADDRESSES_KEY
            )),
        };
        if let Some(failed) = failed {
            let key = "addresses".to_string();
            let said = self
                .said
                .get(&key)
                .is_some_and(|(_, at)| at.elapsed() < REPEAT_AFTER);
            if !said {
                log(&failed);
                self.said.insert(key, (String::new(), Instant::now()));
            }
        }
    }

    /// Says how each group is doing in the status ConfigMap, for the
    /// console (#97): when something but the clock changed, else once a
    /// [`status::WRITE_EVERY`].
    async fn publish(&mut self, world: &World, unplaced: &BTreeMap<String, Vec<String>>) {
        let api: Api<ConfigMap> = Api::namespaced(self.client.clone(), NAMESPACE);
        // Leading again, or for the first time: what the last leader
        // said and spent runs on.
        let fresh = self.written.as_ref().is_none_or(|(at, _)| {
            at.elapsed() > Duration::from_secs(3 * status::WRITE_EVERY as u64)
        });
        if fresh {
            match api.get_opt(STATUS).await {
                Ok(Some(config)) => {
                    if let Some(stored) = serde_json::to_value(&config)
                        .ok()
                        .and_then(|c| status::from_config(&c))
                    {
                        let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
                        let mine: Vec<_> = recent.iter().cloned().collect();
                        *recent = status::merge(&stored, &mine).into();
                        self.status = Some(stored);
                    }
                }
                Ok(None) => {}
                Err(e) => log(&format!("reading {NAMESPACE}/{STATUS}: {e}")),
            }
        }
        let prices: BTreeMap<String, Vec<cloud::Price>> = self
            .prices
            .iter()
            .map(|(p, (_, list))| (p.clone(), list.clone()))
            .collect();
        let events: Vec<_> = {
            let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
            recent.truncate(status::KEEP);
            recent.iter().cloned().collect()
        };
        let next = status::build(world, &prices, self.status.as_ref(), events, unplaced);
        let due = match &self.written {
            Some((at, last)) => {
                !status::same(last, &next)
                    || at.elapsed() >= Duration::from_secs(status::WRITE_EVERY as u64)
            }
            None => true,
        };
        if due {
            let text = serde_json::to_string(&next).unwrap_or_default();
            let patch = json!({"data": {groups::STATUS_KEY: text}});
            match api
                .patch(STATUS, &PatchParams::default(), &Patch::Merge(&patch))
                .await
            {
                Ok(_) => self.written = Some((Instant::now(), next.clone())),
                Err(e) => {
                    let key = "status".to_string();
                    let said = self
                        .said
                        .get(&key)
                        .is_some_and(|(_, at)| at.elapsed() < REPEAT_AFTER);
                    if !said {
                        log(&format!(
                            "writing {NAMESPACE}/{STATUS}: {e} (`uz kube sync -t autoscaler` makes it)"
                        ));
                        self.said.insert(key, (String::new(), Instant::now()));
                    }
                }
            }
        }
        self.status = Some(next);
    }

    /// Puts each egress IP's traffic on the node holding it, and takes it
    /// off the rest ([`crate::egress`], #113).
    async fn egress(&self, world: &World, moved: &BTreeMap<String, String>) {
        let api: Api<Node> = Api::all(self.client.clone());
        // The new holder first, so no node goes a moment without a route.
        let mut changes: Vec<_> = crate::egress::annotations(world, moved)
            .into_iter()
            .collect();
        changes.sort_by_key(|(_, value)| value.is_none());
        for (node, value) in changes {
            let patch = json!({"metadata": {"annotations": {groups::EGRESS_ANNOTATION: value}}});
            match api
                .patch(&node, &PatchParams::default(), &Patch::Merge(&patch))
                .await
            {
                Ok(_) => log(&format!(
                    "egress: {node} {}",
                    match &value {
                        Some(v) => format!("sends {v}"),
                        None => "sends no egress IP's traffic now".into(),
                    }
                )),
                Err(e) => log(&format!("egress: annotating {node}: {e}")),
            }
        }
    }

    /// What one round would do, changing nothing.
    pub async fn dry_run(&mut self) -> Result<Vec<String>> {
        let world = self.observe().await?;
        let actions = decide::decide(&world);
        if actions.is_empty() {
            return Ok(vec!["nothing to do: every group is at its size".into()]);
        }
        Ok(actions.iter().map(|a| format!("{a:?}")).collect())
    }

    fn gauges(&self, world: &World) {
        for (name, group) in &world.groups {
            let live = world
                .nodes
                .iter()
                .filter(|n| n["metadata"]["labels"][GROUP_LABEL] == name.as_str())
                .filter(|n| !decide::fenced(n))
                .count();
            self.metrics
                .set("uz_autoscaler_group_nodes", &[("group", name)], live as f64);
            self.metrics.set(
                "uz_autoscaler_group_wanted",
                &[("group", name)],
                group.floor() as f64,
            );
            if scaleup::scalable(group) {
                let idle = world
                    .nodes
                    .iter()
                    .filter(|n| n["metadata"]["labels"][GROUP_LABEL] == name.as_str())
                    .filter(|n| {
                        n["metadata"]["name"]
                            .as_str()
                            .is_some_and(|n| world.idle_since.contains_key(n))
                    })
                    .count();
                self.metrics
                    .set("uz_autoscaler_group_idle", &[("group", name)], idle as f64);
                self.metrics.set(
                    "uz_autoscaler_group_max",
                    &[("group", name)],
                    group.max.unwrap_or_default() as f64,
                );
                self.metrics.set(
                    "uz_autoscaler_group_pressure",
                    &[("group", name)],
                    if world.pressure.contains_key(name) {
                        1.0
                    } else {
                        0.0
                    },
                );
            }
        }
        let stuck = world
            .pods
            .iter()
            .filter(|p| scaleup::unschedulable(p))
            .count();
        self.metrics
            .set("uz_autoscaler_unschedulable_pods", &[], stuck as f64);
    }

    /// What the cluster and the providers have now.
    pub async fn observe(&mut self) -> Result<World> {
        let c = &self.client;
        let config: ConfigMap = Api::namespaced(c.clone(), NAMESPACE)
            .get(CONFIG)
            .await
            .with_context(|| format!("reading {NAMESPACE}/{CONFIG}"))?;
        let config = serde_json::to_value(&config)?;
        self.config_uid = config["metadata"]["uid"].as_str().map(str::to_string);
        self.ssh_key = groups::ssh_key_from_config(&config);
        self.down = heal::parse_down(
            config["metadata"]["annotations"][heal::DOWN_ANNOTATION]
                .as_str()
                .unwrap_or_default(),
        );
        let groups = groups_from_config(&config)?;
        if self.cluster_id.is_none() {
            let ns: Namespace = Api::all(c.clone()).get("kube-system").await?;
            self.cluster_id = Some(groups::cluster_id(&serde_json::to_value(&ns)?)?);
        }
        self.tokens = self.read_tokens().await?;
        let all = ListParams::default();
        let nodes = items(Api::<Node>::all(c.clone()).list(&all).await?)?;
        let pods = items(Api::<Pod>::all(c.clone()).list(&all).await?)?;
        let pvcs = items(
            Api::<PersistentVolumeClaim>::all(c.clone())
                .list(&all)
                .await?,
        )?;
        let pvs = items(Api::<PersistentVolume>::all(c.clone()).list(&all).await?)?;
        let attachments = items(Api::<VolumeAttachment>::all(c.clone()).list(&all).await?)?;
        let classes = items(Api::<StorageClass>::all(c.clone()).list(&all).await?)?;

        // Every provider the groups use, and those the nodes say they're on.
        let mut providers: Vec<String> = groups::providers_used(&groups).into_iter().collect();
        for n in &nodes {
            let labels = &n["metadata"]["labels"];
            for key in [groups::PROVIDER_LABEL, "provider"] {
                if let Some(p) = labels[key].as_str()
                    && cloud::Provider::parse(p).is_ok()
                    && !providers.iter().any(|q| q == p)
                {
                    providers.push(p.to_string());
                }
            }
        }
        let now = chrono::Utc::now().timestamp();
        let mut servers = BTreeMap::new();
        for p in providers {
            let listed = match (provider(&p), self.tokens.get(&p)) {
                (Ok(provider), Some(creds)) => match provider.list_servers(creds).await {
                    Ok(list) => Some(list),
                    Err(e) => {
                        log(&format!("listing {p}'s servers: {e}"));
                        None
                    }
                },
                _ => None,
            };
            for s in listed.iter().flatten() {
                self.first_seen
                    .entry(format!("{}/{}", s.provider, s.id))
                    .or_insert(now);
            }
            let stale = self
                .catalog
                .get(&p)
                .is_none_or(|(at, _)| at.elapsed() > CATALOG_TTL);
            if stale && let (Ok(provider), Some(creds)) = (provider(&p), self.tokens.get(&p)) {
                match provider.list_server_types(creds).await {
                    Ok(types) => {
                        self.catalog.insert(p.clone(), (Instant::now(), types));
                    }
                    Err(e) => log(&format!("listing {p}'s server types: {e}")),
                }
            }
            let stale = self
                .prices
                .get(&p)
                .is_none_or(|(at, _)| at.elapsed() > CATALOG_TTL);
            if stale && let (Ok(provider), Some(creds)) = (provider(&p), self.tokens.get(&p)) {
                match provider.prices(creds).await {
                    Ok(list) => {
                        self.prices.insert(p.clone(), (Instant::now(), list));
                    }
                    Err(e) => log(&format!("reading {p}'s prices: {e}")),
                }
            }
            servers.insert(p, listed);
        }
        // The Floating IPs of every provider a group has one at.
        let mut floating_ips = BTreeMap::new();
        let ip_providers: BTreeSet<String> = groups
            .values()
            .flat_map(|g| g.floating_ips.iter().filter_map(|ip| g.ip_home(ip)))
            .map(|(p, _)| p)
            .collect();
        for p in ip_providers {
            let listed = match (provider(&p), self.tokens.get(&p)) {
                (Ok(provider), Some(creds)) => match provider.list_floating_ips(creds).await {
                    Ok(list) => Some(list),
                    Err(e) => {
                        log(&format!("listing {p}'s Floating IPs: {e}"));
                        None
                    }
                },
                _ => None,
            };
            floating_ips.insert(p, listed);
        }
        let usage = self.usage().await;
        let (bastion_bundles, checkins) = self.bastions(&groups).await;
        let mut world = World {
            now,
            cluster_id: self.cluster_id.clone().unwrap_or_default(),
            groups,
            nodes,
            pods,
            pvcs,
            pvs,
            classes,
            attachments,
            servers,
            first_seen: self.first_seen.clone(),
            catalog: self
                .catalog
                .iter()
                .map(|(p, (_, types))| (p.clone(), types.clone()))
                .collect(),
            usage,
            pressure: BTreeMap::new(),
            idle_since: BTreeMap::new(),
            floating_ips,
            moves: self.pending.clone(),
            bastion_bundles,
            checkins,
            bastion_misses: self.bastion_misses.clone(),
            api_ready: BTreeMap::new(),
            leader_node: None,
            leader_pod: Some(format!("{NAMESPACE}/{}", self.identity)),
            spread_at: {
                self.spread_at
                    .retain(|_, at| now - *at < crate::spread::AGAIN_AFTER);
                self.spread_at.clone()
            },
        };
        // Where this copy runs, and which controllers' APIs answer (#112).
        world.leader_node = world
            .pods
            .iter()
            .find(|p| {
                p["metadata"]["namespace"] == NAMESPACE
                    && p["metadata"]["name"] == self.identity.as_str()
            })
            .and_then(|p| p["spec"]["nodeName"].as_str())
            .map(str::to_string);
        if let Some(probe) = &self.probe {
            world.api_ready = probe.ready_all(&world).await;
            let failing: Vec<String> = world
                .api_ready
                .iter()
                .filter(|(_, ready)| !**ready)
                .map(|(node, _)| node.clone())
                .collect();
            if !failing.is_empty() {
                self.report(
                    "",
                    "ApiNotReady",
                    &format!(
                        "/readyz fails on {}, or its certificate doesn't name the API's \
                         Floating IP: the IP doesn't go there",
                        failing.join(", ")
                    ),
                )
                .await;
            }
        }
        if let Ok(mut holder) = self.watched.holder.lock() {
            *holder = crate::api::holder(&world);
        }
        let now_pressed = decide::pressures(&world);
        self.pressure_since
            .retain(|g, _| now_pressed.contains_key(g));
        for (group, how) in now_pressed {
            let since = *self.pressure_since.entry(group.clone()).or_insert(now);
            world.pressure.insert(group, (since, how));
        }
        let idle = scaledown::idle_now(&world);
        self.idle_since.retain(|n, _| idle.contains(n));
        for node in idle {
            self.idle_since.entry(node).or_insert(now);
        }
        world.idle_since = self.idle_since.clone();
        Ok(world)
    }

    /// Each node's CPU and memory in use, from metrics-server; none when
    /// it doesn't answer, so only requests count as pressure.
    async fn usage(&mut self) -> BTreeMap<String, Size> {
        let read = async {
            let request =
                http::Request::get("/apis/metrics.k8s.io/v1beta1/nodes").body(Vec::new())?;
            let list: Value = self.client.request(request).await?;
            anyhow::Ok(list)
        };
        let list = match read.await {
            Ok(list) => list,
            Err(e) => {
                if self.metrics_server != Some(false) {
                    log(&format!(
                        "no node metrics from metrics-server ({e:#}); pressure is by requests only"
                    ));
                }
                self.metrics_server = Some(false);
                return BTreeMap::new();
            }
        };
        self.metrics_server = Some(true);
        list["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| {
                Some((
                    m["metadata"]["name"].as_str()?.to_string(),
                    scaleup::size_of(&m["usage"]),
                ))
            })
            .collect()
    }

    /// What each bastion group's new bastion comes up with, from the
    /// Secret `uz bastion apply` delivered, and what new bastions said once
    /// they were up (#111). Neither there is none, and said once.
    async fn bastions(
        &mut self,
        groups: &groups::Groups,
    ) -> (BTreeMap<String, String>, BTreeMap<String, groups::CheckIn>) {
        if !groups.values().any(|g| g.role == groups::Role::Bastion) {
            return Default::default();
        }
        let mut bundles = BTreeMap::new();
        match Api::<Secret>::namespaced(self.client.clone(), NAMESPACE)
            .get_opt(BASTION_KEYS)
            .await
        {
            Ok(secret) => {
                for (key, value) in secret.and_then(|s| s.data).unwrap_or_default() {
                    if let Some(group) = key.strip_suffix(".toml") {
                        bundles.insert(
                            group.to_string(),
                            String::from_utf8_lossy(&value.0).into_owned(),
                        );
                    }
                }
            }
            Err(e) => log(&format!("reading {NAMESPACE}/{BASTION_KEYS}: {e}")),
        }
        let checkins = match Api::<ConfigMap>::namespaced(self.client.clone(), NAMESPACE)
            .get_opt(BASTION_READY)
            .await
        {
            Ok(cm) => crate::bastion::checkins(&cm.and_then(|c| c.data).unwrap_or_default()),
            Err(e) => {
                log(&format!("reading {NAMESPACE}/{BASTION_READY}: {e}"));
                BTreeMap::new()
            }
        };
        (bundles, checkins)
    }

    /// Each provider's credentials, from the Secret `uz kube group apply`
    /// delivered: JSON under the provider's name.
    async fn read_tokens(&self) -> Result<BTreeMap<String, Value>> {
        let secret: Secret = Api::namespaced(self.client.clone(), NAMESPACE)
            .get(TOKENS)
            .await
            .with_context(|| format!("reading {NAMESPACE}/{TOKENS}"))?;
        Ok(secret
            .data
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(k, v)| Some((k, serde_json::from_slice(&v.0).ok()?)))
            .collect())
    }

    fn credentials(&self, p: &str) -> Result<&Value> {
        self.tokens
            .get(p)
            .with_context(|| format!("{NAMESPACE}/{TOKENS} has no {p} credentials"))
    }

    async fn act(&mut self, world: &World, action: Action) -> Result<()> {
        match action {
            Action::Finalize { node } => self.finalizer(&node, true).await,
            Action::Unfinalize { node } => self.finalizer(&node, false).await,
            Action::Fence {
                group,
                node,
                why,
                server,
                needs,
                moves,
            } => {
                self.fence(&group, &node, &why, server.as_ref(), &needs)
                    .await?;
                for m in moves {
                    if !self.pending.iter().any(|p| p.pod == m.pod) {
                        self.pending.push(m);
                    }
                }
                Ok(())
            }
            Action::Release {
                group,
                node,
                server,
            } => self.release_node(&group, &node, server.as_ref()).await,
            Action::Create {
                group,
                places,
                why,
                cause,
            } => {
                let made = self.create(world, &group, &places, &why, cause).await;
                self.metrics.set(
                    "uz_autoscaler_unplaceable",
                    &[("group", &group)],
                    if made.is_ok() { 0.0 } else { 1.0 },
                );
                if let Err(e) = &made {
                    self.report(&group, "CreateFailed", &format!("{e:#}")).await;
                }
                made
            }
            Action::DeleteOrphan { group, server, age } => {
                self.delete_server(&server).await?;
                self.metrics.add(
                    "uz_autoscaler_servers_deleted_total",
                    &[("group", &group), ("why", "orphan")],
                );
                self.event(
                    "Normal",
                    "OrphanDeleted",
                    &format!(
                        "{group}: deleted server {} at {} ({}): it never became a node in {}m",
                        server.name,
                        server.provider,
                        server.location,
                        age / 60
                    ),
                )
                .await;
                Ok(())
            }
            Action::Assign {
                group,
                ip,
                ip_id,
                purpose,
                node,
                server,
                from,
            } => {
                self.assign(
                    &group,
                    &ip,
                    &ip_id,
                    purpose,
                    &node,
                    &server,
                    from.as_deref(),
                )
                .await
            }
            Action::ScaleDown { group, node, why } => self.scale_down(&group, &node, &why).await,
            Action::Drain { group, node, pods } => {
                self.drain(&group, &node, &pods).await;
                Ok(())
            }
            Action::Remove {
                group,
                node,
                server,
            } => self.remove_idle(&group, &node, server.as_ref()).await,
            Action::Undo { group, node, why } => self.undo(&group, &node, &why).await,
            Action::Retire {
                group,
                node,
                pods,
                remove_member,
                server,
            } => {
                self.retire(&group, &node, &pods, remove_member, server.as_ref())
                    .await
            }
            Action::Replaced {
                group,
                node,
                server,
            } => self.replaced(&group, &node, server.as_ref()).await,
            Action::RemoveMember { group, node } => self.remove_member(&group, &node).await,
            Action::Dropped {
                group,
                node,
                server,
            } => self.dropped(&group, &node, server.as_ref()).await,
            Action::MarkReplace { group, node, why } => self.mark(&group, &node, &why).await,
            Action::Rotate {
                group,
                node,
                successor,
                pods,
            } => self.rotate(&group, &node, &successor, &pods).await,
            Action::Rotated {
                group,
                node,
                server,
                took,
            } => self.rotated(&group, &node, server.as_ref(), took).await,
            Action::Move { moving } => self.move_pod(&moving).await,
            Action::Moved { moving, to, gap } => self.moved(&moving, to.as_deref(), gap).await,
            Action::DeleteBastion {
                group,
                server,
                why,
                missed,
            } => {
                self.delete_bastion(&group, &server, &why).await?;
                if missed {
                    self.bastion_misses
                        .insert(group, chrono::Utc::now().timestamp());
                }
                Ok(())
            }
            Action::Spread {
                workload,
                pod,
                node,
                to,
                why,
            } => self.spread(&workload, &pod, &node, &to, &why).await,
            Action::Report {
                group,
                reason,
                message,
            } => {
                if reason == "NoPlace" {
                    self.metrics
                        .set("uz_autoscaler_unplaceable", &[("group", &group)], 1.0);
                }
                self.report(&group, reason, &message).await;
                Ok(())
            }
        }
    }

    async fn finalizer(&self, node: &str, on: bool) -> Result<()> {
        let api: Api<Node> = Api::all(self.client.clone());
        let Some(n) = api.get_opt(node).await? else {
            return Ok(());
        };
        let v = serde_json::to_value(&n)?;
        let mut list: Vec<Value> = v["metadata"]["finalizers"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        list.retain(|f| f != FINALIZER);
        if on {
            list.push(json!(FINALIZER));
        }
        let patch = json!({"metadata": {
            "finalizers": list,
            "resourceVersion": v["metadata"]["resourceVersion"],
        }});
        api.patch(node, &PatchParams::default(), &Patch::Merge(&patch))
            .await?;
        log(&format!(
            "{node}: finalizer {}",
            if on { "added" } else { "removed" }
        ));
        Ok(())
    }

    /// Powers the server off, taints the Node out-of-service and deletes
    /// its pods, in that order: nothing moves while it may still write.
    async fn fence(
        &self,
        group: &str,
        node: &str,
        why: &Death,
        server: Option<&ServerRef>,
        needs: &[Need],
    ) -> Result<()> {
        let started = Instant::now();
        let mut how = Vec::new();
        match server {
            Some(s) if !s.off => {
                provider(&s.provider)?
                    .power_off(self.credentials(&s.provider)?, &s.id)
                    .await
                    .map_err(|e| {
                        anyhow::anyhow!("powering {} off at {}: {e}", s.name, s.provider)
                    })?;
                how.push(format!("powered its server off at {}", s.provider));
            }
            Some(_) => how.push("its server was off".to_string()),
            None => how.push("its server is gone".to_string()),
        }
        self.leading()?;
        let api: Api<Node> = Api::all(self.client.clone());
        let n = api.get(node).await?;
        let v = serde_json::to_value(&n)?;
        let now = chrono::Utc::now();
        let mut taints: Vec<Value> = v["spec"]["taints"].as_array().cloned().unwrap_or_default();
        taints.retain(|t| t["key"] != OUT_OF_SERVICE);
        taints.push(json!({
            "key": OUT_OF_SERVICE,
            "value": OUT_OF_SERVICE_VALUE,
            "effect": "NoExecute",
            "timeAdded": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        }));
        let needs_json: Vec<Value> = needs.iter().map(Need::to_json).collect();
        let patch = json!({
            "metadata": {
                "resourceVersion": v["metadata"]["resourceVersion"],
                "annotations": {
                    DEAD_ANNOTATION: format!("{} {}", now.timestamp(), why.tag()),
                    NEEDS_ANNOTATION: Value::Array(needs_json).to_string(),
                },
            },
            "spec": {"unschedulable": true, "taints": taints},
        });
        api.patch(node, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .context("tainting it out-of-service")?;
        how.push("tainted it out-of-service".into());

        let pods: Api<Pod> = Api::all(self.client.clone());
        let on_node = pods
            .list(&ListParams::default().fields(&format!("spec.nodeName={node}")))
            .await?;
        let force = DeleteParams {
            grace_period_seconds: Some(0),
            ..DeleteParams::default()
        };
        let mut moved = 0;
        for pod in on_node.items {
            let (Some(ns), Some(name)) = (pod.metadata.namespace, pod.metadata.name) else {
                continue;
            };
            match Api::<Pod>::namespaced(self.client.clone(), &ns)
                .delete(&name, &force)
                .await
            {
                Ok(_) => moved += 1,
                Err(e) if status(&e) == Some(404) => {}
                Err(e) => log(&format!("deleting pod {ns}/{name} on {node}: {e}")),
            }
        }
        how.push(format!(
            "deleted its {moved} pod(s) so they start elsewhere"
        ));
        let secs = started.elapsed().as_secs_f64();
        self.metrics.add(
            "uz_autoscaler_nodes_dead_total",
            &[("group", group), ("why", why.tag())],
        );
        self.metrics
            .set("uz_autoscaler_fence_seconds", &[("group", group)], secs);
        let volumes = if needs.is_empty() {
            String::new()
        } else {
            let list: Vec<String> = needs
                .iter()
                .map(|n| format!("{} ({})", n.volume, n.place()))
                .collect();
            format!(
                "; its replacement goes where its volumes are: {}",
                list.join(", ")
            )
        };
        self.event(
            "Warning",
            "NodeDead",
            &format!(
                "{group}: {node} is dead ({}): {} in {secs:.0}s{volumes}",
                why.text(),
                how.join(", ")
            ),
        )
        .await;
        Ok(())
    }

    /// Cordons an idle node and marks it as being removed, looks at its
    /// pods again now that nothing new lands on it, and evicts what's left.
    async fn scale_down(&mut self, group: &str, node: &str, why: &str) -> Result<()> {
        let api: Api<Node> = Api::all(self.client.clone());
        let n = api.get(node).await?;
        let v = serde_json::to_value(&n)?;
        let now = chrono::Utc::now().timestamp();
        let patch = json!({
            "metadata": {
                "resourceVersion": v["metadata"]["resourceVersion"],
                "annotations": {REMOVING_ANNOTATION: now.to_string(), DRAIN_FAILED_ANNOTATION: null},
            },
            "spec": {"unschedulable": true},
        });
        api.patch(node, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .context("cordoning it")?;
        let pods = self.pods_on(node).await?;
        let pods: Vec<&Value> = pods.iter().collect();
        let left = scaledown::to_move(&pods);
        if let Some(p) = left.iter().find(|p| scaledown::stays(p)) {
            let pod = format!(
                "{}/{}",
                p["metadata"]["namespace"].as_str().unwrap_or_default(),
                p["metadata"]["name"].as_str().unwrap_or_default()
            );
            return self
                .undo(
                    group,
                    node,
                    &format!("{pod} landed on it before it was cordoned"),
                )
                .await;
        }
        self.metrics
            .add("uz_autoscaler_scale_downs_total", &[("group", group)]);
        self.event(
            "Normal",
            "ScaleDown",
            &format!("{group}: removing {node}: {why}; cordoned, draining it"),
        )
        .await;
        let names: Vec<String> = left
            .iter()
            .map(|p| {
                format!(
                    "{}/{}",
                    p["metadata"]["namespace"].as_str().unwrap_or_default(),
                    p["metadata"]["name"].as_str().unwrap_or_default()
                )
            })
            .collect();
        self.drain(group, node, &names).await;
        Ok(())
    }

    async fn pods_on(&self, node: &str) -> Result<Vec<Value>> {
        let pods: Api<Pod> = Api::all(self.client.clone());
        items(
            pods.list(&ListParams::default().fields(&format!("spec.nodeName={node}")))
                .await?,
        )
    }

    /// Evicts each pod through the Eviction API, so PodDisruptionBudgets
    /// hold; one a budget keeps now is tried again next round.
    async fn drain(&self, group: &str, node: &str, pods: &[String]) {
        for pod in pods {
            if self.leading().is_err() {
                return;
            }
            let Some((ns, name)) = pod.split_once('/') else {
                continue;
            };
            match Api::<Pod>::namespaced(self.client.clone(), ns)
                .evict(name, &EvictParams::default())
                .await
            {
                Ok(_) => log(&format!("{group}: {node}: evicted {pod}")),
                Err(e) if status(&e) == Some(404) => {}
                Err(e) if status(&e) == Some(429) => log(&format!(
                    "{group}: {node}: {pod}'s disruption budget keeps it for now"
                )),
                Err(e) => log(&format!("{group}: {node}: evicting {pod}: {e}")),
            }
        }
    }

    /// Evicts a copy piled up with others of its workload on `node`, so
    /// the scheduler puts it on one of `to` ([`crate::spread`], #158). A
    /// budget that keeps it now, like a move done, makes the workload
    /// wait [`crate::spread::AGAIN_AFTER`].
    async fn spread(
        &mut self,
        workload: &str,
        pod: &str,
        node: &str,
        to: &[String],
        why: &str,
    ) -> Result<()> {
        let Some((ns, name)) = pod.split_once('/') else {
            return Ok(());
        };
        let evicted = Api::<Pod>::namespaced(self.client.clone(), ns)
            .evict(name, &EvictParams::default())
            .await;
        let now = chrono::Utc::now().timestamp();
        match evicted {
            Ok(_) => {
                self.spread_at.insert(workload.into(), now);
                self.metrics.add("uz_autoscaler_spread_total", &[]);
                self.event(
                    "Normal",
                    "Spread",
                    &format!(
                        "{workload}: evicted {pod} from {node}, so the scheduler puts it on {}: {why}",
                        to.join(" or ")
                    ),
                )
                .await;
                Ok(())
            }
            Err(e) if status(&e) == Some(404) => Ok(()),
            Err(e) if status(&e) == Some(429) => {
                self.spread_at.insert(workload.into(), now);
                log(&format!(
                    "{workload}: {pod}'s disruption budget keeps it on {node} for now"
                ));
                Ok(())
            }
            Err(e) => Err(e).with_context(|| format!("evicting {pod} to spread {workload}")),
        }
    }

    /// Uncordons a node whose removal didn't go through, marked so it's
    /// tried again only after another `idle`.
    async fn undo(&mut self, group: &str, node: &str, why: &str) -> Result<()> {
        let api: Api<Node> = Api::all(self.client.clone());
        let now = chrono::Utc::now().timestamp();
        let patch = json!({
            "metadata": {"annotations": {
                REMOVING_ANNOTATION: null,
                DRAIN_FAILED_ANNOTATION: now.to_string(),
                MOVING_ANNOTATION: null,
            }},
            "spec": {"unschedulable": false},
        });
        api.patch(node, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .context("uncordoning it")?;
        self.idle_since.remove(node);
        self.metrics.add(
            "uz_autoscaler_scale_downs_undone_total",
            &[("group", group)],
        );
        self.event(
            "Warning",
            "ScaleDownUndone",
            &format!("{group}: kept {node}, uncordoned: {why}; tried again once it's idle again"),
        )
        .await;
        Ok(())
    }

    /// Deletes a drained idle node's server, then its Node. Not a death:
    /// nothing replaces it.
    async fn remove_idle(&self, group: &str, node: &str, server: Option<&ServerRef>) -> Result<()> {
        if let Some(s) = server {
            self.delete_server(s).await?;
            self.metrics.add(
                "uz_autoscaler_servers_deleted_total",
                &[("group", group), ("why", "idle")],
            );
        }
        self.leading()?;
        self.delete_node(node).await?;
        self.metrics.add(
            "uz_autoscaler_nodes_removed_total",
            &[("group", group), ("why", "idle")],
        );
        self.event(
            "Normal",
            "NodeRemoved",
            &format!(
                "{group}: removed idle {node}: {}its Node deleted",
                match server {
                    Some(s) => format!("server deleted at {}, ", s.provider),
                    None => String::new(),
                }
            ),
        )
        .await;
        Ok(())
    }

    /// Retires a controller being replaced (#101): cordons it and marks it
    /// retiring (once), evicts `pods` as their budgets allow, and with
    /// `remove_member` has k3s remove its etcd member. Once k3s says the
    /// member is gone, its server and Node are deleted at once, so its k3s
    /// never comes back as a member; else the next round does it.
    async fn retire(
        &self,
        group: &str,
        node: &str,
        pods: &[String],
        remove_member: bool,
        server: Option<&ServerRef>,
    ) -> Result<()> {
        let api: Api<Node> = Api::all(self.client.clone());
        let n = serde_json::to_value(api.get(node).await?)?;
        if n["metadata"]["annotations"][decide::RETIRING_ANNOTATION].is_null() {
            let now = chrono::Utc::now().timestamp();
            let patch = json!({
                "metadata": {
                    "resourceVersion": n["metadata"]["resourceVersion"],
                    "annotations": {decide::RETIRING_ANNOTATION: now.to_string()},
                },
                "spec": {"unschedulable": true},
            });
            api.patch(node, &PatchParams::default(), &Patch::Merge(&patch))
                .await
                .context("cordoning it")?;
            self.event(
                "Normal",
                "ControllerRetiring",
                &format!(
                    "{group}: its new controller is a Ready etcd voter, so {node} is cordoned \
                     and drained; its etcd member goes next"
                ),
            )
            .await;
        }
        self.drain(group, node, pods).await;
        if !remove_member {
            return Ok(());
        }
        if self.member_out(group, node).await? {
            self.leading()?;
            return self.replaced(group, node, server).await;
        }
        Ok(())
    }

    /// Asks k3s to remove a controller's etcd member and waits until it
    /// says it did: true then, false when its Node is gone meanwhile.
    /// k3s's own etcd refuses a removal that would take the quorum.
    async fn member_out(&self, group: &str, node: &str) -> Result<bool> {
        self.leading()?;
        let api: Api<Node> = Api::all(self.client.clone());
        let patch = json!({"metadata": {"annotations": {decide::ETCD_REMOVE_ANNOTATION: "true"}}});
        api.patch(node, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .context("asking k3s to remove its etcd member")?;
        log(&format!(
            "{group}: {node}: asked k3s to remove its etcd member"
        ));
        let started = Instant::now();
        while started.elapsed() < MEMBER_REMOVAL_WAIT {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let Some(n) = api.get_opt(node).await? else {
                return Ok(false);
            };
            let removed = n
                .metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(decide::ETCD_REMOVED_ANNOTATION))
                .is_some_and(|v| !v.is_empty());
            if removed {
                return Ok(true);
            }
        }
        bail!(
            "k3s hasn't removed {node}'s etcd member after {}s; the next round looks again",
            MEMBER_REMOVAL_WAIT.as_secs()
        )
    }

    /// Removes a dead, fenced controller's etcd member (#124). Its server
    /// and Node go next round, as a new controller is made where it was.
    async fn remove_member(&self, group: &str, node: &str) -> Result<()> {
        let started = Instant::now();
        if !self.member_out(group, node).await? {
            return Ok(());
        }
        self.event(
            "Normal",
            "ControllerMemberRemoved",
            &format!(
                "{group}: dead {node}'s etcd member is removed in {:.0}s, so etcd's quorum no \
                 longer counts it; a new controller joins in its place",
                started.elapsed().as_secs_f64()
            ),
        )
        .await;
        Ok(())
    }

    /// Deletes a dead controller's server, then its Node: it's fenced and
    /// out of etcd (#124).
    async fn dropped(&self, group: &str, node: &str, server: Option<&ServerRef>) -> Result<()> {
        if let Some(s) = server {
            self.delete_server(s).await?;
            self.metrics.add(
                "uz_autoscaler_servers_deleted_total",
                &[("group", group), ("why", "dead")],
            );
        }
        self.leading()?;
        self.delete_node(node).await?;
        self.metrics.add(
            "uz_autoscaler_controllers_dropped_total",
            &[("group", group)],
        );
        self.event(
            "Normal",
            "ControllerDropped",
            &format!(
                "{group}: dead {node} is out of etcd: {}its Node deleted",
                match server {
                    Some(s) => format!("its server deleted at {}, ", s.provider),
                    None => String::new(),
                }
            ),
        )
        .await;
        Ok(())
    }

    /// Deletes a replaced controller's server, then its Node: its etcd
    /// member is gone, and its replacement votes.
    async fn replaced(&self, group: &str, node: &str, server: Option<&ServerRef>) -> Result<()> {
        if let Some(s) = server {
            self.delete_server(s).await?;
            self.metrics.add(
                "uz_autoscaler_servers_deleted_total",
                &[("group", group), ("why", "replaced")],
            );
        }
        self.leading()?;
        self.delete_node(node).await?;
        self.metrics.add(
            "uz_autoscaler_controllers_replaced_total",
            &[("group", group)],
        );
        self.event(
            "Normal",
            "ControllerReplaced",
            &format!(
                "{group}: {node} is replaced: its etcd member removed, {}its Node deleted",
                match server {
                    Some(s) => format!("its server deleted at {}, ", s.provider),
                    None => String::new(),
                }
            ),
        )
        .await;
        Ok(())
    }

    /// Marks an out-of-date node to be replaced (#102): its successor
    /// comes up first.
    async fn mark(&self, group: &str, node: &str, why: &str) -> Result<()> {
        let api: Api<Node> = Api::all(self.client.clone());
        let n = serde_json::to_value(api.get(node).await?)?;
        if n["metadata"]["annotations"][groups::REPLACE_ANNOTATION].is_string() {
            return Ok(());
        }
        let now = chrono::Utc::now().timestamp();
        let patch = json!({"metadata": {
            "resourceVersion": n["metadata"]["resourceVersion"],
            "annotations": {groups::REPLACE_ANNOTATION: now.to_string()},
        }});
        api.patch(node, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .context("marking it to be replaced")?;
        self.metrics
            .add("uz_autoscaler_rotations_started_total", &[("group", group)]);
        let how = if n["metadata"]["labels"][groups::CONTROL_PLANE_LABEL].is_string() {
            "a new controller joins etcd first, then it's drained and its member removed"
        } else {
            "its successor comes up first, then it's drained and deleted"
        };
        self.event(
            "Normal",
            "RotationStarted",
            &format!("{group}: {node} is out of date ({why}): {how}"),
        )
        .await;
        Ok(())
    }

    /// Rotates a node out now that its successor is Ready: cordons it and
    /// marks it rotating (once), then evicts `pods` as their budgets allow.
    async fn rotate(
        &self,
        group: &str,
        node: &str,
        successor: &str,
        pods: &[String],
    ) -> Result<()> {
        let api: Api<Node> = Api::all(self.client.clone());
        let n = serde_json::to_value(api.get(node).await?)?;
        if n["metadata"]["annotations"][crate::rotate::ROTATING_ANNOTATION].is_null() {
            let now = chrono::Utc::now().timestamp();
            let patch = json!({
                "metadata": {
                    "resourceVersion": n["metadata"]["resourceVersion"],
                    "annotations": {crate::rotate::ROTATING_ANNOTATION: now.to_string()},
                },
                "spec": {"unschedulable": true},
            });
            api.patch(node, &PatchParams::default(), &Patch::Merge(&patch))
                .await
                .context("cordoning it")?;
            self.event(
                "Normal",
                "Rotating",
                &format!(
                    "{group}: {successor} is Ready, so {node} is cordoned and drained \
                     (disruption budgets respected); it's deleted once it's empty"
                ),
            )
            .await;
        }
        self.drain(group, node, pods).await;
        Ok(())
    }

    /// Moves a single-pod workload off a cordoned node (#108): marks the
    /// node with the move (once), then deletes the pod, with its own grace
    /// period and no budget asked: it can't run twice anyway. Its
    /// controller makes it again on a node where its volume is.
    async fn move_pod(&self, moving: &Moving) -> Result<()> {
        let api: Api<Node> = Api::all(self.client.clone());
        let n = serde_json::to_value(api.get(&moving.node).await?)?;
        if n["spec"]["unschedulable"] != true {
            bail!(
                "{} isn't cordoned: {} would land on it again",
                moving.node,
                moving.pod
            );
        }
        let first = Moving::of(&n).is_none_or(|m| m.pod != moving.pod);
        if first {
            let patch = json!({
                "metadata": {
                    "resourceVersion": n["metadata"]["resourceVersion"],
                    "annotations": {MOVING_ANNOTATION: moving.to_text()},
                },
            });
            api.patch(&moving.node, &PatchParams::default(), &Patch::Merge(&patch))
                .await
                .context("marking the move")?;
        }
        self.leading()?;
        let Some((ns, name)) = moving.pod.split_once('/') else {
            bail!("no namespace in {}", moving.pod);
        };
        match Api::<Pod>::namespaced(self.client.clone(), ns)
            .delete(name, &DeleteParams::default())
            .await
        {
            Ok(_) => {}
            Err(e) if status(&e) == Some(404) => {}
            Err(e) => return Err(e).context(format!("deleting {}", moving.pod)),
        }
        if first {
            self.event(
                "Normal",
                "PodMoving",
                &format!(
                    "{}: {} moves off {} on its own, before the rest is drained: deleted {}; \
                     it can't run twice, so it's down until it's Ready on a node where its \
                     volume is",
                    moving.group, moving.workload, moving.node, moving.pod
                ),
            )
            .await;
        }
        Ok(())
    }

    /// Says how a single-pod workload's move went, with its gap, and
    /// forgets it: a planned one's node loses [`MOVING_ANNOTATION`].
    async fn moved(&mut self, moving: &Moving, to: Option<&str>, gap: Option<i64>) -> Result<()> {
        let how = if moving.planned {
            "planned"
        } else {
            "unplanned"
        };
        if moving.planned {
            let api: Api<Node> = Api::all(self.client.clone());
            let patch = json!({"metadata": {"annotations": {MOVING_ANNOTATION: null}}});
            match api
                .patch(&moving.node, &PatchParams::default(), &Patch::Merge(&patch))
                .await
            {
                Ok(_) => {}
                Err(e) if status(&e) == Some(404) => {}
                Err(e) => return Err(e).context("clearing the move"),
            }
        } else {
            self.pending.retain(|p| p.pod != moving.pod);
        }
        let result = if to.is_some() { "ready" } else { "slow" };
        self.metrics.add(
            "uz_autoscaler_pod_moves_total",
            &[("group", &moving.group), ("how", how), ("result", result)],
        );
        let what = if moving.planned {
            "moved on purpose"
        } else {
            "moved after its node died"
        };
        match (to, gap) {
            (Some(to), Some(gap)) => {
                self.metrics.set(
                    "uz_autoscaler_pod_move_gap_seconds",
                    &[
                        ("group", &moving.group),
                        ("workload", &moving.workload),
                        ("how", how),
                    ],
                    gap as f64,
                );
                self.event(
                    "Normal",
                    "PodMoved",
                    &format!(
                        "{}: {} {what}, {} to {to}: down {}m{:02}s",
                        moving.group,
                        moving.workload,
                        moving.node,
                        gap / 60,
                        gap % 60
                    ),
                )
                .await;
            }
            _ => {
                let waited = if moving.planned {
                    moves::MOVE_WAIT
                } else {
                    moves::LOST_AFTER
                };
                self.event(
                    "Warning",
                    "PodMoveSlow",
                    &format!(
                        "{}: {} {what} off {} isn't Ready anywhere after {}m; {}",
                        moving.group,
                        moving.workload,
                        moving.node,
                        waited / 60,
                        if moving.planned {
                            "the drain goes on"
                        } else {
                            "no longer measured"
                        }
                    ),
                )
                .await;
            }
        }
        Ok(())
    }

    /// Deletes a rotated-out node's server, then its Node.
    async fn rotated(
        &self,
        group: &str,
        node: &str,
        server: Option<&ServerRef>,
        took: Option<i64>,
    ) -> Result<()> {
        if let Some(s) = server {
            self.delete_server(s).await?;
            self.metrics.add(
                "uz_autoscaler_servers_deleted_total",
                &[("group", group), ("why", "rotated")],
            );
        }
        self.leading()?;
        self.delete_node(node).await?;
        self.metrics
            .add("uz_autoscaler_nodes_rotated_total", &[("group", group)]);
        if let Some(secs) = took {
            self.metrics.set(
                "uz_autoscaler_rotation_seconds",
                &[("group", group)],
                secs as f64,
            );
        }
        self.event(
            "Normal",
            "NodeRotated",
            &format!(
                "{group}: {node} is rotated out: {}its Node deleted{}",
                match server {
                    Some(s) => format!("its server deleted at {}, ", s.provider),
                    None => String::new(),
                },
                match took {
                    Some(secs) => format!(", {}m{:02}s after it was marked", secs / 60, secs % 60),
                    None => String::new(),
                }
            ),
        )
        .await;
        Ok(())
    }

    /// Takes the finalizer off a Node and deletes it.
    async fn delete_node(&self, node: &str) -> Result<()> {
        let api: Api<Node> = Api::all(self.client.clone());
        if let Some(n) = api.get_opt(node).await? {
            let deleting = n.metadata.deletion_timestamp.is_some();
            self.finalizer(node, false).await?;
            if !deleting {
                match api.delete(node, &DeleteParams::default()).await {
                    Ok(_) => {}
                    Err(e) if status(&e) == Some(404) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(())
    }

    /// Moves a group's Floating IP to a node's server: the provider routes
    /// it there at once, and the node has it on its interface already
    /// (its join bundle listed it).
    #[allow(clippy::too_many_arguments)]
    async fn assign(
        &self,
        group: &str,
        ip: &str,
        ip_id: &str,
        purpose: &str,
        node: &str,
        server: &ServerRef,
        from: Option<&str>,
    ) -> Result<()> {
        let started = Instant::now();
        provider(&server.provider)?
            .assign_floating_ip(self.credentials(&server.provider)?, ip_id, &server.id)
            .await
            .map_err(|e| anyhow::anyhow!("moving Floating IP {ip} to {node}: {e}"))?;
        let secs = started.elapsed().as_secs_f64();
        self.metrics
            .add("uz_autoscaler_floating_ip_moves_total", &[("group", group)]);
        self.metrics.set(
            "uz_autoscaler_floating_ip_move_seconds",
            &[("group", group)],
            secs,
        );
        let off = match from {
            Some(old) => format!(", off {old}"),
            None => String::new(),
        };
        self.event(
            "Normal",
            "FloatingIpMoved",
            &format!("{group}: Floating IP {ip} ({purpose}) is on {node} now{off}, in {secs:.1}s"),
        )
        .await;
        Ok(())
    }

    /// Takes every Floating IP off a server about to be deleted, keeping
    /// them on the account: an IP is freed, never deleted, with its node.
    /// Read again here, since an IP may have moved earlier this round.
    async fn free_ips(&self, s: &ServerRef) -> Result<()> {
        let p = provider(&s.provider)?;
        let creds = self.credentials(&s.provider)?;
        let ips = p
            .list_floating_ips(creds)
            .await
            .map_err(|e| anyhow::anyhow!("listing {}'s Floating IPs: {e}", s.provider))?;
        for ip in ips
            .iter()
            .filter(|ip| ip.server.as_deref() == Some(s.id.as_str()))
        {
            p.unassign_floating_ip(creds, &ip.id)
                .await
                .map_err(|e| anyhow::anyhow!("taking Floating IP {} off {}: {e}", ip.ip, s.name))?;
            log(&format!(
                "Floating IP {} taken off {} before it's deleted; it stays at {}",
                ip.ip, s.name, s.provider
            ));
        }
        Ok(())
    }

    async fn delete_server(&self, s: &ServerRef) -> Result<()> {
        self.free_ips(s).await?;
        match provider(&s.provider)?
            .delete_server(self.credentials(&s.provider)?, &s.id)
            .await
        {
            Ok(()) => Ok(()),
            // UpCloud deletes a server only once it's stopped; it's asked
            // to stop and the delete comes again next round.
            Err(cloud::ProviderError::Api { status: 409, .. }) => {
                bail!(
                    "{} at {} isn't stopped yet; deleting it next round",
                    s.name,
                    s.provider
                )
            }
            Err(e) => bail!("deleting {} at {}: {e}", s.name, s.provider),
        }
    }

    /// Deletes a bastion's server that holds none of its group's IPs, and
    /// its check-in.
    async fn delete_bastion(&self, group: &str, s: &ServerRef, why: &str) -> Result<()> {
        self.delete_server(s).await?;
        self.metrics.add(
            "uz_autoscaler_servers_deleted_total",
            &[("group", group), ("why", "bastion")],
        );
        let gone = json!({"data": {s.name.clone(): null}});
        if let Err(e) = Api::<ConfigMap>::namespaced(self.client.clone(), NAMESPACE)
            .patch(BASTION_READY, &PatchParams::default(), &Patch::Merge(&gone))
            .await
        {
            log(&format!(
                "taking {}'s check-in out of {BASTION_READY}: {e}",
                s.name
            ));
        }
        self.event(
            "Normal",
            "BastionDeleted",
            &format!(
                "{group}: deleted {} at {} {}: {why}",
                s.name, s.provider, s.location
            ),
        )
        .await;
        Ok(())
    }

    /// Deletes a fenced node's server, then its Node.
    async fn release_node(
        &self,
        group: &str,
        node: &str,
        server: Option<&ServerRef>,
    ) -> Result<()> {
        if let Some(s) = server {
            self.delete_server(s).await?;
            self.metrics.add(
                "uz_autoscaler_servers_deleted_total",
                &[("group", group), ("why", "dead")],
            );
        }
        self.leading()?;
        self.delete_node(node).await?;
        self.event(
            "Normal",
            "NodeRemoved",
            &format!(
                "{group}: {node} is gone: {}its Node deleted",
                match server {
                    Some(s) => format!("server deleted at {}, ", s.provider),
                    None => String::new(),
                }
            ),
        )
        .await;
        Ok(())
    }

    async fn cacerts(&self) -> Result<String> {
        let request = http::Request::get("/cacerts").body(Vec::new())?;
        self.client
            .request_text(request)
            .await
            .context("reading the cluster's CA (/cacerts)")
    }

    /// The uzcoded a new node installs: the cluster's own build, read
    /// each time so a `uz daemon publish` counts at once (#132), else the
    /// latest release.
    async fn uzcoded(&mut self) -> Result<Release> {
        match Api::<ConfigMap>::namespaced(self.client.clone(), NAMESPACE)
            .get_opt(join::PUBLISHED)
            .await
        {
            Ok(Some(cm)) => match Release::published(&serde_json::to_value(&cm)?) {
                Ok(Some(build)) => return Ok(build),
                Ok(None) => {}
                Err(e) => log(&format!(
                    "{NAMESPACE}/{}: {e:#}; a release instead",
                    join::PUBLISHED
                )),
            },
            Ok(None) => {}
            Err(e) => log(&format!(
                "reading {NAMESPACE}/{}: {e}; a release instead",
                join::PUBLISHED
            )),
        }
        if let Some((at, release)) = &self.release
            && at.elapsed() < RELEASE_TTL
        {
            return Ok(release.clone());
        }
        let release = Release::fetch(None).await?;
        self.release = Some((Instant::now(), release.clone()));
        Ok(release)
    }

    /// Makes a node of `group_name` in the first of `places` with room,
    /// as `uz kube group add` does: a server whose user-data joins it on
    /// first boot, and its one-hour, single-use join record.
    async fn create(
        &mut self,
        world: &World,
        group_name: &str,
        places: &[Place],
        why: &str,
        cause: &str,
    ) -> Result<()> {
        let group = world
            .groups
            .get(group_name)
            .with_context(|| format!("no group {group_name}"))?;
        // The nodes as they are now: earlier in this round a dead
        // controller may have been tainted or its Node deleted, and a new
        // one joining through it would never join (#98).
        let nodes = items(
            Api::<Node>::all(self.client.clone())
                .list(&ListParams::default())
                .await?,
        )?;
        let cluster = join::cluster(&json!({ "items": nodes }))?;
        // A bastion comes up with what `uz bastion apply` delivered, and
        // checks in once it's up (#111).
        let bastion = match group.role {
            groups::Role::Bastion => {
                Some(world.bastion_bundles.get(group_name).with_context(|| {
                    format!(
                        "{NAMESPACE}/{BASTION_KEYS} has nothing for {group_name}; `uz kube group \
                     apply` delivers it"
                    )
                })?)
            }
            _ => None,
        };
        // A controller joins etcd with the server token, as the live
        // controllers keep it; any other node with a bootstrap token of
        // its own.
        let controller = match group.role {
            groups::Role::Controller => Some(self.controller_join(world, group_name, group).await?),
            _ => None,
        };
        let cacerts = self.cacerts().await?;
        let ca_hash = join::ca_hash(cacerts.as_bytes());
        let release = self.uzcoded().await?;
        // It calls home when its cluster does (#139).
        let callhome = self.callhome(world).await;
        let records: Api<Secret> = Api::namespaced(self.client.clone(), "kube-system");
        let mut full = Vec::new();
        for (provider_name, location) in places {
            let Some(offer) = group.providers.iter().find(|o| &o.name == provider_name) else {
                continue;
            };
            if self
                .down
                .contains(&(provider_name.clone(), location.clone()))
            {
                full.push(format!("{provider_name} {location} (down)"));
                continue;
            }
            let p = provider(provider_name)?;
            let creds = self.credentials(provider_name)?.clone();
            let name = format!("{group_name}-{}", join::random_text(6)?);
            let node = join::Node {
                name: name.clone(),
                group_name,
                group,
                provider: provider_name,
                location,
            };
            let token = Token::new()?;
            let bundle = match (&controller, bastion) {
                (Some(c), _) => join::controller_bundle(&node, &cluster, c)?,
                (None, Some(stored)) => {
                    let now = chrono::Utc::now().timestamp() as u64;
                    join::bastion_bundle(stored, &node, &cluster, &token, &cacerts, now)?
                }
                (None, None) => join::bundle(&node, &cluster, &token.k3s(&ca_hash))?,
            };
            let bundle = join::with_callhome(&bundle, callhome.as_ref())?;
            let spec = cloud::ServerSpec {
                provider: provider_name.clone(),
                name: name.clone(),
                server_type: offer.server_type.clone(),
                image: group.image.clone(),
                location: Some(location.clone()),
                ssh_public_key: self.ssh_key.clone(),
                user_data: Some(join::user_data(&bundle, &release)),
                labels: join::server_labels(&world.cluster_id, &node),
                ..cloud::ServerSpec::default()
            };
            self.leading()?;
            let server = match p.create_server(&creds, &spec).await {
                Ok(server) => server,
                Err(e) if e.is_out_of_capacity() => {
                    self.metrics.add(
                        "uz_autoscaler_create_failures_total",
                        &[
                            ("group", group_name),
                            ("provider", provider_name),
                            ("location", location),
                            ("why", "capacity"),
                        ],
                    );
                    full.push(format!("{provider_name} {location}"));
                    continue;
                }
                Err(e) => {
                    self.metrics.add(
                        "uz_autoscaler_create_failures_total",
                        &[
                            ("group", group_name),
                            ("provider", provider_name),
                            ("location", location),
                            ("why", "error"),
                        ],
                    );
                    bail!("making {name} at {provider_name} {location}: {e}");
                }
            };
            let now = chrono::Utc::now().timestamp() as u64;
            let record = join::with_addresses(
                join::record(&token, &node, now, MADE_BY),
                &join::server_addresses(&server),
            );
            let made = match serde_json::from_value::<Secret>(record) {
                Ok(secret) => records
                    .create(&PostParams::default(), &secret)
                    .await
                    .map_err(anyhow::Error::from),
                Err(e) => Err(e.into()),
            };
            if let Err(e) = made {
                let _ = p.delete_server(&creds, &server.id).await;
                bail!("making {name}'s join token: {e:#}; its server is deleted again");
            }
            self.metrics.add(
                "uz_autoscaler_nodes_created_total",
                &[
                    ("group", group_name),
                    ("provider", provider_name),
                    ("location", location),
                    ("why", cause),
                ],
            );
            let fallback = if full.is_empty() {
                String::new()
            } else {
                format!(" ({} had no room)", full.join(", "))
            };
            self.event(
                "Normal",
                "NodeCreated",
                &format!(
                    "{group_name}: making {name} at {provider_name} {location}{fallback}, {}: \
                     {why}",
                    if bastion.is_some() {
                        "checking in once it's up"
                    } else {
                        "joining on first boot"
                    }
                ),
            )
            .await;
            return Ok(());
        }
        bail!(
            "no room for a {group_name} node in any place it may go: {}",
            full.join(", ")
        )
    }

    /// A one-time token for a new node to register with uzcode.ai, asked
    /// for with what the controllers that call home keep in
    /// [`groups::CALLHOME`], the Ready ones first; none when no controller
    /// calls home, or (said once) when the API can't be reached or turns
    /// them all down: the node joins all the same.
    async fn callhome(&mut self, world: &World) -> Option<join::CallHome> {
        let secret = Api::<Secret>::namespaced(self.client.clone(), NAMESPACE)
            .get_opt(groups::CALLHOME)
            .await;
        let enrollers = match secret {
            Ok(secret) => join::enrollers(
                secret
                    .and_then(|s| s.data)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(k, v)| (k, v.0)),
            ),
            Err(e) => {
                let why = format!("can't read {NAMESPACE}/{}: {e}", groups::CALLHOME);
                self.report(
                    "",
                    "NoCallHome",
                    &format!("new nodes won't call home: {why}"),
                )
                .await;
                return None;
            }
        };
        // A cluster that doesn't call home: nothing to say.
        if enrollers.is_empty() {
            return None;
        }
        let ready: Vec<&str> = world
            .nodes
            .iter()
            .filter(|n| decide::readiness(n).0)
            .filter_map(|n| n["metadata"]["name"].as_str())
            .collect();
        match join::enroll(&enrollers, &ready).await {
            Ok(callhome) => Some(callhome),
            Err(e) => {
                self.report(
                    "",
                    "NoCallHome",
                    &format!("new nodes won't call home: {e:#}"),
                )
                .await;
                None
            }
        }
    }

    /// What a new controller of `group_name` joins with: what its live
    /// controllers keep in [`groups::CONTROLLER_JOIN`], the Ready ones not
    /// being replaced first.
    async fn controller_join(
        &self,
        world: &World,
        group_name: &str,
        group: &groups::Group,
    ) -> Result<join::ControllerJoin> {
        let secret: Secret = Api::namespaced(self.client.clone(), NAMESPACE)
            .get(groups::CONTROLLER_JOIN)
            .await
            .with_context(|| {
                format!(
                    "reading {NAMESPACE}/{}, where the controllers' uzcoded keeps how a new \
                     controller joins",
                    groups::CONTROLLER_JOIN
                )
            })?;
        let entries: BTreeMap<String, join::ControllerJoin> = secret
            .data
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(k, v)| Some((k, serde_json::from_slice(&v.0).ok()?)))
            .collect();
        let mut from: Vec<(bool, &str)> = world
            .nodes
            .iter()
            .filter(|n| n["metadata"]["labels"][GROUP_LABEL] == group_name)
            .filter(|n| decide::readiness(n).0)
            .filter_map(|n| {
                let name = n["metadata"]["name"].as_str()?;
                Some((decide::replacing(n).is_some(), name))
            })
            .collect();
        from.sort();
        let from: Vec<&str> = from.into_iter().map(|(_, n)| n).collect();
        join::ControllerJoin::of(group, &entries, &from)
    }

    /// A report, said once until it changes.
    async fn report(&mut self, group: &str, reason: &str, message: &str) {
        let key = format!("{group}/{reason}");
        if let Some((said, at)) = self.said.get(&key)
            && said == message
            && at.elapsed() < REPEAT_AFTER
        {
            return;
        }
        self.said.insert(key, (message.to_string(), Instant::now()));
        let message = if group.is_empty() {
            message.to_string()
        } else {
            format!("{group}: {message}")
        };
        self.event("Warning", reason, &message).await;
    }

    /// An Event on the groups' ConfigMap, and the same line in the log.
    async fn event(&self, kind: &str, reason: &str, message: &str) {
        log(&format!("{reason}: {message}"));
        let now = chrono::Utc::now();
        if let Ok(mut recent) = self.recent.lock() {
            recent.push_front(status::Decision {
                at: now.timestamp(),
                kind: kind.into(),
                reason: reason.into(),
                group: String::new(),
                message: message.chars().take(1000).collect(),
            });
            recent.truncate(status::KEEP);
        }
        let stamp = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let event = json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"generateName": format!("{CONFIG}."), "namespace": NAMESPACE},
            "involvedObject": {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "name": CONFIG,
                "namespace": NAMESPACE,
                "uid": self.config_uid,
            },
            "reason": reason,
            "message": message.chars().take(1000).collect::<String>(),
            "type": kind,
            "firstTimestamp": stamp,
            "lastTimestamp": stamp,
            "count": 1,
            "source": {"component": MADE_BY, "host": self.identity},
            "reportingComponent": MADE_BY,
            "reportingInstance": self.identity,
        });
        let sent = match serde_json::from_value::<Event>(event) {
            Ok(e) => Api::<Event>::namespaced(self.client.clone(), NAMESPACE)
                .create(&PostParams::default(), &e)
                .await
                .map(|_| ())
                .map_err(anyhow::Error::from),
            Err(e) => Err(e.into()),
        };
        if let Err(e) = sent {
            log(&format!("couldn't record the event: {e:#}"));
        }
    }
}
