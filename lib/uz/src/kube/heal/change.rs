// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! What changes nodes on purpose or by load (#125, part 2 of #98), in the
//! same `uz kube group verify`:
//!
//! - `image`: the workers' image changes, so every worker is out of date
//!   and rotated, new before old, one at a time; then it changes back.
//! - `provider`: the `ci` group moves to the other provider, node by
//!   node; then back.
//! - `scale`: 20 CI jobs are queued and a workspace that needs a node of
//!   its own starts: new `ci` nodes Ready within 5 minutes, the workspace
//!   running within 3; once they're gone, both groups back to `min`
//!   within 45 minutes.
//!
//! A change is made on the groups' ConfigMap only, the way
//! `uz kube group apply` delivers `groups.yaml`, and taken back the same
//! way: the user config never holds the test's groups. Throughout a
//! rotation every workload of two copies or more keeps one Ready, and
//! each single-pod service (#108) is down less than 2 minutes.

use super::*;
use crate::kube::cluster::{ZONE_LABEL, ZONE_TAINT_KEY};
use crate::kube::groups::CONFIG_KEY;
use crate::kube::remote::kubectl_stdin;
use crate::workspace;

/// How many CI jobs the scale drill queues.
pub const JOBS: usize = 20;
/// How long each of them runs.
const JOB_SECONDS: u32 = 60;
/// What the test's own pods and workspace carry, to find them again.
const VERIFY_LABEL: &str = "uzcode.ai/verify";
/// The test's workspace.
const WORKSPACE: &str = "verify";
/// A new `ci` node is Ready this soon after the jobs are queued.
const CI_READY_WITHIN: Duration = Duration::from_secs(5 * 60);
/// The workspace runs this soon after it's made.
const WORKSPACE_WITHIN: Duration = Duration::from_secs(3 * 60);
/// The groups are back at `min` this soon after the load is gone.
const IDLE_BACK: Duration = Duration::from_secs(45 * 60);
/// How long the queued jobs may take to all run.
const JOBS_DONE: Duration = Duration::from_secs(30 * 60);

/// The group of `role` in `zone`.
fn zone_group<'a>(snap: &'a Snapshot, zone: &str, blocked: &mut Vec<String>) -> Option<&'a String> {
    let group = snap
        .groups_of(Role::Worker)
        .into_iter()
        .find(|(_, g)| g.zone.as_deref() == Some(zone))
        .map(|(n, _)| n);
    if group.is_none() {
        blocked.push(format!("no group of zone {zone} (#96)"));
    }
    group
}

/// The nodes of `group`, after saying in `blocked` why the autoscaler
/// wouldn't rotate every one of them now.
fn rotatable<'a>(snap: &'a Snapshot, group: &str, blocked: &mut Vec<String>) -> Vec<&'a Value> {
    let Some(g) = snap.groups.get(group) else {
        blocked.push(format!("no group {group}"));
        return Vec::new();
    };
    let members = snap.members(group);
    let up = members.iter().filter(|n| ready(n)).count() as u32;
    if up < g.floor().max(1) {
        blocked.push(format!(
            "{group} has {up} Ready node(s) of {}",
            g.floor().max(1)
        ));
    }
    let by_hand: Vec<&str> = members
        .iter()
        .filter(|n| !made_by_group(n))
        .map(|n| name(n))
        .collect();
    if !by_hand.is_empty() {
        blocked.push(format!(
            "{group} has hand-made nodes, which carry no template and rotate only when marked: {} (#120)",
            by_hand.join(", ")
        ));
    }
    let template = g.template();
    let busy: Vec<&str> = members
        .iter()
        .filter(|n| {
            let a = &n["metadata"]["annotations"];
            a[REPLACE_ANNOTATION].is_string()
                || a[ROTATING_ANNOTATION].is_string()
                || (made_by_group(n) && label(n, TEMPLATE_LABEL) != Some(template.as_str()))
        })
        .map(|n| name(n))
        .collect();
    if !busy.is_empty() {
        blocked.push(format!("{group} is rotating {} already", busy.join(", ")));
    }
    let singles = members.iter().any(|n| !snap.singles_on(name(n)).is_empty());
    let window = g.rotate_window.as_deref();
    if singles && !in_window(window, snap.now) {
        blocked.push(format!(
            "outside {group}'s rotate_window ({} UTC): single-pod services move only then",
            window.unwrap_or_default()
        ));
    }
    for n in &members {
        let local = snap.local_on(name(n));
        if !local.is_empty() {
            blocked.push(format!(
                "{} holds local volumes ({}): it isn't rotated until that data moves (#96)",
                name(n),
                local.join(", ")
            ));
        }
        let pinned = snap.pinned_on(name(n));
        if !pinned.is_empty() {
            blocked.push(format!(
                "{} only may run {} (pinned by hostname): nothing could take them",
                name(n),
                pinned.join(", ")
            ));
        }
    }
    members
}

/// The workloads of two copies or more with every copy Ready: a rotation
/// must leave each of them one throughout.
fn doubled_ready(snap: &Snapshot) -> BTreeSet<String> {
    let ready = snap.ready_workloads();
    snap.doubled()
        .into_iter()
        .map(workload_key)
        .filter(|k| ready.contains(k))
        .collect()
}

/// A plan rotating every node of `group`.
fn rotation(snap: &Snapshot, drill: Drill, group: &str, members: &[&Value]) -> Plan {
    let mut plan = Plan::new(
        drill,
        group,
        members.iter().map(|n| name(n).to_string()).collect(),
    );
    for n in members {
        for s in snap.singles_on(name(n)) {
            if !plan.singles.iter().any(|o| o.workload == s.workload) {
                plan.singles.push(s);
            }
        }
    }
    let (riding, spread): (Vec<String>, Vec<String>) = doubled_ready(snap)
        .into_iter()
        .partition(|k| rides_single(snap, k, &plan.singles));
    plan.spread = spread.into_iter().collect();
    plan.unchecked = riding;
    plan
}

/// Whether `pod` is one of `single`'s: in its namespace, on its claims.
fn of_single(pod: &Value, single: &Single) -> bool {
    namespace(pod) == single.namespace
        && Snapshot::claims_of(pod).any(|c| single.claims.iter().any(|m| m == c))
}

/// Whether the workload `key` (`Deployment ns/name`) may only run near
/// one of `singles`: a required pod affinity to its pod, like a backend
/// to its database. Two copies of it are down while that one moves, so
/// it's held to the single-pod limit, not to "never down".
fn rides_single(snap: &Snapshot, key: &str, singles: &[Single]) -> bool {
    let Some(w) = snap.workloads.iter().find(|w| workload_key(w) == key) else {
        return false;
    };
    let terms = list(
        &w["spec"]["template"]["spec"]["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"],
    );
    terms.iter().any(|term| {
        let Some(wanted) = term["labelSelector"]["matchLabels"].as_object() else {
            return false;
        };
        let scope: Vec<&str> = list(&term["namespaces"])
            .iter()
            .filter_map(Value::as_str)
            .collect();
        snap.pods
            .iter()
            .filter(|p| {
                if scope.is_empty() {
                    namespace(p) == namespace(w)
                } else {
                    scope.contains(&namespace(p))
                }
            })
            .filter(|p| {
                wanted
                    .iter()
                    .all(|(k, v)| p["metadata"]["labels"].get(k) == Some(v))
            })
            .any(|p| singles.iter().any(|s| of_single(p, s)))
    })
}

/// The workers' image changed: the same image by its other name at its
/// provider, so every worker is out of date.
pub(super) fn image_plan(snap: &Snapshot, blocked: &mut Vec<String>) -> Option<Plan> {
    let group = worker_group(snap, blocked)?;
    let members = rotatable(snap, group, blocked);
    let g = snap.groups.get(group)?;
    let providers: BTreeSet<&str> = g.providers.iter().map(|o| o.name.as_str()).collect();
    if providers.len() != 1 {
        blocked.push(format!(
            "{group} is at {} providers: its image has no other name all of them know",
            providers.len()
        ));
    }
    Some(rotation(snap, Drill::Image, group, &members))
}

/// The `ci` group onto the other provider, in the locations the groups
/// of its role have there.
pub(super) fn provider_plan(snap: &Snapshot, blocked: &mut Vec<String>) -> Option<Plan> {
    let group = zone_group(snap, "ci", blocked)?;
    let members = rotatable(snap, group, blocked);
    let g = snap.groups.get(group)?;
    let [now] = &g.providers[..] else {
        blocked.push(format!(
            "{group} has {} providers: the drill moves a group of one",
            g.providers.len()
        ));
        return None;
    };
    if !g.floating_ips.is_empty() {
        blocked.push(format!(
            "{group} has Floating IPs, which stay at {}",
            now.name
        ));
    }
    for n in &members {
        let volumes = snap.volume_locations(name(n));
        if !volumes.is_empty() {
            blocked.push(format!(
                "{} uses volumes in {}, which stay at {}",
                name(n),
                volumes.into_iter().collect::<Vec<_>>().join(", "),
                now.name
            ));
        }
    }
    let Some(other) = providers_used(&snap.groups)
        .into_iter()
        .find(|p| *p != now.name)
    else {
        blocked.push(format!(
            "no group is at a provider other than {}: nowhere to move {group}",
            now.name
        ));
        return None;
    };
    // Its role's places there first, else any group's.
    let mut locations: Vec<String> = Vec::new();
    for same_role in [true, false] {
        for (_, o) in snap.groups.values().flat_map(|x| {
            x.providers
                .iter()
                .filter(|o| o.name == other)
                .map(move |o| (x, o))
                .filter(move |(x, _)| !same_role || x.role == g.role)
        }) {
            for l in &o.locations {
                if !locations.contains(l) {
                    locations.push(l.clone());
                }
            }
        }
        if !locations.is_empty() {
            break;
        }
    }
    let mut plan = rotation(snap, Drill::Provider, group, &members);
    plan.to = Some(Offer {
        name: other,
        server_type: String::new(),
        locations,
    });
    Some(plan)
}

/// How a workspace there was made: its image, whether it pulls with the
/// registry's secret, and its home volume's storage class.
fn workspace_image(snap: &Snapshot) -> Option<(String, bool, Option<String>)> {
    snap.workloads
        .iter()
        .filter(|w| w["kind"] == "Deployment" && namespace(w) == workspace::NAMESPACE)
        .filter(|w| w["metadata"]["labels"][workspace::LABEL].is_string())
        .find_map(|w| {
            let pod = &w["spec"]["template"]["spec"];
            let image = pod["containers"][0]["image"].as_str()?;
            // Its home's class: the cluster's default may be one a
            // workspace node can't provision (local-path).
            let class = list(&pod["volumes"])
                .iter()
                .filter_map(|v| v["persistentVolumeClaim"]["claimName"].as_str())
                .find_map(|c| {
                    snap.pvcs
                        .iter()
                        .find(|p| namespace(p) == workspace::NAMESPACE && name(p) == c)
                })
                .and_then(|p| p["spec"]["storageClassName"].as_str())
                .map(str::to_string);
            Some((
                image.to_string(),
                !list(&pod["imagePullSecrets"]).is_empty(),
                class,
            ))
        })
}

/// 20 CI jobs on `ci` and a workspace on `workspace`: both follow the
/// load, and neither is at its `max`.
pub(super) fn scale_plan(snap: &Snapshot, blocked: &mut Vec<String>) -> Option<Plan> {
    let ci = zone_group(snap, "ci", blocked);
    let ws = zone_group(snap, "workspace", blocked);
    let (ci, ws) = (ci?, ws?);
    for group in [ci, ws] {
        let g = snap.groups.get(group)?;
        let Some(max) = g.max.filter(|m| *m > g.floor()) else {
            blocked.push(format!(
                "{group} doesn't follow the load: it has no min and max"
            ));
            continue;
        };
        let members = snap.members(group);
        if members.len() as u32 >= max {
            blocked.push(format!(
                "{group} is at its max of {max} already: it couldn't grow"
            ));
        }
        let up = members.iter().filter(|n| ready(n)).count() as u32;
        if up < g.floor() {
            blocked.push(format!("{group} has {up} Ready node(s) of {}", g.floor()));
        }
    }
    let image = workspace_image(snap);
    if image.is_none() {
        blocked.push("no workspace to take the image from (uz ws up)".into());
    }
    let mut plan = Plan::new(Drill::Scale, ci, Vec::new());
    plan.groups = vec![ci.clone(), ws.clone()];
    plan.workspace = image;
    Some(plan)
}

/// What a rotation or the scale drill will do, for people.
pub(super) fn describe(plan: &Plan) -> String {
    let nodes = plan.nodes.join(", ");
    let mut text = match plan.drill {
        Drill::Image => format!(
            "every node of {} ({nodes}) rotated onto its image by the provider's other name for it, then back",
            plan.group
        ),
        Drill::Provider => {
            let (name, locations) = plan
                .to
                .as_ref()
                .map(|o| (o.name.as_str(), o.locations.join(", ")))
                .unwrap_or_default();
            format!(
                "every node of {} ({nodes}) moved to {name} {locations}, on its cheapest server type as big as today's, then back",
                plan.group
            )
        }
        _ => {
            let (ci, ws) = (
                plan.groups.first().cloned().unwrap_or_default(),
                plan.groups.get(1).cloned().unwrap_or_default(),
            );
            return format!(
                "{JOBS} CI jobs queued on {ci}, each new node Ready within {}m; a workspace needing a node of its own on {ws}, running within {}m; both back to min within {}m of idle",
                CI_READY_WITHIN.as_secs() / 60,
                WORKSPACE_WITHIN.as_secs() / 60,
                IDLE_BACK.as_secs() / 60
            );
        }
    };
    text.push_str(&format!(
        "; {} workload(s) of two copies or more keep one Ready",
        plan.spread.len()
    ));
    if !plan.unchecked.is_empty() {
        text.push_str(&format!(
            "; riding on a single-pod service, so each back within {}m: {}",
            PLANNED_GAP.as_secs() / 60,
            plan.unchecked.join(", ")
        ));
    }
    text
}

// ---- rotations -----------------------------------------------------------

/// Why `group` isn't all on `template` yet: a node made from another
/// one still there, or fewer Ready nodes than its size.
pub fn on_template(snap: &Snapshot, group: &str, template: &str) -> Option<String> {
    let g = snap.groups.get(group)?;
    if g.template() != template {
        return Some(format!("{group}'s ConfigMap isn't on template {template}"));
    }
    let members = snap.members(group);
    let old: Vec<String> = members
        .iter()
        .filter(|n| label(n, TEMPLATE_LABEL) != Some(template))
        .map(|n| {
            let a = &n["metadata"]["annotations"];
            let moving = a["uzcode.ai/moving"]
                .as_str()
                .and_then(|m| serde_json::from_str::<Value>(m).ok())
                .and_then(|m| m["workload"].as_str().map(str::to_string));
            match moving {
                Some(w) => format!("{} (moving {w})", name(n)),
                None if n["spec"]["unschedulable"] == true => format!("{} (draining)", name(n)),
                None => name(n).to_string(),
            }
        })
        .collect();
    if !old.is_empty() {
        return Some(format!(
            "{group}: still on the old template: {}",
            old.join(", ")
        ));
    }
    let up = members.iter().filter(|n| ready(n)).count() as u32;
    if up < g.floor().max(1) {
        return Some(format!("{group}: {up} of {} Ready", g.floor().max(1)));
    }
    None
}

/// The same image by the provider's other name for it: a name by its id
/// (Hetzner) or uuid (UpCloud), x86 where there's a choice, and an id or
/// uuid by its name.
pub fn alternate_image(images: &[Value], image: &str) -> Option<String> {
    let id = |i: &Value| i.get("uuid").or(i.get("id")).map(cloud::text);
    if let Some(i) = images.iter().find(|i| id(i).as_deref() == Some(image)) {
        return i["code"].as_str().map(str::to_string);
    }
    images
        .iter()
        .filter(|i| i["architecture"].as_str().is_none_or(|a| a == "x86"))
        .find(|i| i["code"] == image)
        .and_then(id)
}

/// The cheapest x86 server type in `types` with at least `cpu` cores and
/// `memory_gb`, priced in every one of `locations` (by its dearest).
pub fn pick_type(
    types: &[Value],
    prices: &[cloud::Price],
    cpu: f64,
    memory_gb: f64,
    locations: &[String],
) -> Option<String> {
    types
        .iter()
        .filter(|t| t["architecture"].as_str().is_none_or(|a| a == "x86"))
        .filter(|t| {
            t["cpu"].as_f64().unwrap_or(0.0) >= cpu
                && t["memory_gb"].as_f64().unwrap_or(0.0) >= memory_gb
        })
        .filter_map(|t| {
            let name = t["provider_server_type"].as_str()?;
            let dearest = locations
                .iter()
                .map(|l| {
                    prices
                        .iter()
                        .find(|p| p.server_type == name && &p.location == l)
                        .map(|p| p.hourly)
                })
                .collect::<Option<Vec<f64>>>()?
                .into_iter()
                .fold(0.0, f64::max);
            Some((dearest, name))
        })
        .min_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, n)| n.to_string())
}

impl Target {
    /// Puts `group` on the groups' ConfigMap as `as_now`, the rest as it is.
    async fn set_group(&self, group: &str, as_now: &Group) -> Result<()> {
        let config = self
            .json(&["-n", NAMESPACE, "get", "configmap", CONFIG])
            .await?;
        let mut groups = groups_from_config(&config)?;
        groups.insert(group.to_string(), as_now.clone());
        let patch = json!({"data": {CONFIG_KEY: serde_json::to_string_pretty(&groups)?}});
        self.kubectl(&[
            "-n",
            NAMESPACE,
            "patch",
            "configmap",
            CONFIG,
            "--type=merge",
            "-p",
            &patch.to_string(),
        ])
        .await
        .map(|_| ())
    }

    async fn other_image(&self, group: &Group) -> Result<String> {
        let provider = &group.providers.first().context("no provider")?.name;
        let (p, creds) = self.provider(provider)?;
        let images = p
            .list_images(creds)
            .await
            .map_err(|e| anyhow!("listing {provider}'s images: {e}"))?;
        alternate_image(&images, &group.image)
            .with_context(|| format!("{provider} has no other name for {}", group.image))
    }

    /// `to` with the server type at its provider closest to the one
    /// `from` has now.
    async fn other_offer(&self, from: &Offer, to: &Offer) -> Result<Offer> {
        let (p, creds) = self.provider(&from.name)?;
        let ours = p
            .list_server_types(creds)
            .await
            .map_err(|e| anyhow!("listing {}'s server types: {e}", from.name))?;
        let now = ours
            .iter()
            .find(|t| t["provider_server_type"] == from.server_type.as_str())
            .with_context(|| format!("{} has no server type {}", from.name, from.server_type))?;
        let (cpu, memory) = (
            now["cpu"].as_f64().unwrap_or(0.0),
            now["memory_gb"].as_f64().unwrap_or(0.0),
        );
        let (q, creds) = self.provider(&to.name)?;
        let theirs = q
            .list_server_types(creds)
            .await
            .map_err(|e| anyhow!("listing {}'s server types: {e}", to.name))?;
        let prices = q
            .prices(creds)
            .await
            .map_err(|e| anyhow!("listing {}'s prices: {e}", to.name))?;
        let server_type =
            pick_type(&theirs, &prices, cpu, memory, &to.locations).with_context(|| {
                format!(
                    "{} has no x86 server type of {cpu} cores and {memory} GB in {}",
                    to.name,
                    to.locations.join(", ")
                )
            })?;
        Ok(Offer {
            server_type,
            ..to.clone()
        })
    }
}

/// Every workload of `keys` asked every few seconds: the longest each had
/// no copy Ready.
struct Watch {
    stop: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<BTreeMap<String, Duration>>,
}

impl Watch {
    fn start(context: &str, keys: &BTreeSet<String>) -> Watch {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let (context, keys) = (context.to_string(), keys.clone());
        let handle = tokio::spawn(async move {
            let mut longest: BTreeMap<String, Duration> = BTreeMap::new();
            let mut since: BTreeMap<String, Instant> = BTreeMap::new();
            while !flag.load(Ordering::Relaxed) && !keys.is_empty() {
                let at = Instant::now();
                let got = kubectl(
                    &context,
                    &[
                        "--request-timeout=5s",
                        "get",
                        "deployments,statefulsets",
                        "-A",
                        "-o",
                        "json",
                    ],
                )
                .await
                .ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok());
                // The API not answering isn't a workload being down.
                if let Some(v) = got {
                    let up: BTreeSet<String> = list(&v["items"])
                        .iter()
                        .filter(|w| replicas(w).1 > 0)
                        .map(workload_key)
                        .collect();
                    for k in &keys {
                        if up.contains(k) {
                            if let Some(s) = since.remove(k) {
                                let d = longest.entry(k.clone()).or_default();
                                *d = (*d).max(at - s);
                            }
                        } else {
                            since.entry(k.clone()).or_insert(at);
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(3).saturating_sub(at.elapsed())).await;
            }
            for (k, s) in since {
                let d = longest.entry(k).or_default();
                *d = (*d).max(s.elapsed());
            }
            longest
        });
        Watch { stop, handle }
    }

    async fn finish(self) -> BTreeMap<String, Duration> {
        self.stop.store(true, Ordering::Relaxed);
        self.handle.await.unwrap_or_default()
    }
}

/// The image or provider drill: the group changed, every node rotated;
/// then changed back, every node rotated again. A workload of two copies
/// never without one, each single-pod service down less than 2 minutes.
pub(super) async fn rotate_group(
    t: &Target,
    plan: &Plan,
    out: &mut dyn FnMut(&str),
    seen: &mut Vec<String>,
) -> Result<()> {
    let snap = t.snapshot().await?;
    let from = snap
        .groups
        .get(&plan.group)
        .cloned()
        .with_context(|| format!("no group {}", plan.group))?;
    let mut to = from.clone();
    match plan.drill {
        Drill::Image => {
            to.image = t.other_image(&from).await?;
            out(&format!(
                "  {}'s image: {} for {}, the same image by its other name",
                plan.group, to.image, from.image
            ));
        }
        _ => {
            let now = from.providers.first().context("no provider")?;
            let offer = t
                .other_offer(now, plan.to.as_ref().context("no provider to go to")?)
                .await?;
            out(&format!(
                "  {}: {} {} {} for {} {} {}",
                plan.group,
                offer.name,
                offer.server_type,
                offer.locations.join(","),
                now.name,
                now.server_type,
                now.locations.join(",")
            ));
            to.providers = vec![offer];
        }
    }
    let watched: BTreeSet<String> = plan.spread.iter().chain(&plan.unchecked).cloned().collect();
    let watch = Watch::start(&t.context, &watched);
    let singles = Singles::start(&t.context, &plan.singles, None);
    let result: Result<()> = async {
        change_to(t, plan, out, seen, &to, "there").await?;
        change_to(t, plan, out, seen, &from, "back").await
    }
    .await;
    if result.is_err() {
        match t.set_group(&plan.group, &from).await {
            Ok(()) => out(&format!(
                "  put {} back as it was; the autoscaler rotates its nodes back by itself",
                plan.group
            )),
            Err(e) => out(&format!(
                "  couldn't put {} back: {e:#}; uz kube group apply does",
                plan.group
            )),
        }
    }
    let over = singles.finish(PLANNED_GAP, seen).await;
    let down = watch.finish().await;
    let riding = |k: &String| plan.unchecked.contains(k);
    let mut failed: Vec<String> = down
        .iter()
        .filter(|(k, d)| **d >= if riding(k) { PLANNED_GAP } else { BLIP })
        .map(|(k, d)| format!("{k} had no copy Ready for {}", secs(*d)))
        .collect();
    let longest = |pick: &dyn Fn(&String) -> bool| {
        down.iter()
            .filter(|(k, _)| pick(k))
            .map(|(_, d)| *d)
            .max()
            .map(secs)
            .unwrap_or_else(|| "never".into())
    };
    seen.push(format!(
        "{} workload(s) of two copies or more watched; longest without a copy: {}",
        plan.spread.len(),
        longest(&|k| !riding(k))
    ));
    for k in &plan.unchecked {
        seen.push(format!(
            "{k}, riding on a single-pod service: longest without a copy {} (within {}m: {})",
            longest(&|o| o == k),
            PLANNED_GAP.as_secs() / 60,
            if down.get(k).is_none_or(|d| *d < PLANNED_GAP) {
                "yes"
            } else {
                "no"
            }
        ));
    }
    result?;
    failed.extend(over);
    if !failed.is_empty() {
        bail!("{}", failed.join("; "));
    }
    Ok(())
}

/// `plan`'s group set to `group` on the ConfigMap, and waited for until
/// every node is made from it and every workload is ready again.
async fn change_to(
    t: &Target,
    plan: &Plan,
    out: &mut dyn FnMut(&str),
    seen: &mut Vec<String>,
    group: &Group,
    leg: &str,
) -> Result<()> {
    let snap = t.snapshot().await?;
    let before = snap.ready_workloads();
    let old: BTreeSet<String> = snap
        .members(&plan.group)
        .iter()
        .map(|n| name(n).to_string())
        .collect();
    let template = group.template();
    t.set_group(&plan.group, group).await?;
    out(&format!(
        "  {leg}: {} on template {template}, {} node(s) out of date",
        plan.group,
        old.len()
    ));
    let timeout = ROTATE_BACK * old.len().max(1) as u32;
    let (took, snap) = t
        .until(timeout, out, &|s| on_template(s, &plan.group, &template))
        .await?;
    seen.push(format!(
        "{leg}: every node of {} rotated after {}",
        plan.group,
        secs(took)
    ));
    seen.push(new_nodes(&snap, &plan.group, &old));
    let (took, _) = t
        .until(WORKLOADS_BACK, out, &|s| settled(s, &before))
        .await?;
    seen.push(format!("{leg}: every workload ready {} later", secs(took)));
    Ok(())
}

// ---- load ------------------------------------------------------------------

/// A CPU quantity in cores: `2`, `500m`.
fn cores(text: &str) -> Option<f64> {
    match text.strip_suffix('m') {
        Some(milli) => milli.parse::<f64>().ok().map(|m| m / 1000.0),
        None => text.parse().ok(),
    }
}

/// What a CI job asks for and runs in: the biggest of the pools (`uz ci`),
/// at least a core, so the jobs need more than the nodes there are.
pub fn job_shape(pools: &Value, fallback_image: &str) -> (String, String, String) {
    let biggest = pools
        .as_object()
        .into_iter()
        .flat_map(|m| m.values())
        .max_by(|a, b| {
            let c = |p: &Value| p["cpu"].as_str().and_then(cores).unwrap_or(0.0);
            c(a).total_cmp(&c(b))
        });
    let cpu = biggest
        .and_then(|p| p["cpu"].as_str())
        .filter(|c| cores(c).is_some_and(|c| c >= 1.0))
        .unwrap_or("1");
    let memory = biggest.and_then(|p| p["memory"].as_str()).unwrap_or("1Gi");
    let image = biggest
        .and_then(|p| p["labels"].as_object())
        .and_then(|l| l.values().find_map(Value::as_str))
        .unwrap_or(fallback_image);
    (cpu.to_string(), memory.to_string(), image.to_string())
}

/// The `n`th CI job: a pod in `ci` placed like `uz ci`'s, asking for
/// `cpu` and `memory`, sleeping a minute.
pub fn ci_job(n: usize, image: &str, cpu: &str, memory: &str, pull_secret: bool) -> Value {
    let mut pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": format!("verify-ci-{n:02}"),
            "namespace": crate::ci::NAMESPACE,
            // It only sleeps: runc, where `ci` requires gVisor of the jobs.
            "labels": {
                VERIFY_LABEL: "scale",
                crate::kube::roles::sandbox::NAMESPACE_LABEL: crate::kube::roles::sandbox::EXEMPT,
            },
        },
        "spec": {
            "restartPolicy": "Never",
            "terminationGracePeriodSeconds": 5,
            "hostUsers": false,
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "nodeSelector": {ZONE_LABEL: crate::ci::ZONE},
            "tolerations": [{
                "key": ZONE_TAINT_KEY, "operator": "Equal", "value": crate::ci::ZONE,
                "effect": "NoExecute",
            }],
            "containers": [{
                "name": "job",
                "image": image,
                "command": ["sleep", JOB_SECONDS.to_string()],
                "resources": {
                    "requests": {"cpu": cpu, "memory": memory},
                    "limits": {"memory": memory},
                },
            }],
        },
    });
    if pull_secret {
        pod["spec"]["imagePullSecrets"] = json!([{"name": crate::ci::PULL_SECRET}]);
    }
    pod
}

/// The test's workspace, as `uz ws up` makes one, but needing a node no
/// other workspace is on: an empty one of the group, else a new one.
pub fn workspace_objects(image: &str, pull_secret: bool, class: Option<&str>) -> Vec<Value> {
    let spec = workspace::Spec {
        name: WORKSPACE.into(),
        image: image.into(),
        user: workspace::User {
            name: WORKSPACE.into(),
            uid: 1000,
        },
        pull_secret,
        size: "10Gi".into(),
        class: class.map(str::to_string),
        cpu: None,
        memory: None,
        zoned: true,
        // runc: it tests the autoscaler, and a node new for it may not
        // have gVisor by the time the pod is placed.
        runtime_class: None,
    };
    let mut objects = workspace::manifests(&spec, "");
    objects.push(workspace::claim(&spec));
    for o in &mut objects {
        o["metadata"]["labels"][VERIFY_LABEL] = json!("scale");
        if o["kind"] == "Deployment" {
            // Nobody's code runs in it, so it may be on runc where the
            // workspaces' namespace requires gVisor (#238).
            o["spec"]["template"]["metadata"]["labels"]
                [crate::kube::roles::sandbox::NAMESPACE_LABEL] =
                json!(crate::kube::roles::sandbox::EXEMPT);
            o["spec"]["template"]["spec"]["affinity"] = json!({"podAntiAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": [{
                    "labelSelector": {"matchExpressions": [
                        {"key": workspace::LABEL, "operator": "Exists"},
                    ]},
                    "topologyKey": "kubernetes.io/hostname",
                }],
            }});
        }
    }
    objects
}

/// When `object` last turned `condition` (Ready) true, in seconds since
/// the epoch.
fn ready_since(object: &Value) -> Option<i64> {
    list(&object["status"]["conditions"])
        .iter()
        .find(|c| c["type"] == "Ready" && c["status"] == "True")
        .and_then(|c| c["lastTransitionTime"].as_str())
        .and_then(epoch)
}

/// The test's workspace pod, Ready, and since when.
fn workspace_ready(snap: &Snapshot) -> Option<i64> {
    snap.pods
        .iter()
        .filter(|p| namespace(p) == workspace::NAMESPACE && !terminating(p))
        .filter(|p| p["metadata"]["labels"][workspace::LABEL] == WORKSPACE)
        .find_map(ready_since)
}

/// How many of the test's CI jobs haven't finished.
fn jobs_left(snap: &Snapshot) -> usize {
    snap.pods
        .iter()
        .filter(|p| {
            namespace(p) == crate::ci::NAMESPACE && p["metadata"]["labels"][VERIFY_LABEL] == "scale"
        })
        .filter(|p| !matches!(p["status"]["phase"].as_str(), Some("Succeeded" | "Failed")))
        .count()
}

/// How many new nodes the jobs should bring to `group`, which has `count`
/// now: as many as hold them by CPU, up to its `max`, at least one.
pub fn expected_new(group: &Group, count: u32, node_cores: f64, job_cores: f64) -> u32 {
    let per_node = (node_cores / job_cores).floor().max(1.0);
    let needed = (JOBS as f64 / per_node).ceil() as u32;
    let room = group.max.unwrap_or(count).saturating_sub(count);
    needed.saturating_sub(count).max(1).min(room)
}

/// Why `groups` aren't back at their `min`: a group with more nodes,
/// and which.
pub fn at_min(snap: &Snapshot, groups: &[String]) -> Option<String> {
    let over: Vec<String> = groups
        .iter()
        .filter_map(|g| {
            let floor = snap.groups.get(g)?.floor();
            let members = snap.members(g);
            (members.len() as u32 > floor).then(|| {
                format!(
                    "{g}: {} node(s), min {floor} ({})",
                    members.len(),
                    members
                        .iter()
                        .map(|n| name(n))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
        })
        .collect();
    (!over.is_empty()).then(|| over.join("; "))
}

/// The scale drill.
pub(super) async fn load(
    t: &Target,
    plan: &Plan,
    out: &mut dyn FnMut(&str),
    seen: &mut Vec<String>,
) -> Result<()> {
    let result = grow_and_shrink(t, plan, out, seen).await;
    // Whatever happened, the test's load goes.
    for (ns, kinds) in [
        (crate::ci::NAMESPACE, "pods"),
        (workspace::NAMESPACE, "deployments,services,configmaps,pvc"),
    ] {
        let selector = format!("{VERIFY_LABEL}=scale");
        if let Err(e) = t
            .kubectl(&[
                "-n",
                ns,
                "delete",
                kinds,
                "-l",
                &selector,
                "--ignore-not-found",
                "--wait=false",
            ])
            .await
        {
            out(&format!(
                "  couldn't delete the test's {kinds} in {ns}: {e:#}"
            ));
        }
    }
    result
}

async fn grow_and_shrink(
    t: &Target,
    plan: &Plan,
    out: &mut dyn FnMut(&str),
    seen: &mut Vec<String>,
) -> Result<()> {
    let (ci, ws) = match &plan.groups[..] {
        [ci, ws] => (ci.clone(), ws.clone()),
        _ => bail!("the scale drill needs the ci and workspace groups"),
    };
    let (ws_image, ws_pull, ws_class) = plan.workspace.clone().context("no workspace image")?;
    let pools = t
        .json(&[
            "-n",
            crate::ci::SYSTEM_NAMESPACE,
            "get",
            "configmap",
            crate::ci::POOLS_CONFIG,
        ])
        .await
        .ok()
        .and_then(|c| c["data"]["pools.json"].as_str().map(str::to_string))
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .unwrap_or(Value::Null);
    let (cpu, memory, image) = job_shape(&pools, &ws_image);
    let pull = t
        .kubectl(&[
            "-n",
            crate::ci::NAMESPACE,
            "get",
            "secret",
            crate::ci::PULL_SECRET,
        ])
        .await
        .is_ok();
    let snap = t.snapshot().await?;
    let group = snap.groups.get(&ci).cloned().context("no ci group")?;
    let before: BTreeMap<String, BTreeSet<String>> = [&ci, &ws]
        .into_iter()
        .map(|g| {
            (
                g.clone(),
                snap.members(g)
                    .iter()
                    .map(|n| name(n).to_string())
                    .collect(),
            )
        })
        .collect();
    let node_cores = snap
        .members(&ci)
        .iter()
        .filter_map(|n| n["status"]["allocatable"]["cpu"].as_str().and_then(cores))
        .fold(0.0, f64::max);
    let want = expected_new(
        &group,
        before[&ci].len() as u32,
        node_cores,
        cores(&cpu).unwrap_or(1.0),
    );

    // Leftovers of a run that was cut short go first.
    t.kubectl(&[
        "-n",
        crate::ci::NAMESPACE,
        "delete",
        "pods",
        "-l",
        &format!("{VERIFY_LABEL}=scale"),
        "--ignore-not-found",
    ])
    .await?;
    let jobs: Vec<Value> = (1..=JOBS)
        .map(|n| ci_job(n, &image, &cpu, &memory, pull))
        .collect();
    let queued = chrono::Utc::now().timestamp();
    kubectl_stdin(
        &t.context,
        &["create", "-f", "-"],
        &json!({"apiVersion": "v1", "kind": "List", "items": jobs}).to_string(),
    )
    .await?;
    out(&format!(
        "  queued {JOBS} CI jobs of {cpu} CPU and {memory} in {image}; {ci} has {}, {want} new expected",
        before[&ci].len()
    ));
    let made = chrono::Utc::now().timestamp();
    kubectl_stdin(
        &t.context,
        &["apply", "-f", "-"],
        &json!({"apiVersion": "v1", "kind": "List", "items": workspace_objects(&ws_image, ws_pull, ws_class.as_deref())})
            .to_string(),
    )
    .await?;
    out(&format!(
        "  started workspace {WORKSPACE} on {ws}, away from the other workspaces"
    ));

    // Grown: the new ci nodes Ready, the workspace running.
    let grown = RefCell::new((BTreeMap::<String, i64>::new(), None::<i64>));
    let waited = t
        .until(CI_READY_WITHIN + WORKSPACE_WITHIN, out, &|s| {
            let mut g = grown.borrow_mut();
            for n in s.members(&ci) {
                if !before[&ci].contains(name(n))
                    && let Some(at) = ready_since(n).filter(|_| ready(n))
                {
                    g.0.entry(name(n).to_string()).or_insert(at);
                }
            }
            if g.1.is_none() {
                g.1 = workspace_ready(s);
            }
            let mut why = Vec::new();
            if (g.0.len() as u32) < want {
                why.push(format!("{ci}: {} of {want} new node(s) Ready", g.0.len()));
            }
            if g.1.is_none() {
                why.push(format!("workspace {WORKSPACE} not running"));
            }
            (!why.is_empty()).then(|| why.join("; "))
        })
        .await;
    let (nodes, ws_at) = grown.into_inner();
    let mut failed = Vec::new();
    for (n, at) in &nodes {
        let took = Duration::from_secs((at - queued).max(0) as u64);
        seen.push(format!(
            "{n} Ready {} after the jobs were queued",
            secs(took)
        ));
        if took >= CI_READY_WITHIN {
            failed.push(format!(
                "{n} took {} to be Ready (under {}m)",
                secs(took),
                CI_READY_WITHIN.as_secs() / 60
            ));
        }
    }
    match ws_at {
        Some(at) => {
            let took = Duration::from_secs((at - made).max(0) as u64);
            let snap = t.snapshot().await?;
            let on = snap
                .pods
                .iter()
                .filter(|p| p["metadata"]["labels"][workspace::LABEL] == WORKSPACE)
                .find_map(|p| p["spec"]["nodeName"].as_str())
                .unwrap_or("?")
                .to_string();
            let new = if before[&ws].contains(&on) {
                ""
            } else {
                "new "
            };
            seen.push(format!(
                "workspace {WORKSPACE} running {} after it was made, on {new}node {on}",
                secs(took)
            ));
            if took >= WORKSPACE_WITHIN {
                failed.push(format!(
                    "the workspace took {} to run (under {}m)",
                    secs(took),
                    WORKSPACE_WITHIN.as_secs() / 60
                ));
            }
        }
        None => failed.push(format!("workspace {WORKSPACE} never ran")),
    }
    if let Err(e) = waited {
        failed.push(format!("{e:#}"));
    }
    t.kubectl(&[
        "-n",
        workspace::NAMESPACE,
        "delete",
        "deployments,services,configmaps,pvc",
        "-l",
        &format!("{VERIFY_LABEL}=scale"),
        "--ignore-not-found",
        "--wait=false",
    ])
    .await?;
    if !failed.is_empty() {
        bail!("{}", failed.join("; "));
    }

    // Shrunk: the jobs done, both groups back to min.
    let (took, _) = t
        .until(JOBS_DONE, out, &|s| {
            let left = jobs_left(s);
            (left > 0).then(|| format!("{left} of {JOBS} CI jobs not done"))
        })
        .await?;
    seen.push(format!(
        "every CI job done {} after the first Ready",
        secs(took)
    ));
    t.kubectl(&[
        "-n",
        crate::ci::NAMESPACE,
        "delete",
        "pods",
        "-l",
        &format!("{VERIFY_LABEL}=scale"),
        "--ignore-not-found",
    ])
    .await?;
    let groups = [ci.clone(), ws.clone()];
    let (took, _) = t.until(IDLE_BACK, out, &|s| at_min(s, &groups)).await?;
    seen.push(format!(
        "{ci} and {ws} back to min {} after the load was gone",
        secs(took)
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(zone: &str, min: u32, max: u32, provider: &str) -> Group {
        serde_json::from_value(json!({
            "role": "worker",
            "zone": zone,
            "providers": [{"name": provider, "server_type": "x", "locations": ["l1"]}],
            "min": min,
            "max": max,
        }))
        .unwrap()
    }

    fn member(name: &str, group: &str, template: Option<&str>) -> Value {
        let mut labels = json!({GROUP_LABEL: group, REGION_LABEL: "l1", "provider": "hetzner"});
        if let Some(t) = template {
            labels[TEMPLATE_LABEL] = json!(t);
        }
        json!({
            "kind": "Node",
            "metadata": {"name": name, "labels": labels},
            "status": {"conditions": [{"type": "Ready", "status": "True",
                "lastTransitionTime": "2026-12-20T10:00:00Z"}]},
        })
    }

    fn snap() -> Snapshot {
        let mut groups = Groups::new();
        groups.insert("ci".into(), group("ci", 1, 3, "upcloud"));
        groups.insert("workspace".into(), group("workspace", 1, 3, "hetzner"));
        let mut workers = group("worker", 2, 2, "hetzner");
        workers.min = None;
        workers.max = None;
        workers.size = Some(2);
        groups.insert("workers".into(), workers);
        let t = |g: &str| groups[g].template();
        let nodes = vec![
            member("ci-a", "ci", Some(&t("ci"))),
            member("ws-a", "workspace", Some(&t("workspace"))),
            member("w-a", "workers", Some(&t("workers"))),
            member("w-b", "workers", Some(&t("workers"))),
        ];
        Snapshot {
            now: 1000,
            lease_renewed: Some(990),
            etcd_ok: true,
            groups,
            nodes,
            workloads: vec![json!({
                "kind": "Deployment",
                "metadata": {"name": "ws-dev", "namespace": "workspace",
                    "labels": {workspace::LABEL: "dev"}},
                "spec": {"template": {"spec": {
                    "containers": [{"image": "registry.example/base:latest"}],
                    "imagePullSecrets": [{"name": "registry"}],
                    "volumes": [{"name": "home", "persistentVolumeClaim": {"claimName": "ws-dev"}}],
                }}},
            })],
            pvcs: vec![
                json!({"metadata": {"name": "ws-dev", "namespace": "workspace"},
                "spec": {"storageClassName": "hcloud-volumes"}}),
            ],
            ..Snapshot::default()
        }
    }

    #[test]
    fn every_worker_rotates_for_an_image_change() {
        let s = snap();
        let p = plan(&s, Drill::Image, None).unwrap();
        assert_eq!(p.group, "workers");
        assert_eq!(p.nodes, ["w-a", "w-b"]);
        assert!(p.describe().contains("then back"));
    }

    #[test]
    fn a_backend_bound_to_its_database_rides_on_it() {
        let mut s = snap();
        let claim = |name: &str| {
            json!({"metadata": {"name": name, "namespace": "app"},
            "spec": {"volumeName": format!("pv-{name}"), "accessModes": ["ReadWriteOnce"]}})
        };
        s.pvcs = vec![claim("data")];
        s.pvs = vec![
            json!({"metadata": {"name": "pv-data"}, "spec": {"nodeAffinity": {"required":
            {"nodeSelectorTerms": [{"matchExpressions": [{"key": "csi.hetzner.cloud/location",
            "operator": "In", "values": ["l1"]}]}]}}}}),
        ];
        s.pods.push(json!({"metadata": {"name": "db-0", "namespace": "app",
            "labels": {"app": "db"},
            "ownerReferences": [{"kind": "StatefulSet", "name": "db", "controller": true}]},
            "spec": {"nodeName": "w-a", "volumes": [{"persistentVolumeClaim": {"claimName": "data"}}]},
            "status": {"phase": "Running"}}));
        let deploy = |name: &str, affinity: Value| {
            json!({"kind": "Deployment",
            "metadata": {"name": name, "namespace": "app"},
            "spec": {"replicas": 2, "selector": {"matchLabels": {"app": name}},
                "template": {"spec": {"affinity": affinity}}},
            "status": {"readyReplicas": 2}})
        };
        s.workloads.push(deploy(
            "backend",
            json!({"podAffinity": {
            "requiredDuringSchedulingIgnoredDuringExecution": [{
                "labelSelector": {"matchLabels": {"app": "db"}},
                "topologyKey": "csi.hetzner.cloud/location"}]}}),
        ));
        s.workloads.push(deploy("frontend", Value::Null));
        let p = plan(&s, Drill::Image, None).unwrap();
        assert_eq!(p.singles[0].workload, "app/db");
        assert_eq!(p.unchecked, ["Deployment app/backend"]);
        assert!(p.spread.contains("Deployment app/frontend"));
        assert!(p.describe().contains("riding on a single-pod service"));
    }

    #[test]
    fn hand_made_or_rotating_nodes_block_a_rotation() {
        let mut s = snap();
        s.nodes[2] = member("w-a", "workers", None);
        let why = plan(&s, Drill::Image, None).unwrap_err();
        assert!(
            why.iter()
                .any(|w| w.contains("hand-made") && w.contains("#120"))
        );
        let mut s = snap();
        s.nodes[3] = member("w-b", "workers", Some("old"));
        let why = plan(&s, Drill::Image, None).unwrap_err();
        assert!(why.iter().any(|w| w.contains("rotating w-b")));
    }

    #[test]
    fn ci_moves_to_the_provider_its_role_has_elsewhere() {
        let s = snap();
        let p = plan(&s, Drill::Provider, None).unwrap();
        assert_eq!(p.group, "ci");
        let to = p.to.unwrap();
        assert_eq!(
            (to.name.as_str(), to.locations),
            ("hetzner", vec!["l1".into()])
        );
    }

    #[test]
    fn a_group_with_floating_ips_doesnt_move() {
        let mut s = snap();
        s.groups.get_mut("ci").unwrap().floating_ips =
            serde_json::from_value(json!([{"ip": "1.2.3.4", "for": "egress"}])).unwrap();
        let why = plan(&s, Drill::Provider, None).unwrap_err();
        assert!(why.iter().any(|w| w.contains("Floating IPs")));
    }

    #[test]
    fn a_rotation_is_over_when_every_node_has_the_new_template() {
        let mut s = snap();
        let old = s.groups["workers"].template();
        s.groups.get_mut("workers").unwrap().image = "114690387".into();
        let new = s.groups["workers"].template();
        assert!(
            on_template(&s, "workers", &new)
                .unwrap()
                .contains("w-a, w-b")
        );
        s.nodes[2] = member("w-c", "workers", Some(&new));
        s.nodes[3]["spec"]["unschedulable"] = json!(true);
        assert!(
            on_template(&s, "workers", &new)
                .unwrap()
                .contains("w-b (draining)")
        );
        s.nodes[3] = member("w-d", "workers", Some(&new));
        assert_eq!(on_template(&s, "workers", &new), None);
        assert!(
            on_template(&s, "workers", &old)
                .unwrap()
                .contains("isn't on template")
        );
    }

    #[test]
    fn an_image_has_another_name_at_its_provider() {
        let images = vec![
            json!({"code": "debian-13", "id": 2, "architecture": "arm"}),
            json!({"code": "debian-13", "id": 1, "architecture": "x86"}),
            json!({"code": "debian-12", "uuid": "01-u"}),
        ];
        assert_eq!(alternate_image(&images, "debian-13").as_deref(), Some("1"));
        assert_eq!(alternate_image(&images, "1").as_deref(), Some("debian-13"));
        assert_eq!(
            alternate_image(&images, "debian-12").as_deref(),
            Some("01-u")
        );
        assert_eq!(
            alternate_image(&images, "01-u").as_deref(),
            Some("debian-12")
        );
        assert_eq!(alternate_image(&images, "ubuntu"), None);
    }

    #[test]
    fn the_cheapest_x86_type_as_big_is_picked() {
        let types = vec![
            json!({"provider_server_type": "cax31", "cpu": 8, "memory_gb": 16.0, "architecture": "arm"}),
            json!({"provider_server_type": "cx43", "cpu": 8, "memory_gb": 16.0, "architecture": "x86"}),
            json!({"provider_server_type": "ccx23", "cpu": 4, "memory_gb": 16.0, "architecture": "x86"}),
            json!({"provider_server_type": "cx33", "cpu": 4, "memory_gb": 8.0, "architecture": "x86"}),
        ];
        let price = |t: &str, l: &str, h: f64| cloud::Price {
            provider: "hetzner".into(),
            server_type: t.into(),
            location: l.into(),
            hourly: h,
        };
        let prices = vec![
            price("cax31", "nbg1", 0.01),
            price("cax31", "fsn1", 0.01),
            price("cx43", "nbg1", 0.02),
            price("cx43", "fsn1", 0.02),
            price("ccx23", "nbg1", 0.04),
            price("ccx23", "fsn1", 0.04),
            price("cx33", "nbg1", 0.01),
            price("cx33", "fsn1", 0.01),
        ];
        let at = vec!["nbg1".to_string(), "fsn1".to_string()];
        assert_eq!(
            pick_type(&types, &prices, 4.0, 16.0, &at).as_deref(),
            Some("cx43")
        );
        // Not offered everywhere: out.
        let at = vec!["nbg1".to_string(), "hel1".to_string()];
        assert_eq!(pick_type(&types, &prices, 4.0, 16.0, &at), None);
    }

    #[test]
    fn scaling_needs_both_groups_with_room() {
        let s = snap();
        let p = plan(&s, Drill::Scale, None).unwrap();
        assert_eq!(p.groups, ["ci", "workspace"]);
        assert_eq!(
            p.workspace,
            Some((
                "registry.example/base:latest".into(),
                true,
                Some("hcloud-volumes".into())
            ))
        );
        let mut s = snap();
        s.groups.get_mut("ci").unwrap().max = Some(1);
        let why = plan(&s, Drill::Scale, None).unwrap_err();
        assert!(why.iter().any(|w| w.contains("ci doesn't follow the load")));
        let mut s = snap();
        s.groups.get_mut("workspace").unwrap().max = Some(2);
        s.nodes.push(member("ws-b", "workspace", None));
        let why = plan(&s, Drill::Scale, None).unwrap_err();
        assert!(why.iter().any(|w| w.contains("workspace is at its max")));
    }

    #[test]
    fn twenty_jobs_fill_the_group_to_max() {
        let ci = group("ci", 1, 3, "upcloud");
        assert_eq!(expected_new(&ci, 2, 4.0, 2.0), 1);
        assert_eq!(expected_new(&ci, 1, 4.0, 2.0), 2);
        // Small jobs on big nodes: fewer.
        assert_eq!(expected_new(&ci, 1, 16.0, 1.0), 1);
    }

    #[test]
    fn jobs_take_the_biggest_pool() {
        let pools = json!({
            "a": {"labels": {"debian": "base:latest"}},
            "b": {"labels": {"build": "build:latest"}, "cpu": "2", "memory": "7Gi"},
        });
        assert_eq!(
            job_shape(&pools, "ws:latest"),
            ("2".into(), "7Gi".into(), "build:latest".into())
        );
        assert_eq!(
            job_shape(&Value::Null, "ws:latest"),
            ("1".into(), "1Gi".into(), "ws:latest".into())
        );
        let pod = ci_job(3, "img", "2", "7Gi", true);
        assert_eq!(pod["metadata"]["name"], "verify-ci-03");
        assert_eq!(pod["spec"]["nodeSelector"][ZONE_LABEL], "ci");
        assert_eq!(pod["spec"]["imagePullSecrets"][0]["name"], "registry");
    }

    #[test]
    fn the_workspace_keeps_away_from_the_others() {
        let objects = workspace_objects("img", true, Some("hcloud-volumes"));
        let claim = objects
            .iter()
            .find(|o| o["kind"] == "PersistentVolumeClaim")
            .unwrap();
        assert_eq!(claim["spec"]["storageClassName"], "hcloud-volumes");
        let deploy = objects.iter().find(|o| o["kind"] == "Deployment").unwrap();
        let term = &deploy["spec"]["template"]["spec"]["affinity"]["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
            [0];
        assert_eq!(term["topologyKey"], "kubernetes.io/hostname");
        assert!(objects.iter().any(|o| o["kind"] == "PersistentVolumeClaim"));
        assert!(
            objects
                .iter()
                .all(|o| o["metadata"]["labels"][VERIFY_LABEL] == "scale")
        );
    }

    #[test]
    fn back_at_min_counts_nodes() {
        let mut s = snap();
        let groups = ["ci".to_string(), "workspace".to_string()];
        assert_eq!(at_min(&s, &groups), None);
        s.nodes.push(member("ci-b", "ci", None));
        assert!(
            at_min(&s, &groups)
                .unwrap()
                .contains("ci: 2 node(s), min 1")
        );
    }
}
