// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Placement (#105): where a group's next node may go.
//!
//! A group spreads its nodes across its providers' locations on purpose,
//! but a volume is bound to a place: a Hetzner Volume to its location, an
//! UpCloud storage to its zone, each only to its own provider's servers.
//! Its PV says so in its node affinity, which the CSI driver wrote. So
//! the question "may a node there use this volume?" is answered the way
//! the scheduler answers it: does a node with the labels a new node there
//! would carry match the PV's node affinity?
//!
//! A [`Need`] is one such volume of one of the group's pods. The next node
//! goes where it meets the needs no node of the group meets yet, and else
//! where the group has the fewest nodes. A volume pinned to one host (a
//! local volume) died with it: it's reported and never blocks a
//! replacement.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use uz::kube::groups::{Group, Role, ZONE_LABEL};
use uz::kube::join;
use uz::kube::roles::{controllers, hcloud_csi, sandbox};

/// A node's labels.
pub type Labels = BTreeMap<String, String>;

/// The label each node has its own value of.
pub const HOST_LABEL: &str = "kubernetes.io/hostname";

/// UpCloud, and the topology key its CSI driver (UpCloudLtd/upcloud-csi)
/// puts on its nodes and in its volumes' node affinity: the zone.
const UPCLOUD: &str = "upcloud";
pub const UPCLOUD_TOPOLOGY_KEY: &str = "region";

/// The zones whose nodes are tainted so only their own pods run there
/// (`uz_daemon::kube::TAINTED_ZONES`), and the taint's key.
const TAINTED_ZONES: [&str; 3] = ["ingress", "workspace", "ci"];
const ZONE_TAINT_KEY: &str = "uzcode.ai/zone";

/// A volume bound to a place, which a pod of the group needs.
#[derive(Debug, Clone, PartialEq)]
pub struct Need {
    /// The PV.
    pub volume: String,
    /// `namespace/name` of the pod.
    pub pod: String,
    /// The PV's `nodeAffinity.required.nodeSelectorTerms`.
    pub terms: Value,
}

impl Need {
    /// Whether only one host can use it: a local volume, gone with it.
    pub fn local(&self) -> bool {
        let terms = self.terms.as_array().cloned().unwrap_or_default();
        !terms.is_empty()
            && terms.iter().all(|t| {
                list(&t["matchExpressions"])
                    .iter()
                    .any(|e| e["key"] == HOST_LABEL)
                    || !list(&t["matchFields"]).is_empty()
            })
    }

    /// Where it is, for people: `csi.hetzner.cloud/location in nbg1`.
    pub fn place(&self) -> String {
        list(&self.terms)
            .iter()
            .map(|t| {
                list(&t["matchExpressions"])
                    .iter()
                    .map(|e| {
                        let values = strings(&e["values"]);
                        format!(
                            "{} {} {}",
                            e["key"].as_str().unwrap_or_default(),
                            e["operator"].as_str().unwrap_or_default().to_lowercase(),
                            values.join(",")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" and ")
            })
            .collect::<Vec<_>>()
            .join(" or ")
    }

    /// Whether a node with `labels` can use it.
    pub fn met_by(&self, labels: &Labels) -> bool {
        matches_terms(&self.terms, labels)
    }

    /// As a node annotation keeps it.
    pub fn to_json(&self) -> Value {
        json!({"volume": self.volume, "pod": self.pod, "terms": self.terms})
    }

    pub fn from_json(v: &Value) -> Option<Need> {
        Some(Need {
            volume: v["volume"].as_str()?.to_string(),
            pod: v["pod"].as_str().unwrap_or_default().to_string(),
            terms: v["terms"].clone(),
        })
    }
}

fn strings(v: &Value) -> Vec<&str> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

fn list(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

/// Whether a node with `labels` matches a NodeSelector's terms: any one
/// term, with every expression in it. A term on fields (the node's name)
/// matches no node that doesn't exist yet.
pub fn matches_terms(terms: &Value, labels: &Labels) -> bool {
    let terms = list(terms);
    terms.is_empty()
        || terms.iter().any(|t| {
            list(&t["matchFields"]).is_empty()
                && list(&t["matchExpressions"])
                    .iter()
                    .all(|e| matches_expression(e, labels))
        })
}

pub fn matches_expression(e: &Value, labels: &Labels) -> bool {
    let key = e["key"].as_str().unwrap_or_default();
    let have = labels.get(key);
    let values = strings(&e["values"]);
    let number = |s: &str| s.parse::<i64>().ok();
    match e["operator"].as_str().unwrap_or_default() {
        "In" => have.is_some_and(|v| values.contains(&v.as_str())),
        "NotIn" => have.is_none_or(|v| !values.contains(&v.as_str())),
        "Exists" => have.is_some(),
        "DoesNotExist" => have.is_none(),
        "Gt" => {
            matches!((have.and_then(|v| number(v)), values.first().and_then(|v| number(v))), (Some(a), Some(b)) if a > b)
        }
        "Lt" => {
            matches!((have.and_then(|v| number(v)), values.first().and_then(|v| number(v))), (Some(a), Some(b)) if a < b)
        }
        _ => false,
    }
}

/// The storage class's `allowedTopologies` as node selector terms; none
/// when it may provision anywhere.
fn class_terms(class: &Value) -> Option<Value> {
    let terms: Vec<Value> = list(&class["allowedTopologies"])
        .iter()
        .map(|t| {
            let expressions: Vec<Value> = list(&t["matchLabelExpressions"])
                .iter()
                .map(|e| json!({"key": e["key"], "operator": "In", "values": e["values"]}))
                .collect();
            json!({"matchExpressions": expressions})
        })
        .collect();
    (!terms.is_empty()).then(|| Value::Array(terms))
}

/// The claim's storage class: the one it names, else the default one.
fn class_of<'a>(claim: &Value, classes: &'a [Value]) -> Option<&'a Value> {
    match claim["spec"]["storageClassName"].as_str() {
        Some(name) => classes.iter().find(|c| c["metadata"]["name"] == name),
        None => classes.iter().find(|c| {
            c["metadata"]["annotations"]["storageclass.kubernetes.io/is-default-class"] == "true"
        }),
    }
}

/// The volumes `pods` are bound to that only some places reach: each
/// claim's PV with a required node affinity, and a claim not bound yet
/// whose storage class only provisions in some places (`allowedTopologies`),
/// named `namespace/claim`.
pub fn needs_of(pods: &[&Value], pvcs: &[Value], pvs: &[Value], classes: &[Value]) -> Vec<Need> {
    let mut found: Vec<Need> = Vec::new();
    for pod in pods {
        let ns = pod["metadata"]["namespace"].as_str().unwrap_or_default();
        let pod_name = format!(
            "{ns}/{}",
            pod["metadata"]["name"].as_str().unwrap_or_default()
        );
        for volume in list(&pod["spec"]["volumes"]) {
            let Some(claim) = volume["persistentVolumeClaim"]["claimName"].as_str() else {
                continue;
            };
            let Some(pvc) = pvcs
                .iter()
                .find(|c| c["metadata"]["namespace"] == ns && c["metadata"]["name"] == claim)
            else {
                continue;
            };
            let Some(pv_name) = pvc["spec"]["volumeName"].as_str().filter(|v| !v.is_empty()) else {
                let name = format!("{ns}/{claim}");
                if let Some(terms) = class_of(pvc, classes).and_then(class_terms)
                    && !found.iter().any(|n| n.volume == name)
                {
                    found.push(Need {
                        volume: name,
                        pod: pod_name.clone(),
                        terms,
                    });
                }
                continue;
            };
            let Some(pv) = pvs.iter().find(|p| p["metadata"]["name"] == pv_name) else {
                continue;
            };
            let terms = &pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"];
            if list(terms).is_empty() || found.iter().any(|n| n.volume == pv_name) {
                continue;
            }
            found.push(Need {
                volume: pv_name.to_string(),
                pod: pod_name.clone(),
                terms: terms.clone(),
            });
        }
    }
    found
}

/// The labels a new node of `group` would carry at `provider`'s
/// `location`, once the controllers put it in its zone.
pub fn labels_at(group_name: &str, group: &Group, provider: &str, location: &str) -> Labels {
    let node = join::Node {
        name: String::new(),
        group_name,
        group,
        provider,
        location,
    };
    let mut labels: Labels = node
        .labels()
        .iter()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    if let Some(zone) = &group.zone {
        labels.insert(ZONE_LABEL.into(), zone.clone());
    }
    // The Hetzner CSI driver's node plugin labels it with its location,
    // which the driver's volumes ask for.
    if provider == hcloud_csi::PROVIDER {
        labels.insert(hcloud_csi::TOPOLOGY_KEY.into(), location.into());
    }
    // UpCloud's CSI driver says its zone under a bare `region` key, on its
    // nodes and in its volumes' node affinity.
    if provider == UPCLOUD {
        labels.insert(UPCLOUD_TOPOLOGY_KEY.into(), location.into());
    }
    // Each node's uzcoded puts gVisor on it, and says so for the pods that
    // select it: the workspaces and the edge.
    for key in [
        sandbox::LABEL,
        sandbox::HOSTNET_LABEL,
        sandbox::WORKSPACE_LABEL,
    ] {
        labels.insert(key.into(), "true".into());
    }
    // The kubelet's own, which charts select on.
    let arm = provider == hcloud_csi::PROVIDER
        && group
            .providers
            .iter()
            .any(|o| o.name == provider && o.server_type.starts_with("cax"));
    let arch = if arm { "arm64" } else { "amd64" };
    for (key, value) in [
        ("kubernetes.io/os", "linux"),
        ("beta.kubernetes.io/os", "linux"),
        ("kubernetes.io/arch", arch),
        ("beta.kubernetes.io/arch", arch),
    ] {
        labels.insert(key.into(), value.into());
    }
    labels
}

/// Whether a pod's node selector and required node affinity pick a node
/// with `labels`.
pub fn selects(pod: &Value, labels: &Labels) -> bool {
    let spec = &pod["spec"];
    let selected = spec["nodeSelector"]
        .as_object()
        .into_iter()
        .flatten()
        .all(|(k, v)| labels.get(k).map(String::as_str) == v.as_str());
    let affinity = &spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
        ["nodeSelectorTerms"];
    selected && matches_terms(affinity, labels)
}

/// Whether a pod that isn't on a node yet would go on a node of `group`
/// with `labels`: its node selector and required node affinity match, and
/// it tolerates the zone's taint (a controller's, for the controllers).
pub fn fits(pod: &Value, group: &Group, labels: &Labels) -> bool {
    let spec = &pod["spec"];
    let zone = match group.role {
        // Their daemons taint them once a worker can take the apps (#151).
        Role::Controller => Some(controllers::ZONE),
        _ => group.zone.as_deref().filter(|z| TAINTED_ZONES.contains(z)),
    };
    let tolerated = match zone {
        Some(zone) => list(&spec["tolerations"]).iter().any(|t| {
            let key = t["key"].as_str().unwrap_or_default();
            let exists = t["operator"] == "Exists";
            (key.is_empty() && exists) || (key == ZONE_TAINT_KEY && (exists || t["value"] == zone))
        }),
        _ => true,
    };
    selects(pod, labels) && tolerated
}

/// A place a group puts nodes in: a provider and one of its locations.
pub type Place = (String, String);

/// The group's places in its order of preference: providers as listed,
/// each provider's locations as listed, but only where every one of its
/// Floating IPs reaches (its provider, its network zone or zone): a node
/// anywhere else couldn't hold them.
pub fn places(group: &Group) -> Vec<Place> {
    group
        .providers
        .iter()
        .flat_map(|o| o.locations.iter().map(|l| (o.name.clone(), l.clone())))
        .filter(|(p, l)| group.ips_reach(p, l))
        .collect()
}

/// Where a group with Floating IPs may also go when its own places have no
/// room: the other locations its IPs reach (the rest of a Hetzner network
/// zone), with its server type for that provider. None without IPs.
pub fn fallback_places(group: &Group) -> Vec<Place> {
    let own = group.places();
    group
        .ip_places()
        .into_iter()
        .filter(|p| !own.contains(p) && group.providers.iter().any(|o| o.name == p.0))
        .collect()
}

/// Why no place of the group can hold its Floating IPs.
fn unreachable(group_name: &str, group: &Group) -> String {
    let ips: Vec<String> = group
        .floating_ips
        .iter()
        .map(|ip| {
            let (provider, location) = group.ip_home(ip).unwrap_or_default();
            let zone = cloud::Provider::parse(&provider)
                .map(|p| p.network_zone(&location))
                .unwrap_or_default();
            let addr = if ip.ip.is_empty() { "-" } else { &ip.ip };
            format!(
                "{addr} for {} reaches {provider} servers in {zone}",
                ip.purpose.name()
            )
        })
        .collect();
    let own: Vec<String> = group
        .places()
        .iter()
        .map(|(p, l)| format!("{p} {l}"))
        .collect();
    format!(
        "no place of {group_name} can hold its Floating IPs: {}; its places are {}",
        ips.join(", "),
        own.join(", ")
    )
}

/// Where the group's next node may go, best first. Only the places that
/// meet the `uncovered` needs, which no node of the group meets now (all
/// of them if one place can, else the first one): anywhere else would
/// strand a volume. Among those, first the places that meet every one of
/// `needs` (the dead node's volumes, even where another node still
/// reaches them), then the ones where the group has the fewest nodes
/// (`count` per location); last, for a group with Floating IPs, the
/// other places its IPs reach ([`fallback_places`]). Capacity fallback
/// walks this list and nothing else. `Err` says why no place will do.
pub fn choose(
    group_name: &str,
    group: &Group,
    count: impl Fn(&str) -> usize,
    needs: &[Need],
    uncovered: &[Need],
) -> Result<Vec<Place>, String> {
    let own = places(group);
    let extra = fallback_places(group);
    if own.is_empty() && extra.is_empty() {
        return Err(unreachable(group_name, group));
    }
    let meets = |place: &Place, needs: &[&Need]| {
        let labels = labels_at(group_name, group, &place.0, &place.1);
        needs.iter().all(|n| n.met_by(&labels))
    };
    let pick = |list: &[Place], needs: &[&Need]| -> Vec<Place> {
        list.iter().filter(|p| meets(p, needs)).cloned().collect()
    };
    let required: Vec<&Need> = uncovered.iter().filter(|n| !n.local()).collect();
    let mut chosen = pick(&own, &required);
    let mut spare = pick(&extra, &required);
    if chosen.is_empty()
        && spare.is_empty()
        && let Some(first) = required.first()
    {
        chosen = pick(&own, &[first]);
        spare = pick(&extra, &[first]);
        if chosen.is_empty() && spare.is_empty() {
            let places: Vec<String> = own
                .iter()
                .chain(&extra)
                .map(|(p, l)| format!("{p} {l}"))
                .collect();
            return Err(format!(
                "volume {} of pod {} needs a node where {}, and none of the places \
                 {group_name} may go ({}) is there",
                first.volume,
                first.pod,
                first.place(),
                places.join(", ")
            ));
        }
    }
    // Stable: on a tie, the group's own order.
    let wanted: Vec<&Need> = needs.iter().filter(|n| !n.local()).collect();
    chosen.sort_by_key(|p| (!meets(p, &wanted), count(&p.1)));
    spare.sort_by_key(|p| (!meets(p, &wanted), count(&p.1)));
    chosen.extend(spare);
    Ok(chosen)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group() -> Group {
        serde_json::from_value(json!({
            "role": "worker",
            "zone": "worker",
            "providers": [
                {"name": "hetzner", "server_type": "cx23", "locations": ["nbg1", "fsn1"]},
                {"name": "upcloud", "server_type": "2xCPU-4GB", "locations": ["de-fra1"]},
            ],
            "size": 2,
        }))
        .unwrap()
    }

    fn hetzner_volume(location: &str) -> Need {
        Need {
            volume: format!("pvc-{location}"),
            pod: "forgejo/forgejo-0".into(),
            terms: json!([{"matchExpressions": [
                {"key": "csi.hetzner.cloud/location", "operator": "In", "values": [location]}
            ]}]),
        }
    }

    #[test]
    fn a_new_node_carries_the_labels_volumes_ask_for() {
        let g = group();
        let labels = labels_at("workers", &g, "hetzner", "nbg1");
        assert!(hetzner_volume("nbg1").met_by(&labels));
        assert!(!hetzner_volume("fsn1").met_by(&labels));
        let upcloud = labels_at("workers", &g, "upcloud", "de-fra1");
        assert!(!hetzner_volume("nbg1").met_by(&upcloud));
        assert_eq!(labels[ZONE_LABEL], "worker");
    }

    #[test]
    fn an_upcloud_storage_picks_its_zone() {
        let g = group();
        let storage = Need {
            volume: "pvc-up".into(),
            pod: "db/pg-0".into(),
            terms: json!([{"matchExpressions": [
                {"key": UPCLOUD_TOPOLOGY_KEY, "operator": "In", "values": ["de-fra1"]}
            ]}]),
        };
        assert!(storage.met_by(&labels_at("workers", &g, "upcloud", "de-fra1")));
        assert!(!storage.met_by(&labels_at("workers", &g, "hetzner", "nbg1")));
        let need = [storage];
        let places = choose("workers", &g, |_| 0, &need, &need).unwrap();
        assert_eq!(places, vec![("upcloud".into(), "de-fra1".into())]);
    }

    #[test]
    fn a_volume_picks_the_location_even_against_the_spread() {
        let g = group();
        let count = |l: &str| if l == "nbg1" { 3 } else { 0 };
        let nbg1 = [hetzner_volume("nbg1")];
        let places = choose("workers", &g, count, &nbg1, &nbg1).unwrap();
        assert_eq!(places, vec![("hetzner".into(), "nbg1".into())]);
        // Without one, the fewest first, then the group's order.
        let places = choose("workers", &g, count, &[], &[]).unwrap();
        assert_eq!(
            places,
            vec![
                ("hetzner".to_string(), "fsn1".to_string()),
                ("upcloud".into(), "de-fra1".into()),
                ("hetzner".into(), "nbg1".into()),
            ]
        );
    }

    #[test]
    fn a_volume_no_place_reaches_is_said() {
        let g = group();
        let hel1 = [hetzner_volume("hel1")];
        let why = choose("workers", &g, |_| 0, &hel1, &hel1).unwrap_err();
        assert!(why.contains("pvc-hel1"), "{why}");
        assert!(why.contains("csi.hetzner.cloud/location in hel1"), "{why}");
        // Two volumes in two places: the first one's place.
        let two = [hetzner_volume("fsn1"), hetzner_volume("nbg1")];
        let places = choose("workers", &g, |_| 0, &two, &two).unwrap();
        assert_eq!(places, vec![("hetzner".into(), "fsn1".into())]);
    }

    #[test]
    fn a_local_volume_never_blocks() {
        let local = Need {
            volume: "pvc-local".into(),
            pod: "workspace/ws-0".into(),
            terms: json!([{"matchExpressions": [
                {"key": HOST_LABEL, "operator": "In", "values": ["cp-3"]}
            ]}]),
        };
        assert!(local.local());
        assert!(!hetzner_volume("nbg1").local());
        let local = [local];
        let places = choose("workers", &group(), |_| 0, &local, &local).unwrap();
        assert_eq!(places.len(), 3);
    }

    #[test]
    fn a_volume_another_node_still_reaches_is_preferred_not_required() {
        let g = group();
        // fsn1 has fewer nodes, but the dead node's volume is in nbg1:
        // nbg1 first, and the rest stay as fallback, since a node there
        // still reaches it.
        let count = |l: &str| if l == "nbg1" { 1 } else { 0 };
        let places = choose("workers", &g, count, &[hetzner_volume("nbg1")], &[]).unwrap();
        assert_eq!(
            places,
            vec![
                ("hetzner".to_string(), "nbg1".to_string()),
                ("hetzner".into(), "fsn1".into()),
                ("upcloud".into(), "de-fra1".into()),
            ]
        );
    }

    fn with_ip(provider: &str, location: &str) -> Group {
        let mut g = group();
        g.role = uz::kube::groups::Role::Ingress;
        g.zone = Some("ingress".into());
        g.size = Some(1);
        g.floating_ips = vec![uz::kube::groups::FloatingIp {
            ip: "203.0.113.7".into(),
            purpose: uz::kube::groups::Purpose::Ingress,
            provider: provider.into(),
            location: location.into(),
            traffic: Vec::new(),
        }];
        g
    }

    fn named(places: &[Place]) -> Vec<String> {
        places.iter().map(|(p, l)| format!("{p}:{l}")).collect()
    }

    #[test]
    fn only_places_the_floating_ips_reach_then_the_rest_of_their_zone() {
        // The IP is Hetzner's in eu-central: UpCloud can't hold it, and
        // hel1 is the fallback when nbg1 and fsn1 have no room.
        let g = with_ip("hetzner", "fsn1");
        let places = choose("ingress-a", &g, |_| 0, &[], &[]).unwrap();
        assert_eq!(
            named(&places),
            ["hetzner:nbg1", "hetzner:fsn1", "hetzner:hel1"]
        );
        // A volume in hel1, only the fallback reaches it.
        let hel1 = [hetzner_volume("hel1")];
        let places = choose("ingress-a", &g, |_| 0, &hel1, &hel1).unwrap();
        assert_eq!(named(&places), ["hetzner:hel1"]);
        // An UpCloud IP: only UpCloud's zone.
        let up = with_ip("upcloud", "de-fra1");
        let places = choose("ingress-a", &up, |_| 0, &[], &[]).unwrap();
        assert_eq!(named(&places), ["upcloud:de-fra1"]);
        assert!(fallback_places(&up).is_empty());
        assert!(fallback_places(&group()).is_empty(), "no IP, no fallback");
    }

    #[test]
    fn no_place_for_the_floating_ips_is_said() {
        let mut g = with_ip("upcloud", "fi-hel2");
        g.providers.retain(|o| o.name == "hetzner");
        let why = choose("ingress-a", &g, |_| 0, &[], &[]).unwrap_err();
        assert!(why.contains("can hold its Floating IPs"), "{why}");
        assert!(
            why.contains("203.0.113.7 for ingress reaches upcloud servers in fi-hel2"),
            "{why}"
        );
    }

    #[test]
    fn needs_come_from_the_pods_claims() {
        let pod = json!({
            "metadata": {"namespace": "forgejo", "name": "forgejo-0"},
            "spec": {"volumes": [
                {"name": "data", "persistentVolumeClaim": {"claimName": "data"}},
                {"name": "tmp", "emptyDir": {}},
            ]},
        });
        let pvcs = vec![json!({
            "metadata": {"namespace": "forgejo", "name": "data"},
            "spec": {"volumeName": "pvc-1"},
        })];
        let pvs = vec![json!({
            "metadata": {"name": "pvc-1"},
            "spec": {"nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [
                {"key": "csi.hetzner.cloud/location", "operator": "In", "values": ["nbg1"]}
            ]}]}}},
        })];
        let needs = needs_of(&[&pod], &pvcs, &pvs, &[]);
        assert_eq!(needs.len(), 1);
        assert_eq!(needs[0].pod, "forgejo/forgejo-0");
        assert_eq!(Need::from_json(&needs[0].to_json()).unwrap(), needs[0]);
    }

    #[test]
    fn pods_of_a_tainted_zone_tolerate_it() {
        let mut ci: Group = group();
        ci.zone = Some("ci".into());
        let labels = labels_at("ci", &ci, "hetzner", "nbg1");
        let job = json!({"spec": {
            "nodeSelector": {ZONE_LABEL: "ci"},
            "tolerations": [{"key": ZONE_TAINT_KEY, "value": "ci", "effect": "NoExecute"}],
        }});
        assert!(fits(&job, &ci, &labels));
        let web = json!({"spec": {"nodeSelector": {ZONE_LABEL: "worker"}}});
        assert!(!fits(&web, &ci, &labels));
        let untolerated = json!({"spec": {}});
        assert!(!fits(&untolerated, &ci, &labels));
        let g = group();
        assert!(fits(&web, &g, &labels_at("workers", &g, "hetzner", "nbg1")));
        // An app doesn't go on a controller; what tolerates them does.
        let mut controllers = group();
        controllers.role = Role::Controller;
        let at = labels_at("controllers", &controllers, "hetzner", "nbg1");
        assert!(!fits(&json!({"spec": {}}), &controllers, &at));
        let cert_manager = json!({"spec": {"tolerations": [
            {"key": ZONE_TAINT_KEY, "operator": "Equal", "value": "controllers", "effect": "NoExecute"},
        ]}});
        assert!(fits(&cert_manager, &controllers, &at));
    }
}
