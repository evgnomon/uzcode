// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! Node metrics, as a daemon module (#26): the edge serves its own node
//! metrics from the host, so no privileged pod with the host's `/proc`
//! and `/sys` has to run on the nodes the internet talks to.
//!
//! The `obs` role of `uz kube sync` puts [`ANNOTATION`] on
//! VictoriaMetrics' Service, naming the zones whose nodes serve their
//! metrics this way (`ingress`). Every node reads its own Node, the
//! Services and their EndpointSlices with kube-proxy's credentials, which
//! may read nothing else, and on a node of such a zone:
//!
//! * runs Debian's `prometheus-node-exporter`, the same node_exporter the
//!   pod ran, with the chart's filesystem filters, so the metrics have the
//!   same names. It listens on the node's own address on the pod network
//!   (the first of its pod range, flannel's) at [`PORT`], nowhere else:
//!   only the cluster routes there. A systemd drop-in ([`DROP_IN`], written
//!   before the package is installed, so it never starts listening
//!   anywhere else) sets that, and has systemd try again every few
//!   seconds while flannel's address isn't up yet, after a boot;
//! * keeps the port to VictoriaMetrics' pods, read from its Service's
//!   EndpointSlices every minute, in the host firewall
//!   ([`fw::METRICS_CHAIN`]), firewall on or off: not the other pods, not
//!   the other nodes. A new connection from anyone else is dropped.
//!
//! VictoriaMetrics scrapes it as `node-exporter-hosts` (static targets the
//! role writes, with the `node` label), and the role takes node-exporter
//! off the ingress nodes once every one of them is scraped.
//!
//! When the Service stops naming the zone (obs turned off), the module
//! stops node_exporter, takes the drop-in and the chain away, and leaves
//! the package. When the daemon stops, node_exporter and the chain stay.

use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

use super::kube::{KUBEPROXY_KUBECONFIG, kubectl, node_name};
use crate::daemon::{Module, host};
use crate::error::{Context, Result};
use crate::firewall as fw;
use crate::kube;

/// On a Service of VictoriaMetrics: the zones whose nodes serve their
/// metrics from the host, comma separated. The same name as
/// `uz::kube::roles::obs::HOST_METRICS_ANNOTATION`.
pub const ANNOTATION: &str = "uzcode.ai/host-metrics";

/// Where node_exporter listens, on the node's pod-network address. Not
/// 9100, which the node-exporter pod holds on every address until it
/// leaves. The same as `uz::kube::roles::obs::HOST_METRICS_PORT`.
pub const PORT: u16 = 9110;

const PACKAGE: &str = "prometheus-node-exporter";
const BINARY: &str = "/usr/bin/prometheus-node-exporter";
const UNIT: &str = "prometheus-node-exporter.service";
const DROP_IN_DIR: &str = "/etc/systemd/system/prometheus-node-exporter.service.d";
pub const DROP_IN: &str = "/etc/systemd/system/prometheus-node-exporter.service.d/uzcode.conf";

/// The node-exporter chart's filters (prometheus-node-exporter 4.59.0's
/// `extraArgs`), so the filesystems are the same ones as from the pod.
/// Debian's build also turns the systemd collector on, which upstream's
/// (the pod's) doesn't: the drop-in turns it off again.
const MOUNT_POINTS_EXCLUDE: &str =
    "^/(dev|proc|sys|run/containerd/.+|var/lib/docker/.+|var/lib/kubelet/.+)($|/)";
const FS_TYPES_EXCLUDE: &str = "^(autofs|binfmt_misc|bpf|cgroup2?|configfs|debugfs|devpts|devtmpfs|fusectl|hugetlbfs|iso9660|mqueue|nsfs|overlay|proc|procfs|pstore|rpc_pipefs|securityfs|selinuxfs|squashfs|sysfs|tracefs|erofs)$";

/// What this node is to do, as the cluster says.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Serve {
    /// The node's own address on the pod network, where node_exporter
    /// listens.
    address: String,
    /// VictoriaMetrics' pods, the only ones let in.
    scrapers: Vec<String>,
}

#[derive(Default)]
pub struct Metrics {
    /// What it set up as of the last reconcile.
    serving: Option<Serve>,
    /// Whether it made sure, since the daemon started, that nothing of
    /// its own is left while it serves nothing.
    swept: bool,
}

impl Module for Metrics {
    fn name(&self) -> &'static str {
        "metrics"
    }

    fn reconcile(&mut self, force: bool) -> Result<()> {
        let settings = kube::Settings::load(kube::SETTINGS_PATH)?;
        // Before k3s runs there is no cluster to ask. A cluster that
        // doesn't answer leaves things as they are.
        let want = if settings.enabled && Path::new(KUBEPROXY_KUBECONFIG).exists() {
            find(&node_name(&settings))?
        } else {
            None
        };
        match want {
            Some(serve) => self.serve(serve, force),
            None => self.retire(),
        }
    }

    fn on(&self) -> bool {
        self.serving.is_some()
    }

    fn stop(&mut self) -> Result<()> {
        // node_exporter is a unit of its own and keeps running; the chain
        // stays with it, so the port doesn't open while the daemon is away.
        Ok(())
    }
}

impl Metrics {
    fn serve(&mut self, serve: Serve, force: bool) -> Result<()> {
        let before = self.serving.clone();
        if force || before.as_ref().map(|s| &s.scrapers) != Some(&serve.scrapers) {
            // The port is closed before anything listens on it.
            fw::prepare()?;
            fw::guard_metrics(Some((PORT, &serve.scrapers)))?;
        }
        host::ensure_dir(DROP_IN_DIR, 0o755)?;
        let changed = host::put(DROP_IN, drop_in(&serve.address).as_bytes(), 0o644)?;
        if changed {
            host::systemctl(&["daemon-reload"])?;
        }
        host::ensure_tools(&[(PACKAGE, PACKAGE)])?;
        if changed || !active() {
            host::systemctl(&["enable", UNIT])?;
            host::systemctl(&["restart", UNIT])?;
        }
        if before.as_ref() != Some(&serve) {
            let to = if serve.scrapers.is_empty() {
                "nobody yet (VictoriaMetrics has no pod)".to_string()
            } else {
                format!("VictoriaMetrics ({}) only", serve.scrapers.join(", "))
            };
            eprintln!(
                "metrics: node_exporter serves this node's metrics at {}, to {to}",
                listen(&serve.address)
            );
        }
        self.serving = Some(serve);
        self.swept = true;
        Ok(())
    }

    /// Undo what [`Metrics::serve`] set up, if anything; the package stays.
    fn retire(&mut self) -> Result<()> {
        let ours = Path::new(DROP_IN).exists();
        if !ours && self.serving.is_none() && self.swept {
            return Ok(());
        }
        if ours {
            // Gone already, when the package is.
            let _ = host::systemctl(&["disable", "--now", UNIT]);
            fs::remove_file(DROP_IN).with_ctx(|| format!("remove {DROP_IN}"))?;
            host::systemctl(&["daemon-reload"])?;
        }
        fw::guard_metrics(None)?;
        if ours || self.serving.is_some() {
            eprintln!("metrics: no longer serving this node's metrics");
        }
        self.serving = None;
        self.swept = true;
        Ok(())
    }
}

fn active() -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", UNIT])
        .status()
        .is_ok_and(|s| s.success())
}

/// What this node does, from its Node, the Services and VictoriaMetrics'
/// EndpointSlices: `None` when no Service names its zone.
fn find(me: &str) -> Result<Option<Serve>> {
    let read = |args: &[&str], what: &str| -> Result<Value> {
        serde_json::from_str(&kubectl(KUBEPROXY_KUBECONFIG, args)?)
            .with_ctx(|| format!("read {what}"))
    };
    let node = read(&["get", "node", me, "-o", "json"], "this node")?;
    let zone = node["metadata"]["labels"][kube::ZONE_LABEL]
        .as_str()
        .unwrap_or_default();
    if zone.is_empty() {
        return Ok(None);
    }
    // kube-proxy may list the Services, not get one.
    let services = read(&["get", "services", "-A", "-o", "json"], "the Services")?;
    let Some((namespace, name)) = pick(&services, zone) else {
        return Ok(None);
    };
    let Some(address) = pod_address(&node) else {
        bail!("this node has no pod range yet");
    };
    let selector = format!("kubernetes.io/service-name={name}");
    let slices = read(
        &[
            "get",
            "endpointslices",
            "-n",
            &namespace,
            "-l",
            &selector,
            "-o",
            "json",
        ],
        "the EndpointSlices",
    )?;
    Ok(Some(Serve {
        address,
        scrapers: scrapers(&slices),
    }))
}

/// The namespace and name of the first Service in `services` (a List)
/// whose [`ANNOTATION`] names `zone`.
fn pick(services: &Value, zone: &str) -> Option<(String, String)> {
    services["items"].as_array()?.iter().find_map(|s| {
        let zones = s["metadata"]["annotations"][ANNOTATION].as_str()?;
        if !zones.split(',').any(|z| z.trim() == zone) {
            return None;
        }
        Some((
            s["metadata"]["namespace"].as_str()?.to_string(),
            s["metadata"]["name"].as_str()?.to_string(),
        ))
    })
}

/// The node's own address on the pod network: the first of its pod range
/// (`spec.podCIDRs`, or `spec.podCIDR`), which flannel gives its own
/// interface, and the other nodes route to through it.
fn pod_address(node: &Value) -> Option<String> {
    let first = node["spec"]["podCIDRs"][0]
        .as_str()
        .or_else(|| node["spec"]["podCIDR"].as_str())?;
    let ip: IpAddr = first.split('/').next()?.parse().ok()?;
    Some(ip.to_string())
}

/// Every address of the Service's pods, ready or not: VictoriaMetrics'
/// pods all scrape, a starting one too.
fn scrapers(slices: &Value) -> Vec<String> {
    let mut found: Vec<String> = slices["items"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|s| s["endpoints"].as_array().into_iter().flatten())
        .flat_map(|e| e["addresses"].as_array().into_iter().flatten())
        .filter_map(|a| a.as_str())
        .filter(|a| a.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect();
    found.sort();
    found.dedup();
    found
}

/// `address:PORT`, in brackets for IPv6.
fn listen(address: &str) -> String {
    if address.contains(':') {
        format!("[{address}]:{PORT}")
    } else {
        format!("{address}:{PORT}")
    }
}

/// The drop-in that has the package's node_exporter listen on `address`
/// only, with the chart's filters, and keep trying while it can't (the
/// address comes with flannel, after the unit starts at boot).
fn drop_in(address: &str) -> String {
    // systemd reads `$` as a variable and `%` as a specifier.
    let arg = |s: &str| s.replace('$', "$$").replace('%', "%%");
    format!(
        "# Written by uzcoded's metrics module (#26): this node's metrics for the\n\
         # cluster's VictoriaMetrics, on the pod network only. Rewritten as needed.\n\
         [Unit]\n\
         StartLimitIntervalSec=0\n\
         \n\
         [Service]\n\
         ExecStart=\n\
         ExecStart={BINARY} --web.listen-address={} \
         --collector.filesystem.mount-points-exclude={} \
         --collector.filesystem.fs-types-exclude={} \
         --no-collector.systemd\n\
         Restart=always\n\
         RestartSec=5\n",
        listen(address),
        arg(MOUNT_POINTS_EXCLUDE),
        arg(FS_TYPES_EXCLUDE),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_module_is_called_metrics() {
        assert_eq!(Metrics::default().name(), "metrics");
    }

    #[test]
    fn the_service_naming_the_zone_is_the_one() {
        let services = json!({"items": [
            {"metadata": {"namespace": "obs", "name": "vlsingle",
                "annotations": {"uzcode.ai/host-logs": "ingress"}}},
            {"metadata": {"namespace": "obs", "name": "vmsingle",
                "annotations": {ANNOTATION: "staff, ingress"}}},
        ]});
        assert_eq!(
            pick(&services, "ingress"),
            Some(("obs".into(), "vmsingle".into()))
        );
        assert_eq!(pick(&services, "workspace"), None);
    }

    #[test]
    fn it_listens_on_the_nodes_own_pod_network_address() {
        let node = json!({"spec": {"podCIDR": "10.42.7.0/24", "podCIDRs": ["10.42.7.0/24"]}});
        assert_eq!(pod_address(&node).as_deref(), Some("10.42.7.0"));
        assert_eq!(pod_address(&json!({"spec": {}})), None);
        assert_eq!(listen("10.42.7.0"), "10.42.7.0:9110");
        assert_eq!(listen("fd00:42:7::"), "[fd00:42:7::]:9110");
    }

    #[test]
    fn every_pod_of_victoria_metrics_scrapes() {
        let slices = json!({"items": [
            {"endpoints": [
                {"addresses": ["10.42.3.17"], "conditions": {"ready": true}},
                {"addresses": ["10.42.4.9"], "conditions": {"ready": false}},
            ]},
            {"endpoints": [{"addresses": ["10.42.3.17"]}]},
            {"endpoints": null},
        ]});
        assert_eq!(scrapers(&slices), ["10.42.3.17", "10.42.4.9"]);
        assert!(scrapers(&json!({"items": []})).is_empty());
    }

    #[test]
    fn the_drop_in_keeps_node_exporter_to_the_pod_network() {
        let unit = drop_in("10.42.7.0");
        assert!(unit.contains("\nExecStart=\nExecStart=/usr/bin/prometheus-node-exporter "));
        assert!(unit.contains("--web.listen-address=10.42.7.0:9110 "));
        // The chart's filters, with systemd's `$` escaped.
        assert!(unit.contains("var/lib/kubelet/.+)($$|/) "));
        assert!(unit.contains("|erofs)$$ --no-collector.systemd\n"));
        assert!(unit.contains("Restart=always\n"));
        assert!(unit.contains("StartLimitIntervalSec=0\n"));
    }
}
