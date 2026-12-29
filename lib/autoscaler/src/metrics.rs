// License-Identifier: HGL
// Copyright (C) The uzcode Authors (see AUTHORS)

//! The autoscaler's Prometheus metrics, in the text format, on
//! `/metrics`: a handful of counters and gauges keyed by their labels, so
//! no metrics crate is needed.

use std::collections::BTreeMap;
use std::sync::Mutex;

/// Every metric: its name, type and help.
const METRICS: &[(&str, &str, &str)] = &[
    (
        "uz_autoscaler_leader",
        "gauge",
        "1 while this copy holds the Lease and acts",
    ),
    (
        "uz_autoscaler_group_nodes",
        "gauge",
        "Live nodes of a group, joining servers included",
    ),
    (
        "uz_autoscaler_group_wanted",
        "gauge",
        "The nodes a group keeps: its size, or min",
    ),
    (
        "uz_autoscaler_nodes_dead_total",
        "counter",
        "Nodes declared dead and fenced, by why",
    ),
    (
        "uz_autoscaler_nodes_created_total",
        "counter",
        "Servers made for a group",
    ),
    (
        "uz_autoscaler_create_failures_total",
        "counter",
        "Servers a provider didn't make, by why",
    ),
    (
        "uz_autoscaler_servers_deleted_total",
        "counter",
        "Servers deleted, by why: a released dead node's, an idle node's, a replaced controller's, a rotated-out node's, or an orphan's",
    ),
    (
        "uz_autoscaler_group_max",
        "gauge",
        "The most nodes a group that follows the load may have",
    ),
    (
        "uz_autoscaler_group_pressure",
        "gauge",
        "1 while a group's nodes are above 80% of their CPU or memory",
    ),
    (
        "uz_autoscaler_unschedulable_pods",
        "gauge",
        "Pods the scheduler found no node for",
    ),
    (
        "uz_autoscaler_group_idle",
        "gauge",
        "Nodes of a group with nothing but DaemonSets on them now",
    ),
    (
        "uz_autoscaler_scale_downs_total",
        "counter",
        "Idle nodes cordoned and drained to be removed",
    ),
    (
        "uz_autoscaler_scale_downs_undone_total",
        "counter",
        "Removals of idle nodes undone: a drain that didn't finish, or a pod that mustn't move",
    ),
    (
        "uz_autoscaler_nodes_removed_total",
        "counter",
        "Idle nodes removed, server and Node, with no replacement",
    ),
    (
        "uz_autoscaler_fence_seconds",
        "gauge",
        "How long the last fence of a group took, power-off to pods deleted",
    ),
    (
        "uz_autoscaler_unplaceable",
        "gauge",
        "1 while a group is short of a node and has no place for one",
    ),
    (
        "uz_autoscaler_floating_ip_moves_total",
        "counter",
        "Floating IPs given to a group's node: a free one, or one moved off a node that can't keep it",
    ),
    (
        "uz_autoscaler_floating_ip_move_seconds",
        "gauge",
        "How long the provider took for the last move of a group's Floating IP",
    ),
    (
        "uz_autoscaler_floating_ips_held",
        "gauge",
        "A group's Floating IPs held by one of its nodes that can serve them",
    ),
    (
        "uz_autoscaler_controllers_replaced_total",
        "counter",
        "Controllers replaced add first: a new one joined etcd, then the old member was removed and its server deleted",
    ),
    (
        "uz_autoscaler_controllers_dropped_total",
        "counter",
        "Dead controllers taken out: fenced, their etcd member removed, their server and Node deleted",
    ),
    (
        "uz_autoscaler_rotations_started_total",
        "counter",
        "Out-of-date nodes marked to be replaced, new before old",
    ),
    (
        "uz_autoscaler_nodes_rotated_total",
        "counter",
        "Out-of-date nodes rotated out, server and Node, once their successor was Ready",
    ),
    (
        "uz_autoscaler_rotation_seconds",
        "gauge",
        "How long the last rotation of a group's node took, marked to deleted",
    ),
    (
        "uz_autoscaler_pod_moves_total",
        "counter",
        "Single-pod workloads moved off a node, planned (before a drain) or unplanned (its node died), by whether they were Ready again in time",
    ),
    (
        "uz_autoscaler_pod_move_gap_seconds",
        "gauge",
        "How long a single-pod workload was down in its last move: pod deleted (planned) or node down (unplanned) to Ready again",
    ),
    (
        "uz_autoscaler_spread_total",
        "counter",
        "Copies evicted from a node with more of their workload's copies than its host spread allows, so the scheduler spreads them again",
    ),
    (
        "uz_recovery_kit_newest_timestamp_seconds",
        "gauge",
        "When the newest recovery kit was put in its bucket outside the cluster",
    ),
    (
        "uz_etcd_snapshot_newest_timestamp_seconds",
        "gauge",
        "When the newest etcd snapshot in the bucket outside the cluster was taken",
    ),
    (
        "uz_autoscaler_leftover_volumes",
        "gauge",
        "Volumes of a provider attached to no server that no PV names, not protected and over an hour old, at the last look",
    ),
    (
        "uz_autoscaler_leftover_volumes_gb",
        "gauge",
        "Their size together, in GB",
    ),
    (
        "uz_autoscaler_volumes_deleted_total",
        "counter",
        "Leftover volumes deleted, once seen left over for an hour in a row",
    ),
    (
        "uz_autoscaler_ticks_total",
        "counter",
        "Rounds of looking and acting",
    ),
    (
        "uz_autoscaler_tick_errors_total",
        "counter",
        "Rounds that failed to see the cluster or the providers",
    ),
];

#[derive(Default)]
pub struct Metrics {
    values: Mutex<BTreeMap<(&'static str, String), f64>>,
}

fn key(labels: &[(&str, &str)]) -> String {
    labels
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(",")
}

impl Metrics {
    pub fn set(&self, name: &'static str, labels: &[(&str, &str)], value: f64) {
        if let Ok(mut v) = self.values.lock() {
            v.insert((name, key(labels)), value);
        }
    }

    pub fn add(&self, name: &'static str, labels: &[(&str, &str)]) {
        if let Ok(mut v) = self.values.lock() {
            *v.entry((name, key(labels))).or_default() += 1.0;
        }
    }

    pub fn render(&self) -> String {
        let values = self.values.lock().map(|v| v.clone()).unwrap_or_default();
        let mut out = String::new();
        for (name, kind, help) in METRICS {
            out += &format!("# HELP {name} {help}\n# TYPE {name} {kind}\n");
            for ((n, labels), value) in &values {
                if n != name {
                    continue;
                }
                if labels.is_empty() {
                    out += &format!("{name} {value}\n");
                } else {
                    out += &format!("{name}{{{labels}}} {value}\n");
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_the_text_format() {
        let m = Metrics::default();
        m.add(
            "uz_autoscaler_nodes_created_total",
            &[("group", "workers"), ("location", "nbg1")],
        );
        m.add(
            "uz_autoscaler_nodes_created_total",
            &[("group", "workers"), ("location", "nbg1")],
        );
        m.set("uz_autoscaler_leader", &[], 1.0);
        let text = m.render();
        assert!(text.contains(
            "uz_autoscaler_nodes_created_total{group=\"workers\",location=\"nbg1\"} 2\n"
        ));
        assert!(text.contains("uz_autoscaler_leader 1\n"));
        assert!(text.contains("# TYPE uz_autoscaler_ticks_total counter\n"));
    }

    #[test]
    fn every_metric_set_is_described() {
        let sources = [
            include_str!("main.rs"),
            include_str!("scaler.rs"),
            include_str!("lease.rs"),
            include_str!("volumes.rs"),
        ];
        for source in sources {
            for part in source.split('"').skip(1).step_by(2) {
                if part.starts_with("uz_autoscaler_") {
                    assert!(
                        METRICS.iter().any(|(name, _, _)| *name == part),
                        "{part} isn't in METRICS, so /metrics never shows it"
                    );
                }
            }
        }
    }
}
