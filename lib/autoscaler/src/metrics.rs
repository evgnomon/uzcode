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
        "Servers deleted: a released dead node's, or an orphan's",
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
}
